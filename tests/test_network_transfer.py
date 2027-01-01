import tempfile
import threading
import time
import unittest
import hashlib
import base64
import os
import socket
import subprocess
import uuid
from pathlib import Path
from unittest.mock import ANY, Mock, call, patch
from radio_test_support import Peer, load
from secure_share.transfer_paths import Directory, SourceFile, validate_receive_destination

network = load("network")

class InlineThread:
    def __init__(self, target, **kwargs):
        self.target = target
    def start(self):
        self.target()

class DeferredThread:
    latest = None
    def __init__(self, target, **kwargs):
        self.target = target
        DeferredThread.latest = self
    def start(self):
        pass

class NetworkTransferTests(unittest.TestCase):
    def test_receive_destination_preflight_checks_space_and_write_access(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory:
            destination = Path(directory)
            with patch("secure_share.transfer_paths.shutil.disk_usage", return_value=Mock(free=4)):
                with self.assertRaisesRegex(ValueError, "free space"):
                    validate_receive_destination(destination, 5)
            with patch.object(Directory, "partial_file", side_effect=PermissionError("Write denied")):
                with self.assertRaisesRegex(PermissionError, "Write denied"):
                    validate_receive_destination(destination, 5)
            validate_receive_destination(destination, 5)
            self.assertEqual(list(destination.iterdir()), [])

    def test_stable_listener_port_can_be_configured(self):
        with patch.dict(network.os.environ, {}, clear=True):
            self.assertEqual(network.listener_port(), 43123)
        with patch.dict(network.os.environ, {"LOCALDROP_LISTEN_PORT": "43124"}):
            self.assertEqual(network.listener_port(), 43124)
        with patch.dict(network.os.environ, {"LOCALDROP_LISTEN_PORT": "0"}):
            with self.assertRaises(ValueError):
                network.listener_port()

    def setUp(self):
        self.manager = object.__new__(network.NetworkManager)
        m = self.manager
        m._send_lock = threading.Lock()
        m._transfer_state_lock = threading.Lock()
        m._send_cancel_event = None
        m._receive_cancel_event = None
        m._send_socket = None
        m._receive_socket = None
        m._worker_lock = threading.Lock()
        m._clients = set()
        m.identity = Mock(device_id="sender", display_name="Sender", public_b64="public")
        m.identity.sign.return_value = "signature"
        m.store = Mock()
        m.store.peer.return_value = None
        m.callbacks = Mock()
        self.sock = Mock()
        m._connect = Mock(return_value=self.sock)
        self.peer = Peer("radio:endpoint", "192.168.137.1", 63151, "receiver", "Receiver")

    def test_approval_and_stream_have_separate_timeouts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.txt"
            path.write_bytes(b"file contents")
            with patch.object(network.threading, "Thread", InlineThread), patch.object(network, "recv_frame", side_effect=[
                ("json", {"accepted": True}), ("json", {"status": "complete"})]):
                self.manager.send_files(self.peer, [path], expected_public_key="key", local_address="192.168.137.2")
        self.assertEqual([c.args[0] for c in self.sock.settimeout.call_args_list],
                         [network.APPROVAL_TIMEOUT, network.STREAM_TIMEOUT])
        self.assertGreater(network.APPROVAL_TIMEOUT, 300)
        self.manager.callbacks.transfer_finished.assert_called_once_with(True)
        self.manager.callbacks.trust_changed.assert_called_once_with()
        self.manager._connect.assert_called_once_with(
            self.peer, "key", timeout=8, local_address="192.168.137.2",
            cancel_event=ANY,
        )
        self.assertFalse(self.manager._send_lock.locked())

    def test_approval_wait_is_excluded_from_final_stream_duration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.txt"
            path.write_bytes(b"file contents")
            replies = iter([{"accepted": True}, {"status": "complete"}])

            def delayed_decision(_sock):
                response = next(replies)
                if "accepted" in response:
                    time.sleep(0.02)
                return "json", response

            with patch.object(network.threading, "Thread", InlineThread), patch.object(
                network, "recv_frame", side_effect=delayed_decision
            ):
                self.manager.send_files(self.peer, [path], expected_public_key="key")
        result = self.manager.callbacks.result_finished.call_args.args[0]
        self.assertTrue(result.succeeded)
        self.assertGreater(result.elapsed_seconds - result.stream_seconds, 0.015)
        self.assertEqual(result.transferred_bytes, len(b"file contents"))
        self.assertEqual(len(result.transfer_id), 32)

    def test_decline_does_not_send_file_chunks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.txt"
            path.write_bytes(b"file contents")
            with patch.object(network.threading, "Thread", InlineThread), patch.object(network, "recv_frame", return_value=("json", {"accepted": False, "reason": "Transfer declined"})), patch.object(network, "send_chunk") as send_chunk:
                self.manager.send_files(self.peer, [path], expected_public_key="key")
                send_chunk.assert_not_called()
        self.manager.callbacks.transfer_finished.assert_called_once_with(False)
        self.manager.store.trust_peer.assert_not_called()

    def test_parallel_send_is_rejected(self):
        self.manager._send_lock.acquire()
        self.manager.send_files(self.peer, [])
        self.manager._connect.assert_not_called()

    def test_lan_tcp_failure_does_not_retry_same_endpoint(self):
        self.peer.transport = network.Transport.LAN
        self.manager._connect.side_effect = network.NetworkError("unreachable", phase="tcp_connect", retryable=True)
        with patch.object(network.threading, "Thread", InlineThread):
            self.manager.send_files(self.peer, [], expected_public_key="key")
        self.manager._connect.assert_called_once()
        result = self.manager.callbacks.result_finished.call_args.args[0]
        self.assertTrue(result.may_fallback)

    def test_tls_identity_failure_never_retries_or_falls_back(self):
        self.peer.transport = network.Transport.LAN
        self.manager._connect.side_effect = network.NetworkError("identity changed", phase="tls_handshake")
        with patch.object(network.threading, "Thread", InlineThread):
            self.manager.send_files(self.peer, [], expected_public_key="key")
        self.manager._connect.assert_called_once()
        result = self.manager.callbacks.result_finished.call_args.args[0]
        self.assertFalse(result.may_fallback)

    def test_connect_error_reports_phase_and_closes_socket(self):
        del self.manager._connect
        raw = Mock()
        raw.connect.side_effect = TimeoutError("timed out")
        with patch.object(network.socket, "socket", return_value=raw):
            with self.assertRaisesRegex(network.NetworkError, "tcp_connect.*63151"):
                self.manager._connect(self.peer, "key", local_address="192.168.137.2")
        raw.bind.assert_called_once_with(("192.168.137.2", 0))
        raw.close.assert_called_once()

    def test_ethernet_connect_sets_windows_interface_before_tcp(self):
        del self.manager._connect
        self.peer.interface_index = 12
        self.peer.host = "169.254.10.3"
        raw = Mock()
        raw.connect.side_effect = TimeoutError("timed out")
        with patch.object(network.socket, "socket", return_value=raw), patch.object(
            network.sys, "platform", "win32"
        ):
            with self.assertRaises(network.NetworkError):
                self.manager._connect(self.peer, "key", local_address="169.254.10.2")
        raw.setsockopt.assert_called_once_with(network.socket.IPPROTO_IP, 31, b"\x00\x00\x00\x0c")
        raw.bind.assert_called_once_with(("169.254.10.2", 0))
        self.assertLess(raw.mock_calls.index(call.setsockopt(network.socket.IPPROTO_IP, 31,
                                                            b"\x00\x00\x00\x0c")),
                        raw.mock_calls.index(call.connect((self.peer.host, self.peer.port))))

    def test_outgoing_transport_is_reported_only_after_tls_identity_check(self):
        del self.manager._connect
        self.peer.transport = network.Transport.LAN
        self.peer.interface_index = 3
        self.peer.host = "169.254.37.44"
        raw = Mock()
        raw.getsockname.return_value = ("169.254.52.43", 50000)
        wrapped = Mock()
        context = Mock()
        context.wrap_socket.return_value = wrapped
        key = b"k" * 32
        certificate = Mock()
        certificate.public_key.return_value.public_bytes.return_value = key
        expected = base64.urlsafe_b64encode(key).decode().rstrip("=")
        with patch.object(network.socket, "socket", return_value=raw), patch.object(
            network.ssl, "SSLContext", return_value=context
        ), patch.object(network.x509, "load_der_x509_certificate", return_value=certificate), patch.object(
            network, "classify_transport", return_value=network.TransportMethod.ETHERNET
        ), patch.object(network.sys, "platform", "win32"):
            self.assertIs(self.manager._connect(self.peer, expected, local_address="169.254.52.43"), wrapped)
        self.manager.callbacks.route_started.assert_called_once_with(network.TransportMethod.ETHERNET)

    def test_identity_mismatch_never_reports_a_confirmed_transport(self):
        del self.manager._connect
        self.peer.transport = network.Transport.LAN
        raw = Mock()
        raw.getsockname.return_value = ("169.254.52.43", 50000)
        context = Mock()
        context.wrap_socket.return_value = Mock()
        certificate = Mock()
        certificate.public_key.return_value.public_bytes.return_value = b"wrong" * 7
        expected = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
        with patch.object(network.socket, "socket", return_value=raw), patch.object(
            network.ssl, "SSLContext", return_value=context
        ), patch.object(network.x509, "load_der_x509_certificate", return_value=certificate):
            with self.assertRaises(network.NetworkError):
                self.manager._connect(self.peer, expected)
        self.manager.callbacks.route_started.assert_not_called()

    def test_readiness_probe_checks_nonce_without_transfer_callbacks(self):
        self.peer.public_key = "key"
        nonce = "a" * 32
        with patch.object(network.uuid, "uuid4", return_value=Mock(hex=nonce)), patch.object(
            network, "send_control") as send_control, patch.object(
            network, "recv_frame", return_value=("json", {"type": "readiness_ack", "nonce": nonce})
        ):
            self.assertTrue(self.manager.verify_route(self.peer))
        self.manager._connect.assert_called_once_with(self.peer, "key", timeout=2.0,
                                                      local_address=None, readiness=True)
        send_control.assert_called_once_with(self.sock, {"type": "readiness_probe", "nonce": nonce})
        self.manager.callbacks.accept_transfer.assert_not_called()
        self.manager.store.record_transfer.assert_not_called()

    def test_readiness_identity_mismatch_stays_unavailable(self):
        self.peer.public_key = "key"
        self.manager._connect.side_effect = network.NetworkError("identity changed")
        self.assertFalse(self.manager.verify_route(self.peer))
        self.manager.callbacks.route_started.assert_not_called()
        self.manager.store.record_transfer.assert_not_called()

    def test_incoming_route_reports_transport(self):
        manager = object.__new__(network.NetworkManager)
        manager.running = True
        manager._link_condition = threading.Condition()
        manager._authorizations = {
            ("192.168.1.4", "session"): network.RouteAuthorization(
                "192.168.1.4", network.Transport.LAN, "session", time.monotonic() + 30
            )
        }
        manager._receive_lock = threading.Lock()
        manager._transfer_state_lock = threading.Lock()
        manager._send_cancel_event = None
        manager._receive_cancel_event = None
        manager._send_socket = None
        manager._receive_socket = None
        manager._worker_lock = threading.Lock()
        manager._clients = set()
        manager.callbacks = Mock()
        manager._receive_files = Mock()
        wrapped = Mock()
        manager._server_context = Mock()
        manager._server_context.wrap_socket.return_value = wrapped
        raw = Mock()
        raw.getsockname.return_value = ("192.168.1.2", 63151)
        with patch.object(network, "recv_frame", return_value=("json", {"type": "offer"})):
            manager._handle_client(raw, ("192.168.1.4", 52000))
        manager.callbacks.route_started.assert_called_once_with(network.TransportMethod.LAN)

    def test_progress_tracker_reports_speed_eta_and_file_completion(self):
        updates = []
        with patch.object(network.time, "monotonic", side_effect=[0.0, 0.0, 1.0, 2.0]):
            tracker = network._ProgressTracker(updates.append, "transfer", "receive", 1000, 2)
            tracker.update(0, "one.txt", 1, 0, force=True)
            tracker.update(500, "one.txt", 1, 0, force=True)
            tracker.update(1000, "two.txt", 2, 2, force=True)
        middle = updates[1]
        self.assertEqual(middle.percent, 50)
        self.assertEqual(middle.bytes_per_second, 500)
        self.assertEqual(middle.eta_seconds, 1)
        self.assertEqual(updates[-1].files_completed, 2)
        self.assertEqual(updates[-1].percent, 100)

    def test_progress_tracker_throttles_non_boundary_updates(self):
        updates = []
        with patch.object(network.time, "monotonic", side_effect=[0.0, 0.0, 0.1, 0.21]):
            tracker = network._ProgressTracker(updates.append, "transfer", "receive", 100, 1)
            tracker.update(0, "file.txt", 1, 0, force=True)
            tracker.update(10, "file.txt", 1, 0)
            tracker.update(21, "file.txt", 1, 0)
        self.assertEqual(len(updates), 2)
        self.assertEqual(updates[-1].bytes_transferred, 21)

    def test_user_cancel_is_terminal_and_does_not_penalize_route(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.txt"
            path.write_bytes(b"file contents")
            with patch.object(network.threading, "Thread", DeferredThread):
                self.manager.send_files(self.peer, [path], expected_public_key="key")
            self.assertTrue(self.manager.cancel_active_transfer())
            DeferredThread.latest.target()
        result = self.manager.callbacks.result_finished.call_args.args[0]
        self.assertTrue(result.cancelled)
        self.assertFalse(result.may_fallback)
        self.manager.store.record_route.assert_not_called()
        self.assertFalse(self.manager._send_lock.locked())

    def test_cancel_closes_active_socket(self):
        active = Mock()
        event = threading.Event()
        self.manager._receive_cancel_event = event
        self.manager._receive_socket = active
        self.assertTrue(self.manager.cancel_active_transfer())
        self.assertTrue(event.is_set())
        active.shutdown.assert_called_once_with(network.socket.SHUT_RDWR)
        active.close.assert_called_once_with()

    def test_network_transition_interrupts_only_unaccepted_send(self):
        active = Mock()
        event = threading.Event()
        self.manager._send_cancel_event = event
        self.manager._send_socket = active
        self.manager._send_accepted = False
        self.assertTrue(self.manager.interrupt_unaccepted_send())
        self.assertTrue(event.is_set())
        active.close.assert_called_once()
        event.clear()
        active.reset_mock()
        self.manager._send_accepted = True
        self.assertFalse(self.manager.interrupt_unaccepted_send())
        self.assertFalse(event.is_set())
        active.close.assert_not_called()

    def test_cancel_receive_keeps_verified_files_and_removes_partial(self):
        cancel_event = threading.Event()
        with tempfile.TemporaryDirectory() as directory:
            self.manager.store.peer.return_value = {
                "device_id": "sender", "name": "Sender", "public_key": "public",
                "blocked": False, "auto_accept": False,
            }
            self.manager.callbacks.accept_transfer.return_value = network.TransferApproval(directory)
            first, second = b"first", b"second"
            offer = {
                "type": "offer", "signature": "signature", "time": int(time.time()),
                "transfer_id": uuid.uuid4().hex,
                "sender": {"device_id": "sender", "name": "Sender", "public_key": "public"},
                "files": [
                    {"name": "one.txt", "size": len(first), "sha256": hashlib.sha256(first).hexdigest()},
                    {"name": "two.txt", "size": len(second), "sha256": hashlib.sha256(second).hexdigest()},
                ],
            }
            frames = iter([
                ("json", {"type": "file_start", "index": 0}),
                ("chunk", first),
                ("json", {"type": "file_end", "index": 0}),
                ("json", {"type": "file_start", "index": 1}),
            ])
            def receive_frame(_sock):
                try:
                    return next(frames)
                except StopIteration:
                    cancel_event.set()
                    return "chunk", second
            with patch.object(network, "recv_frame", side_effect=receive_frame):
                with self.assertRaises(network.TransferCancelled):
                    self.manager._receive_files(self.sock, offer, cancel_event)
            self.assertEqual((Path(directory) / "one.txt").read_bytes(), first)
            self.assertFalse((Path(directory) / "two.txt").exists())
            self.assertFalse((Path(directory) / "two.txt.part").exists())

    def test_auto_accepted_receive_returns_completion_details(self):
        payload = b"file contents"
        self.manager.store.peer.return_value = {
            "device_id": "sender", "name": "Sender", "public_key": "public",
            "blocked": False, "auto_accept": True,
        }
        offer = {
            "type": "offer", "signature": "signature", "time": int(time.time()),
            "transfer_id": uuid.uuid4().hex,
            "sender": {"device_id": "sender", "name": "Sender", "public_key": "public"},
            "files": [{
                "name": "example.txt", "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            }],
        }
        frames = [
            ("json", {"type": "file_start", "index": 0}),
            ("chunk", payload),
            ("json", {"type": "file_end", "index": 0}),
            ("json", {"type": "transfer_end"}),
        ]
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            with patch.object(network, "_automatic_destination", return_value=destination), \
                    patch.object(network, "recv_frame", side_effect=frames):
                completion = self.manager._receive_files(self.sock, offer)

            self.assertEqual((destination / "example.txt").read_bytes(), payload)

        self.assertEqual((completion.sender_name, completion.file_count,
                          completion.total_bytes, completion.destination),
                         ("Sender", 1, len(payload), str(destination)))
        self.assertEqual(completion.received_bytes, len(payload))
        self.assertEqual(completion.transfer_id, offer["transfer_id"])
        self.assertEqual(completion.status, "completed")
        self.manager.callbacks.accept_transfer.assert_not_called()

    def _exchange(self, sources, destination):
        """Run both transfer workers over real frames with an authorized, pre-wrapped socket."""
        sender_socket, receiver_socket = socket.socketpair()
        self.addCleanup(sender_socket.close)
        self.addCleanup(receiver_socket.close)
        raw = Mock()
        raw.getsockname.return_value = ("192.168.1.2", 43123)
        receiver = object.__new__(network.NetworkManager)
        receiver.running = True
        receiver._link_condition = threading.Condition()
        receiver._authorizations = {
            ("192.168.1.4", "session"): network.RouteAuthorization(
                "192.168.1.4", network.Transport.LAN, "session", time.monotonic() + 30)
        }
        receiver._receive_lock = threading.Lock()
        receiver._transfer_state_lock = threading.Lock()
        receiver._worker_lock = threading.Lock()
        receiver._clients = set()
        receiver._server_context = Mock()
        receiver._server_context.wrap_socket.return_value = receiver_socket
        receiver.store = Mock()
        receiver.store.peer.return_value = None
        receiver.callbacks = Mock()
        receiver.callbacks.accept_transfer.return_value = network.TransferApproval(str(destination))
        self.manager._connect.return_value = sender_socket
        thread = threading.Thread(target=receiver._handle_client, args=(raw, ("192.168.1.4", 52000)))
        thread.start()
        try:
            with patch.object(self.manager, "_start_worker", side_effect=lambda work, _name: work()):
                self.manager.send_files(self.peer, sources, expected_public_key="key")
        finally:
            sender_socket.close()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        result = self.manager.callbacks.result_finished.call_args.args[0]
        self.assertTrue(result.succeeded, result.message)
        completion = receiver.callbacks.receive_finished.call_args.args[0]
        self.assertEqual(completion.status, "completed", completion.reason)
        return result, completion, receiver

    def test_v1_real_frames_keep_flat_destination_and_report_actual_phases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "Example.txt"
            source.write_bytes(b"ordinary file")
            destination = root / "downloads"
            destination.mkdir()
            (destination / "example.txt").write_bytes(b"existing")
            result, completion, receiver = self._exchange([source], destination)
            self.assertEqual((destination / "Example (1).txt").read_bytes(), b"ordinary file")
            self.assertEqual((destination / "example.txt").read_bytes(), b"existing")
        self.assertEqual(result.transferred_bytes, completion.received_bytes)
        phases = [item.args[0].phase for item in self.manager.callbacks.activity.call_args_list]
        self.assertEqual([phase.name for phase in phases], ["MANIFEST", "CONNECT", "APPROVAL", "STREAM", "VERIFY"])
        phases = [item.args[0].phase for item in receiver.callbacks.activity.call_args_list]
        self.assertEqual([phase.name for phase in phases], ["APPROVAL", "STREAM", "VERIFY"])

    def test_single_empty_folder_uses_no_file_frames(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tree = root / "Empty"
            (tree / "Nested").mkdir(parents=True)
            result, completion, receiver = self._exchange([tree], root / "downloads")
            self.assertTrue((Path(completion.destination) / "Empty" / "Nested").is_dir())
        self.assertEqual((result.transferred_bytes, completion.received_bytes, completion.file_count), (0, 0, 0))
        receiver.callbacks.progress.assert_not_called()

    def test_mixed_folders_preserve_names_empty_directories_and_collisions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            alpha, beta = root / "Alpha", root / "Beta"
            (alpha / "left" / "empty").mkdir(parents=True)
            (alpha / "right").mkdir()
            beta.mkdir()
            loose = root / "Loose.txt"
            payloads = {
                "Alpha/left/été.txt": b"left", "Alpha/right/été.txt": b"right",
                "Beta/報告.txt": b"other folder", "Loose.txt": b"loose",
            }
            for name, payload in payloads.items():
                (root / name).write_bytes(payload)
            destination = root / "downloads"
            (destination / "received files").mkdir(parents=True)
            (destination / "received files" / "keep.txt").write_bytes(b"untouched")
            result, completion, receiver = self._exchange([alpha, beta, loose, alpha / "left", loose], destination)
            received = Path(completion.destination)
            self.assertEqual(received.name, "Received files (1)")
            self.assertTrue((received / "Alpha" / "left" / "empty").is_dir())
            for name, payload in payloads.items():
                self.assertEqual((received / name).read_bytes(), payload)
            self.assertEqual((destination / "received files" / "keep.txt").read_bytes(), b"untouched")
        total = sum(map(len, payloads.values()))
        self.assertEqual((completion.file_count, completion.total_bytes, completion.received_bytes),
                         (len(payloads), total, total))
        self.assertEqual(result.transferred_bytes, total)
        self.assertEqual(set(result.files), {"Alpha", "Beta", "Loose.txt"})
        phases = [item.args[0].phase.name for item in receiver.callbacks.activity.call_args_list]
        self.assertEqual(phases, ["APPROVAL", "STREAM", "VERIFY"])

    def test_legacy_peer_never_receives_folder_offer_or_data(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(network.threading, "Thread", InlineThread), \
                    patch.object(network, "recv_frame", side_effect=ConnectionError("peer disconnected")), \
                    patch.object(network, "send_control") as controls, patch.object(network, "send_chunk") as chunks:
                self.manager.send_files(self.peer, [Path(directory)], expected_public_key="key")
        controls.assert_called_once_with(self.sock, {"type": "capability_query", "capability": network.FOLDER_CAPABILITY})
        chunks.assert_not_called()
        result = self.manager.callbacks.result_finished.call_args.args[0]
        self.assertFalse(result.offer_sent)
        self.assertIn("folder support", result.message)

    def test_changed_source_after_offer_reports_failure_and_sends_no_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "changing.txt"
            source.write_bytes(b"original")

            def approve_and_change(_sock):
                source.write_bytes(b"new content")
                return "json", {"accepted": True}

            with patch.object(network.threading, "Thread", InlineThread), \
                    patch.object(network, "recv_frame", side_effect=approve_and_change), \
                    patch.object(network, "send_chunk") as chunks:
                self.manager.send_files(self.peer, [source], expected_public_key="key")
        chunks.assert_not_called()
        result = self.manager.callbacks.result_finished.call_args.args[0]
        self.assertFalse(result.succeeded)
        self.assertIn("Source file changed", result.message)

    def test_malicious_tree_is_rejected_before_receiver_approval_or_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "unused"
            self.manager.callbacks.accept_transfer.return_value = network.TransferApproval(str(destination))
            offer = {
                "type": "offer", "version": 2, "transfer_id": uuid.uuid4().hex,
                "sender": {"device_id": "sender", "name": "Sender", "public_key": "public"},
                "time": int(time.time()), "signature": "signature", "directories": ["Tree"],
                "files": [{"name": "Tree/../../escaped.txt", "size": 1, "sha256": "a" * 64}],
            }
            self.assertIsNone(self.manager._receive_files(self.sock, offer))
            self.assertFalse(destination.exists())
        self.manager.callbacks.accept_transfer.assert_not_called()
        self.manager.callbacks.receive_started.assert_not_called()

    def test_cancellation_inside_enumeration_hashing_and_streaming(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "large.bin"
            source.write_bytes(b"x" * (2 * 1024 * 1024))
            for when in ("enumeration", "hashing", "streaming"):
                with self.subTest(when=when):
                    real_names = Directory.names
                    real_open = SourceFile.open

                    def cancel_during_scan(directory):
                        self.manager._send_cancel_event.set()
                        return real_names(directory)

                    def cancel_before_chunk_read(entry):
                        event = self.manager._send_cancel_event
                        event.set()
                        return real_open(entry)

                    def cancel_after_chunk(_sock, _chunk):
                        self.manager._send_cancel_event.set()

                    with patch.object(network.threading, "Thread", InlineThread), \
                            patch.object(Directory, "names", cancel_during_scan if when == "enumeration" else real_names), \
                            patch.object(SourceFile, "open",
                                         cancel_before_chunk_read if when == "hashing" else real_open), \
                            patch.object(network, "recv_frame", return_value=("json", {"accepted": True})), \
                            patch.object(network, "send_chunk", side_effect=cancel_after_chunk) as chunks:
                        self.manager.send_files(self.peer, [root if when == "enumeration" else source],
                                                expected_public_key="key")
                    result = self.manager.callbacks.result_finished.call_args.args[0]
                    self.assertTrue(result.cancelled)
                    self.assertEqual(result.phase.name, "STREAM" if when == "streaming" else "MANIFEST")
                    self.assertEqual(chunks.call_count, int(when == "streaming"))

    def test_junction_is_rejected_in_source_tree_and_destination_ancestors(self):
        if os.name != "nt":
            self.skipTest("Windows junctions require NTFS")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root / "outside"
            outside.mkdir()
            source = root / "source"
            source.mkdir()
            link = source / "junction"
            command = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(outside)],
                                     capture_output=True, check=False)
            if command.returncode:
                self.skipTest("Could not create a junction on the test filesystem")
            try:
                self.assertTrue(link.is_junction())
                with self.assertRaisesRegex(ValueError, "junction"):
                    network.scan_sources([source], lambda: None)
                with self.assertRaisesRegex(ValueError, "junction"):
                    with network.guarded_directory(link / "downloads", create=True):
                        self.fail("a junction must never be used as a destination ancestor")
                self.assertEqual(list(outside.iterdir()), [])
            finally:
                link.rmdir()

    def test_symlink_is_rejected_in_source_and_approved_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            try:
                link.symlink_to(real, target_is_directory=True)
            except (NotImplementedError, OSError):
                self.skipTest("Symbolic link creation requires OS permission")
            with self.assertRaisesRegex(ValueError, "links"):
                network.scan_sources([link], lambda: None)
            with self.assertRaisesRegex(ValueError, "links"):
                with network.guarded_directory(link, create=True):
                    self.fail("a symlink cannot be used as an approved destination")
            with self.assertRaisesRegex(ValueError, "links"):
                validate_receive_destination(link, 0)

    def test_destination_collision_after_partial_creation_cannot_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with network.guarded_directory(root) as parent:
                with self.assertRaises(OSError):
                    with parent.partial_file("example.txt") as (output, publish):
                        output.write(b"received")
                        (root / "example.txt").write_bytes(b"preexisting")
                        publish()
            self.assertEqual((root / "example.txt").read_bytes(), b"preexisting")
            self.assertEqual(sorted(path.name for path in root.iterdir()), ["example.txt"])

    def test_junction_inserted_into_receive_tree_is_never_traversed(self):
        if os.name != "nt":
            self.skipTest("Windows junctions require NTFS")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outside = root / "outside"
            outside.mkdir()
            (outside / "keep.txt").write_bytes(b"untouched")
            self.manager.callbacks.accept_transfer.return_value = network.TransferApproval(str(root))
            offer = {
                "type": "offer", "version": 2, "signature": "signature", "time": int(time.time()),
                "transfer_id": uuid.uuid4().hex,
                "sender": {"device_id": "sender", "name": "Sender", "public_key": "public"},
                "directories": ["Tree"],
                "files": [{"name": "Tree/keep.txt", "size": 1, "sha256": "a" * 64}],
            }
            receive_stream = self.manager._receive_stream
            junction = root / "Received files" / "Tree"

            def replace_folder(*args):
                junction.rmdir()
                command = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                                         capture_output=True, check=False)
                if command.returncode:
                    self.skipTest("Could not create a junction on the test filesystem")
                return receive_stream(*args)

            try:
                with patch.object(self.manager, "_receive_stream", side_effect=replace_folder), \
                        patch.object(network, "recv_frame", return_value=("json", {"type": "file_start", "index": 0})):
                    with self.assertRaisesRegex(ValueError, "junction"):
                        self.manager._receive_files(self.sock, offer)
                self.assertEqual((outside / "keep.txt").read_bytes(), b"untouched")
                self.assertEqual(list(outside.iterdir()), [outside / "keep.txt"])
            finally:
                if junction.is_junction():
                    junction.rmdir()

    def test_cancel_folder_receive_removes_partial_and_keeps_verified_file(self):
        cancel_event = threading.Event()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.manager.callbacks.accept_transfer.return_value = network.TransferApproval(directory)
            data = b"verified"
            offer = {
                "type": "offer", "version": 2, "signature": "signature", "time": int(time.time()),
                "transfer_id": uuid.uuid4().hex,
                "sender": {"device_id": "sender", "name": "Sender", "public_key": "public"},
                "directories": ["Tree", "Tree/empty"],
                "files": [
                    {"name": f"Tree/{name}", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    for name in ("verified.txt", "cancelled.txt")
                ],
            }
            frames = iter([
                ("json", {"type": "file_start", "index": 0}),
                ("chunk", data),
                ("json", {"type": "file_end", "index": 0}),
                ("json", {"type": "file_start", "index": 1}),
                ("chunk", data[:1]),
            ])

            def receive_frame(_sock):
                frame = next(frames, None)
                if frame is None:
                    cancel_event.set()
                    return "chunk", data[1:]
                return frame

            with patch.object(network, "recv_frame", side_effect=receive_frame):
                with self.assertRaises(network.TransferCancelled):
                    self.manager._receive_files(self.sock, offer, cancel_event)
            received = root / "Received files" / "Tree"
            self.assertEqual((received / "verified.txt").read_bytes(), data)
            self.assertEqual([path.name for path in received.iterdir()], ["verified.txt"])
            self.manager.store.record_transfer.assert_not_called()
