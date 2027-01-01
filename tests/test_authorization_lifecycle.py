import threading
import time
import unittest
from unittest.mock import Mock, patch

from radio_test_support import Peer, load

network = load("network")


class AuthorizationLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.manager = object.__new__(network.NetworkManager)
        self.manager._link_condition = threading.Condition()
        self.manager._links = set()
        self.manager._authorizations = {}
        self.route = Peer("service", "169.254.52.43", 43123, "peer", "Peer")
        self.route.local_interface = "169.254.37.44"

    def _prepare_receiver(self):
        manager = self.manager
        manager.running = True
        manager._receive_lock = threading.Lock()
        manager._transfer_state_lock = threading.Lock()
        manager._send_cancel_event = None
        manager._receive_cancel_event = None
        manager._send_socket = None
        manager._receive_socket = None
        manager._worker_lock = threading.Lock()
        manager._clients = set()
        manager.callbacks = Mock()
        manager._receive_files = Mock(return_value=None)
        manager._server_context = Mock()
        manager._server_context.wrap_socket.return_value = Mock()

    def _incoming(self, source="169.254.52.43"):
        raw = Mock()
        raw.getsockname.return_value = ("169.254.37.44", 43123)
        with patch.object(network, "recv_frame", return_value=("json", {"type": "offer"})), patch.object(
            network, "classify_transport", return_value=network.TransportMethod.ETHERNET
        ):
            self.manager._handle_client(raw, (source, 52000))
        return raw

    def test_radio_cleanup_preserves_discovered_lan_route(self):
        self.manager.authorize_route("169.254.52.43", network.Transport.LAN,
                                     "mdns:peer:169.254.52.43", ttl=240)
        self.manager.register_link("192.168.137.1", "192.168.137.2")
        self.manager.clear_links()
        self.assertIn(("169.254.52.43", "mdns:peer:169.254.52.43"),
                      self.manager._authorizations)
        self.assertNotIn(("192.168.137.2", "wifi-direct"), self.manager._authorizations)

    def test_success_decline_and_cancel_leave_route_for_next_transfer(self):
        self._prepare_receiver()
        self.manager.sync_lan_routes([self.route])
        for outcome in (network.ReceiveCompletion("Peer", 1, 1, "Downloads"),
                        None, network.TransferCancelled("file_stream")):
            self.manager._receive_files.side_effect = outcome if isinstance(outcome, Exception) else None
            self.manager._receive_files.return_value = outcome if not isinstance(outcome, Exception) else None
            self._incoming()
            self.assertIn((self.route.host, f"mdns:{self.route.device_id}:{self.route.host}"),
                          self.manager._authorizations)
        self.assertEqual(self.manager._receive_files.call_count, 3)
        self.manager._receive_files.side_effect = None
        self.manager._receive_files.return_value = network.ReceiveCompletion("Peer", 1, 1, "Downloads")
        self._incoming()
        self.assertEqual(self.manager._receive_files.call_count, 4)

    def test_alternating_directions_preserve_both_lan_authorizations(self):
        first = self.manager
        second = object.__new__(network.NetworkManager)
        second._link_condition = threading.Condition()
        second._links = set()
        second._authorizations = {}
        reverse = Peer("reverse", "169.254.37.44", 43123, "other", "Other")
        reverse.local_interface = "169.254.52.43"
        first.sync_lan_routes([self.route])
        second.sync_lan_routes([reverse])
        first.clear_links()  # sender completes
        second.clear_links()  # opposite direction completes
        self.assertEqual(len(first._authorizations), 1)
        self.assertEqual(len(second._authorizations), 1)

    def test_empty_snapshot_recovers_and_renews_before_expiry(self):
        self.manager.sync_lan_routes([self.route], now=10)
        key = (self.route.host, f"mdns:{self.route.device_id}:{self.route.host}")
        self.manager.sync_lan_routes([], now=20)
        self.assertEqual(self.manager._authorizations[key].missing_since, 20)
        self.manager.sync_lan_routes([self.route], now=25)
        self.assertIsNone(self.manager._authorizations[key].missing_since)
        self.manager.sync_lan_routes([self.route], now=220)
        self.assertEqual(self.manager._authorizations[key].expires_at, 220 + network.LAN_AUTH_TTL)
        self.manager.sync_lan_routes([self.route], now=300)
        self.assertIn(key, self.manager._authorizations)

    def test_removed_peer_is_invalidated_after_grace(self):
        self.manager.sync_lan_routes([self.route], now=10)
        self.manager.sync_lan_routes([], now=20)
        self.manager.sync_lan_routes([], now=20 + network.LAN_MISSING_GRACE)
        self.assertEqual(self.manager._authorizations, {})

    def test_expired_route_is_invalidated(self):
        self.manager.sync_lan_routes([self.route], now=10)
        self.manager._prune_authorizations_locked(10 + network.LAN_AUTH_TTL)
        self.assertEqual(self.manager._authorizations, {})

    def test_explicit_lan_cleanup_keeps_wifi_direct_session(self):
        self.manager.sync_lan_routes([self.route])
        self.manager.register_link("192.168.137.1", "192.168.137.2")
        self.manager.clear_lan_authorizations(reason="network_shutdown")
        self.assertEqual(set(self.manager._authorizations),
                         {("192.168.137.2", "wifi-direct")})

    def test_network_change_invalidates_only_affected_lan_interface(self):
        self.manager.authorize_route("192.168.1.22", network.Transport.LAN,
                                     "mdns:peer:192.168.1.22", local_address="192.168.1.19")
        self.manager.authorize_route("169.254.37.44", network.Transport.LAN,
                                     "mdns:peer:169.254.37.44", local_address="169.254.52.43")
        self.manager.invalidate_changed_lan_routes({"169.254.52.43"})
        self.assertEqual(set(self.manager._authorizations),
                         {("169.254.37.44", "mdns:peer:169.254.37.44")})

    def test_cable_reconnection_replaces_stale_local_address(self):
        self.manager.sync_lan_routes([self.route], now=10)
        self.manager.sync_lan_routes([], now=20)
        self.route.local_interface = "169.254.99.1"
        self.manager.sync_lan_routes([self.route], now=25)
        value = next(iter(self.manager._authorizations.values()))
        self.assertEqual(value.local_address, "169.254.99.1")
        self.assertIsNone(value.missing_since)

    def test_network_change_does_not_cancel_active_receive(self):
        self._prepare_receiver()
        self.manager.sync_lan_routes([self.route])
        self.manager._receive_lock.acquire()
        try:
            self.manager.sync_lan_routes([])
            self.assertTrue(self.manager._receive_lock.locked())
            self.assertEqual(len(self.manager._authorizations), 1)
            self.manager.sync_lan_routes([self.route])
        finally:
            self.manager._receive_lock.release()

    def test_unknown_source_is_still_rejected(self):
        self._prepare_receiver()
        self.manager.sync_lan_routes([self.route])
        raw = self._incoming("169.254.88.88")
        raw.close.assert_called_once()
        self.manager._receive_files.assert_not_called()
        self.manager.callbacks.unauthorized_route.assert_called_once_with("169.254.88.88")

    def test_readiness_probe_is_authorized_without_transfer_approval_or_history(self):
        self._prepare_receiver()
        self.manager.store = Mock()
        self.manager.sync_lan_routes([self.route])
        raw = Mock()
        raw.getsockname.return_value = ("169.254.37.44", 43123)
        nonce = "a" * 32
        with patch.object(network, "recv_frame", return_value=("json", {
            "type": "readiness_probe", "nonce": nonce,
        })), patch.object(network, "send_control") as send_control:
            self.manager._handle_client(raw, (self.route.host, 52000))
        send_control.assert_called_once_with(self.manager._server_context.wrap_socket.return_value,
                                             {"type": "readiness_ack", "nonce": nonce})
        self.manager._receive_files.assert_not_called()
        self.manager.callbacks.accept_transfer.assert_not_called()
        self.manager.callbacks.route_started.assert_not_called()
        self.manager.callbacks.receive_finished.assert_not_called()
        self.manager.store.record_transfer.assert_not_called()

    def test_readiness_probe_does_not_take_active_receive_lock(self):
        self._prepare_receiver()
        self.manager.sync_lan_routes([self.route])
        raw = Mock()
        raw.getsockname.return_value = ("169.254.37.44", 43123)
        self.manager._receive_lock.acquire()
        try:
            with patch.object(network, "recv_frame", return_value=("json", {
                "type": "readiness_probe", "nonce": "b" * 32,
            })), patch.object(network, "send_control") as send_control:
                self.manager._handle_client(raw, (self.route.host, 52000))
            send_control.assert_called_once()
            self.assertTrue(self.manager._receive_lock.locked())
        finally:
            self.manager._receive_lock.release()

    def test_unchanged_authorization_renewal_is_logged_periodically(self):
        with self.assertLogs("secure_share.network", level="DEBUG") as logs:
            self.manager.sync_lan_routes([self.route], now=10)
            self.manager.sync_lan_routes([self.route], now=15)
            self.manager.sync_lan_routes([self.route], now=75)
        renewals = [entry for entry in logs.output if "LAN authorization" in entry]
        self.assertEqual(len(renewals), 2)
        self.assertIn("created", renewals[0])
        self.assertIn("renewed", renewals[1])

    def test_authorization_logs_removal_reason_and_expiry(self):
        with self.assertLogs("secure_share.network", level="DEBUG") as logs:
            self.manager.sync_lan_routes([self.route], now=10)
            self.manager.sync_lan_routes([], now=20)
            self.manager.sync_lan_routes([], now=20 + network.LAN_MISSING_GRACE)
        self.assertTrue(any("reason=discovery_missing" in line for line in logs.output))
        self.assertTrue(any("expires_at=" in line for line in logs.output))
