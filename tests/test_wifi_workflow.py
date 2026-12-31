import base64
import logging
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from radio_test_support import load

app = load("app")

class WorkflowTests(unittest.TestCase):
    def test_normal_logging_is_info_and_debug_is_opt_in(self):
        with patch.dict(app.os.environ, {}, clear=True):
            self.assertEqual(app.configured_log_level(), logging.INFO)
        with patch.dict(app.os.environ, {"LOCALDROP_LOG_LEVEL": "DEBUG"}):
            self.assertEqual(app.configured_log_level(), logging.DEBUG)

    def test_transient_empty_discovery_snapshot_keeps_lan_route(self):
        self.window.discovery = Mock()
        self.window.lan_peers = {"peer": Mock(device_id="peer")}
        self.window.handle_discovery([])
        self.window.network.sync_lan_routes.assert_called_once_with([])
        self.window.network.clear_lan_authorizations.assert_not_called()

    def test_transition_snapshot_keeps_waiting_peer_but_invalidates_old_interface(self):
        self.window.discovery = Mock()
        self.window.discovery.transitioning = True
        peer = Mock(device_id="peer")
        self.window.lan_peers = {"peer": peer}
        with patch.object(app, "adapter_states", return_value=[]):
            self.window.handle_discovery([])
        self.assertEqual(self.window.lan_peers, {"peer": peer})
        self.window.network.invalidate_changed_lan_routes.assert_called_once_with(set())
        self.window.network.sync_lan_routes.assert_called_once_with([])

    def test_periodic_discovery_renews_lan_route_during_transfer(self):
        self.window.discovery = Mock()
        peer = Mock(device_id="peer")
        route = Mock()
        self.window.discovery.routes_for.return_value = [route]
        self.window.lan_peers = {"peer": peer}
        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: routes):
            self.window.prune_nearby_devices()
        self.window.discovery.prune.assert_called_once_with()
        self.window.network.sync_lan_routes.assert_called_once_with([route])

    def setUp(self):
        self.window = object.__new__(app.MainWindow)
        w = self.window
        for name in ("network", "store", "status", "progress", "radio", "scan_timer", "radio_status", "identity"):
            setattr(w, name, Mock())
        w.store.peer.return_value = None
        w.identity.device_id = "self"
        w.workflow_active = True
        w.receiving = False
        w.incoming_radio_id = "endpoint"
        w.receive_offer_active = False
        w.send_started = False
        w.attempt_id = "attempt"
        w.pending_radio_id = "endpoint"
        w.pending_peer = None
        w.paths = ["file"]
        w.radio_peers = {}
        w.scan_pending = False
        w.radio_ready = True
        w.selected_endpoint = {"name": "Laptop", "port": 63151, "device_id": "peer", "public_key": "key"}
        w.refresh_nearby_devices = Mock()
        w.set_busy = Mock()
        w.start_refresh_animation = Mock()
        w.finish_refresh_animation = Mock()
        self.event = {"event": "wifi_direct_connected", "id": "endpoint", "attempt_id": "attempt",
                      "local_address": "192.168.137.2", "remote_address": "192.168.137.1"}

    def test_advertised_port_snapshot_and_single_send(self):
        self.window.radio_peers["endpoint"] = {"port": 22602}
        self.window.handle_wifi_connected(self.event)
        self.window.handle_wifi_connected(self.event)
        self.window.network.send_files.assert_called_once()
        args, kwargs = self.window.network.send_files.call_args
        self.assertEqual(args[0].port, 63151)
        self.assertEqual(kwargs["local_address"], "192.168.137.2")
        self.assertEqual(kwargs["expected_public_key"], "key")

    def test_old_attempt_cannot_restart_send(self):
        self.window.handle_wifi_connected({**self.event, "attempt_id": "expired"})
        self.window.network.send_files.assert_not_called()

    def test_incoming_link_never_sends_staged_files(self):
        self.window.workflow_active = False
        self.window.receiving = True
        self.window.handle_wifi_connected({**self.event, "attempt_id": None})
        self.window.network.send_files.assert_not_called()

    def test_failed_scan_releases_pending_flag(self):
        self.window.scan_pending = True
        self.window.workflow_active = False
        self.window.handle_radio_event({"event": "wifi_direct_scan_error", "message": "adapter unavailable"})
        self.window.scan_radios()
        self.window.radio.scan_wifi_direct.assert_called_once()

    def test_missing_metadata_does_not_overwrite_valid_peer(self):
        self.window.radio_peers["endpoint"] = {"port": 63151}
        self.window.handle_radio_event({"event": "wifi_direct_peer", "id": "endpoint", "port": 0})
        self.assertEqual(self.window.radio_peers["endpoint"]["port"], 63151)

    def test_blocked_peer_cannot_send(self):
        self.window.store.peer.return_value = {"blocked": True, "public_key": "key"}
        self.window.reset_workflow = Mock()
        self.window.handle_wifi_connected(self.event)
        self.window.network.send_files.assert_not_called()
        self.window.reset_workflow.assert_called_once()

    def test_duplicate_identity_is_one_entry(self):
        self.window.radio_peers["old"] = {"device_id": "peer"}
        self.window.handle_radio_event({"event": "wifi_direct_peer", "id": "new", "port": 63151,
            "device_id": "peer", "public_key": base64.urlsafe_b64encode(b"x" * 32).decode()})
        self.assertEqual(list(self.window.radio_peers), ["new"])

    def test_refresh_updates_lan_and_starts_available_radio_scan(self):
        self.window.workflow_active = False
        self.window.receiving = False
        self.window.discovery = Mock()
        self.window.scan_radios = Mock()
        self.window.refresh_devices()
        self.window.discovery.refresh.assert_called_once_with()
        self.window.refresh_nearby_devices.assert_called_once_with()
        self.window.scan_radios.assert_called_once_with()

    def test_refresh_is_ignored_during_transfer(self):
        self.window.discovery = Mock()
        self.window.scan_radios = Mock()
        self.window.refresh_devices()
        self.window.discovery.refresh_registration.assert_not_called()
        self.window.scan_radios.assert_not_called()

    def test_device_click_requires_staged_files(self):
        item = Mock()
        item.data.return_value = "lan:peer"
        self.window.paths = []
        self.window.workflow_active = False
        self.window.device_clicked(item)
        self.window.network.send_files.assert_not_called()
        self.window.status.setText.assert_called_with("Drop or add files before selecting a device.")

    def test_lan_click_prefers_ethernet_route_with_wifi_connected(self):
        wifi = app.DiscoveredPeer("peer", "192.168.1.20", 45000, "peer", "Laptop", "key")
        wifi.supports_wifi_direct = False
        cable = app.DiscoveredPeer("peer", "169.254.10.3", 45000, "peer", "Laptop", "key")
        cable.local_interface = "169.254.10.2"
        cable.interface_index = 12
        cable.physical_ethernet = True
        self.window.lan_peers = {"peer": wifi}
        self.window.discovery = Mock()
        self.window.discovery.routes_for.return_value = [wifi, cable]
        self.window.store.rank_endpoints.side_effect = lambda _id, endpoints: endpoints
        self.window.workflow_active = False
        self.window.set_transfer_transport = Mock()
        self.window.set_busy = Mock()
        item = Mock()
        item.data.return_value = "lan:peer"

        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: [cable, wifi]):
            self.window.device_clicked(item)

        self.window.network.send_files.assert_called_once_with(
            cable, ["file"], expected_public_key="key", local_address="169.254.10.2"
        )

    def test_transfer_waits_for_address_then_resumes_from_fresh_route(self):
        peer = app.DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer", "key")
        peer.supports_wifi_direct = False
        fresh = app.DiscoveredPeer("service", "169.254.52.43", 43123, "peer", "Peer", "key")
        fresh.local_interface = "169.254.37.44"
        self.window.lan_peers = {"peer": peer}
        self.window.discovery = Mock()
        self.window.discovery.routes_for.return_value = [peer]
        self.window.store.rank_endpoints.side_effect = lambda _id, endpoints: endpoints
        self.window.workflow_active = False
        self.window.set_transfer_transport = Mock()
        item = Mock()
        item.data.return_value = "lan:peer"
        with patch.object(app, "rank_lan_routes", side_effect=[[], [fresh]]):
            self.window.device_clicked(item)
            self.window.network.send_files.assert_not_called()
            self.assertTrue(self.window._waiting_lan)
            self.window.retry_waiting_transfer()
        self.window.network.send_files.assert_called_once_with(
            fresh, ["file"], expected_public_key="key", local_address="169.254.37.44")
        self.assertFalse(self.window._waiting_lan)

    def test_available_wifi_direct_can_start_while_lan_initializes(self):
        peer = app.DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer", "key")
        peer.supports_wifi_direct = True
        self.window.lan_peers = {"peer": peer}
        self.window.discovery = Mock()
        self.window.discovery.routes_for.return_value = [peer]
        self.window.store.rank_endpoints.side_effect = lambda _id, endpoints: endpoints
        self.window.radio_peers = {"endpoint": {"device_id": "peer", "name": "Peer"}}
        self.window.workflow_active = False
        self.window.set_transfer_transport = Mock()
        item = Mock()
        item.data.return_value = "lan:peer"
        with patch.object(app, "rank_lan_routes", return_value=[]):
            self.window.device_clicked(item)
        self.window.radio.connect_wifi_direct.assert_called_once()
        self.window.network.send_files.assert_not_called()
        self.assertFalse(getattr(self.window, "_waiting_lan", False))

    def test_waiting_transfer_can_be_cancelled(self):
        self.window._waiting_lan = True
        self.window.reset_workflow = Mock()
        self.window.cancel_button = Mock()
        self.window.cancel_transfer()
        self.window.reset_workflow.assert_called_once_with()
        self.window.network.cancel_active_transfer.assert_not_called()

    def test_waiting_transfer_times_out_without_connecting(self):
        self.window._waiting_lan = True
        self.window._waiting_lan_deadline = 10
        self.window.selected_endpoint = {"route": "lan", "device_id": "peer"}
        self.window.finish_transfer = Mock()
        with patch.object(app.time, "monotonic", return_value=11):
            self.window.retry_waiting_transfer()
        self.window.finish_transfer.assert_called_once_with(False)
        self.window.network.send_files.assert_not_called()

    def test_lan_fallback_tries_distinct_apipa_endpoints_then_stops(self):
        first = app.DiscoveredPeer("peer", "169.254.83.107", 45000, "peer", "Laptop", "key")
        second = app.DiscoveredPeer("peer", "169.254.37.44", 45000, "peer", "Laptop", "key")
        first.local_interface = second.local_interface = "169.254.52.43"
        first.interface_index = second.interface_index = 3
        self.window.selected_endpoint = {"route": "lan", "device_id": "peer", "name": "Laptop",
                                         "supports_wifi_direct": False,
                                         "lan_routes": [first, second], "lan_route_index": 0}
        self.window.finish_transfer = Mock()
        failure = SimpleNamespace(succeeded=False, may_fallback=True, cancelled=False)
        self.window.finish_transfer_result(failure)
        self.window.network.send_files.assert_called_once_with(
            second, ["file"], expected_public_key="key", local_address="169.254.52.43")
        self.window.finish_transfer_result(failure)
        self.window.network.send_files.assert_called_once()
        self.window.finish_transfer.assert_called_once_with(False)

    def test_fallback_recalculates_route_after_network_change(self):
        old = app.DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer", "key")
        fresh = app.DiscoveredPeer("service", "169.254.52.43", 43123, "peer", "Peer", "key")
        fresh.local_interface = "169.254.37.44"
        self.window.discovery = Mock()
        self.window._current_lan_routes = Mock(return_value=[fresh])
        self.window.selected_endpoint = {"route": "lan", "device_id": "peer", "name": "Peer",
                                         "lan_routes": [old], "lan_route_index": 0,
                                         "lan_attempted": {(old.host, old.port)}}
        failure = SimpleNamespace(succeeded=False, may_fallback=True, cancelled=False)
        self.window.finish_transfer_result(failure)
        self.window.network.send_files.assert_called_once_with(
            fresh, ["file"], expected_public_key="key", local_address="169.254.37.44")
        self.assertEqual(self.window._current_lan_routes.call_count, 1)

    def test_accepted_offer_failure_does_not_try_another_endpoint(self):
        self.window.selected_endpoint = {"route": "lan", "lan_routes": [Mock(), Mock()],
                                         "lan_route_index": 0}
        self.window.finish_transfer = Mock()
        failure = SimpleNamespace(succeeded=False, may_fallback=False, cancelled=False)
        self.window.finish_transfer_result(failure)
        self.window.network.send_files.assert_not_called()
        self.window.finish_transfer.assert_called_once_with(False)

    def test_radio_startup_failure_does_not_reset_lan_transfer(self):
        self.window.selected_endpoint = {"route": "lan", "device_id": "peer"}
        self.window.reset_workflow = Mock()
        self.window.handle_radio_event({"event": "fatal", "phase": "wifi_direct_startup",
                                        "message": "publisher timed out"})
        self.assertFalse(self.window.radio_ready)
        self.window.reset_workflow.assert_not_called()
        self.window.network.cancel_active_transfer.assert_not_called()

    def test_confirmed_transport_badge_updates_after_lan_fallback(self):
        self.window.transport_badge = Mock()
        self.window.palette = Mock()
        self.window.palette.return_value.color.return_value.lightness.return_value = 200
        self.window._network_problem = True
        self.window.set_transfer_transport(None)
        self.window.transport_badge.hide.assert_called_once()
        self.window.set_transfer_transport(app.TransportMethod.LAN)
        self.window.transport_badge.setText.assert_called_with("Via LAN")
        self.window.set_transfer_transport(app.TransportMethod.ETHERNET)
        self.window.transport_badge.setText.assert_called_with("Via Ethernet")
        self.assertFalse(self.window._network_problem)

    def test_sender_progress_shows_speed_and_remaining_time(self):
        for name in ("receive_file_label", "receive_summary_label", "receive_rate_label",
                     "receive_details"):
            setattr(self.window, name, Mock())
        progress = SimpleNamespace(percent=62, direction="send", current_file="large-test.bin",
                                   file_index=1, total_files=1, files_completed=0,
                                   bytes_transferred=620, total_bytes=1000,
                                   bytes_per_second=74_200_000, eta_seconds=8)
        self.window.update_progress(progress)
        self.window.receive_file_label.setText.assert_called_with("Sending large-test.bin  ·  File 1 of 1")
        self.assertIn("8", self.window.receive_rate_label.setText.call_args.args[0])

    def test_offline_trusted_device_can_be_revoked(self):
        item = Mock()
        item.data.side_effect = lambda role: {
            app.DEVICE_TRUSTED_ROLE: True,
            app.DEVICE_ID_ROLE: "peer",
        }.get(role)
        self.window.devices = Mock()
        self.window.devices.itemAt.return_value = item
        menu = Mock()
        rename_action, revoke_action = object(), object()
        menu.addAction.side_effect = [rename_action, revoke_action]
        menu.exec.return_value = revoke_action
        app.QMessageBox.Yes = 1
        app.QMessageBox.No = 2
        app.QMessageBox.question = Mock(return_value=1)
        with patch.object(app, "QMenu", return_value=menu):
            self.window.show_device_menu(Mock())
        self.window.store.revoke_trust.assert_called_once_with("peer")
        self.window.refresh_nearby_devices.assert_called_once_with()

    def test_receive_progress_populates_live_details(self):
        for name in ("receive_file_label", "receive_summary_label", "receive_rate_label",
                     "receive_details"):
            setattr(self.window, name, Mock())
        progress = SimpleNamespace(
            direction="receive", percent=50, current_file="movie.mp4", file_index=2,
            total_files=4, files_completed=1, bytes_transferred=512,
            total_bytes=1024, bytes_per_second=256, eta_seconds=2,
        )
        app.MainWindow.update_progress(self.window, progress)
        self.window.progress.setValue.assert_called_once_with(50)
        self.window.receive_file_label.setText.assert_called_once_with(
            "Receiving movie.mp4  ·  File 2 of 4"
        )
        self.window.receive_summary_label.setText.assert_called_once_with(
            "1 of 4 files complete  ·  512 B of 1.0 KB  ·  50%"
        )
        self.window.receive_rate_label.setText.assert_called_once_with(
            "256 B/s  ·  2s remaining"
        )
        self.window.receive_details.show.assert_called_once_with()

    def test_receive_status_has_ready_and_busy_states(self):
        self.window.receive_status = Mock()
        app.MainWindow.update_receive_status(self.window, "ready")
        self.window.receive_status.setText.assert_called_with("●  Ready to receive")
        app.MainWindow.update_receive_status(self.window, "busy")
        self.window.receive_status.setText.assert_called_with("●  Transfer in progress")

    def test_trusted_device_can_be_renamed(self):
        item = Mock()
        item.data.side_effect = lambda role: {
            app.DEVICE_TRUSTED_ROLE: True,
            app.DEVICE_ID_ROLE: "peer",
        }.get(role)
        self.window.devices = Mock()
        self.window.devices.itemAt.return_value = item
        self.window.store.peer.return_value = {"name": "Office Laptop"}
        menu = Mock()
        rename_action, revoke_action = object(), object()
        menu.addAction.side_effect = [rename_action, revoke_action]
        menu.exec.return_value = rename_action
        app.QInputDialog.getText = Mock(return_value=("Harsh's PC", True))
        with patch.object(app, "QMenu", return_value=menu):
            self.window.show_device_menu(Mock())
        self.window.store.rename_peer.assert_called_once_with("peer", "Harsh's PC")
        self.window.refresh_nearby_devices.assert_called_once_with()

    def test_current_device_profile_name_updates_live_services(self):
        previous = Mock(display_name="Old Name")
        updated = Mock(display_name="My Laptop")
        self.window.identity = previous
        self.window.profile_name = Mock()
        self.window.discovery = Mock()
        self.window.radio = Mock()
        self.window.workflow_active = False
        self.window.receiving = False
        app.QInputDialog.getText = Mock(return_value=("My Laptop", True))
        app.update_display_name = Mock(return_value=updated)
        app.MainWindow.edit_profile(self.window)
        self.assertIs(self.window.identity, updated)
        self.assertIs(self.window.network.identity, updated)
        self.window.profile_name.setText.assert_called_once_with("My Laptop")
        self.window.discovery.update_display_name.assert_called_once_with("My Laptop")
        self.window.radio.update_display_name.assert_called_once_with("My Laptop")

    def test_cancel_without_active_socket_resets_radio_negotiation(self):
        self.window.cancel_button = Mock()
        self.window.network.cancel_active_transfer.return_value = False
        self.window.reset_workflow = Mock()
        app.MainWindow.cancel_transfer(self.window)
        self.window.cancel_button.setEnabled.assert_called_once_with(False)
        self.window.network.cancel_active_transfer.assert_called_once_with()
        self.window.reset_workflow.assert_called_once_with()

    def test_auto_accepted_receive_enters_busy_state(self):
        self.window.workflow_active = False
        self.window.receiving = False
        app.MainWindow.begin_receive(self.window)
        self.assertTrue(self.window.receiving)
        self.window.set_busy.assert_called_once_with(True)

    def test_receive_completion_is_shown_after_workflow_reset(self):
        self.window.receiving = True
        self.window.reset_workflow = Mock()
        completion = SimpleNamespace(
            file_count=2,
            sender_name="Office Laptop",
            destination=r"C:\Users\User\Downloads\Local Secure Share\Office Laptop",
        )

        app.MainWindow.finish_receive(self.window, completion)

        self.window.reset_workflow.assert_called_once_with(reset_link=False)
        self.window.status.setText.assert_called_once_with(
            "Received 2 files from Office Laptop. Saved to "
            r"C:\Users\User\Downloads\Local Secure Share\Office Laptop."
        )

    def test_successful_send_shows_file_and_elapsed_time(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.pdf"
            path.write_bytes(b"content")
            self.window.paths = [path]
            self.window.selected_endpoint = {"name": "Office Laptop"}
            self.window.send_started_at = 10.0
            self.window.finish_transfer = Mock()
            app.QMessageBox.information = Mock()

            with patch.object(app.time, "monotonic", return_value=14.2):
                app.MainWindow.finish_transfer_result(
                    self.window, SimpleNamespace(succeeded=True)
                )

        app.QMessageBox.information.assert_called_once_with(
            self.window,
            "Files sent",
            "report.pdf (7 B) sent to Office Laptop in 4 seconds.",
        )
        self.window.finish_transfer.assert_called_once_with(True)

    def test_failed_send_does_not_show_success_popup(self):
        self.window.finish_transfer = Mock()
        app.QMessageBox.information = Mock()
        result = SimpleNamespace(succeeded=False, cancelled=True)

        app.MainWindow.finish_transfer_result(self.window, result)

        app.QMessageBox.information.assert_not_called()
        self.window.finish_transfer.assert_called_once_with(False)

    def test_refresh_animation_restores_button(self):
        self.window.refresh_in_progress = True
        self.window.refresh_animation_timer = Mock()
        self.window.refresh_button = Mock()
        self.window.refresh_base_icon = object()
        self.window.workflow_active = False
        self.window.receiving = False
        app.MainWindow.finish_refresh_animation(self.window)
        self.assertFalse(self.window.refresh_in_progress)
        self.window.refresh_animation_timer.stop.assert_called_once_with()
        self.window.refresh_button.setIcon.assert_called_once_with(self.window.refresh_base_icon)
        self.window.refresh_button.setEnabled.assert_called_once_with(True)
