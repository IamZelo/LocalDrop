import base64
import logging
import time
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
        peer.public_key = "key"
        self.window.lan_peers = {"peer": peer}
        self.window.candidate_peers = {"peer": peer}
        route = Mock(public_key="key")
        self.window._verified_routes = {"peer": {("192.168.1.22", 43123): (route, time.monotonic())}}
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
        self.window.candidate_peers = {"peer": peer}
        self.window._candidate_lan_routes = Mock(return_value=[route])
        self.window.prune_nearby_devices()
        self.window.discovery.prune.assert_called_once_with()
        self.window.network.sync_lan_routes.assert_called_once_with([route])

    def _availability_peer(self):
        peer = app.DiscoveredPeer("service", "169.254.52.43", 43123, "peer", "Peer", "key")
        peer.local_interface = "169.254.37.44"
        peer.interface_index = 3
        peer.capabilities = frozenset({"lan", "readiness_probe_v1"})
        self.window.discovery = Mock(generation=0, transitioning=False)
        self.window.discovery.routes_for.return_value = [peer]
        self.window.store.rank_endpoints.side_effect = lambda _id, endpoints: endpoints
        self.window.workflow_active = False
        return peer

    def test_mdns_candidate_stays_hidden_until_verified(self):
        peer = self._availability_peer()
        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: routes):
            self.window.handle_discovery({"peers": [peer], "generation": 0,
                                          "transitioning": False, "reason": "updated"})
        self.assertIn("peer", self.window.candidate_peers)
        self.assertEqual(self.window.lan_peers, {})
        self.window._verification_pool.submit.assert_called_once()
        self.window.network.sync_lan_routes.assert_called_once_with([peer])

    def test_successful_verification_publishes_peer_and_failure_does_not(self):
        peer = self._availability_peer()
        self.window.candidate_peers = {"peer": peer}
        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: routes):
            self.window.handle_peer_verification({"generation": 0, "device_id": "peer",
                                                  "route": peer, "verified": False})
            self.assertEqual(self.window.lan_peers, {})
            self.window.handle_peer_verification({"generation": 0, "device_id": "peer",
                                                  "route": peer, "verified": True})
        self.assertEqual(self.window.lan_peers, {"peer": peer})
        self.window.refresh_nearby_devices.assert_called_once()

    def test_preferred_probe_success_skips_lower_priority_route(self):
        preferred = self._availability_peer()
        alternate = app.DiscoveredPeer("other", "192.168.1.22", 43123, "peer", "Peer", "key")
        self.window.network.verify_route.return_value = True
        self.window._verify_peer_routes(0, "peer", [preferred, alternate])
        self.window.network.verify_route.assert_called_once_with(preferred)

    def test_failed_endpoint_backoff_keeps_alternate_and_resets_on_network_change(self):
        preferred = self._availability_peer()
        alternate = app.DiscoveredPeer("other", "192.168.1.22", 43123, "peer", "Peer", "key")
        self.window.candidate_peers = {"peer": preferred}
        self.window.handle_peer_verification({"generation": 0, "device_id": "peer",
                                              "route": preferred, "verified": False})
        key = ("peer", preferred.host, preferred.port)
        self.assertGreater(self.window._endpoint_probe_retry_at[key], time.monotonic())
        self.window._candidate_lan_routes = Mock(return_value=[preferred, alternate])
        self.window._schedule_peer_verifications()
        self.assertEqual(self.window._verification_pool.submit.call_args.args[-1], [alternate])
        self.window.discovery.generation = 1
        self.window.discovery.transitioning = True
        with patch.object(app, "rank_lan_routes", return_value=[]), patch.object(
            app, "adapter_states", return_value=[]
        ):
            self.window.handle_discovery({"peers": [], "generation": 1,
                                          "transitioning": True, "reason": "transition",
                                          "changed_interfaces": {3}})
        self.assertEqual(self.window._endpoint_probe_retry_at, {})

    def test_old_discovery_and_probe_results_cannot_restore_availability(self):
        peer = self._availability_peer()
        self.window.discovery.generation = 1
        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: routes):
            self.window.handle_discovery({"peers": [peer], "generation": 0,
                                          "transitioning": False, "reason": "updated"})
            self.window.handle_peer_verification({"generation": 0, "device_id": "peer",
                                                  "route": peer, "verified": True})
        self.assertEqual(self.window.candidate_peers, {})
        self.assertEqual(self.window.lan_peers, {})

    def test_network_change_hides_affected_peer_but_keeps_other_interface(self):
        peer = self._availability_peer()
        wifi = app.DiscoveredPeer("service", "192.168.1.22", 43123, "wifi", "Wi-Fi Peer", "key2")
        wifi.local_interface = "192.168.1.19"
        wifi.interface_index = 8
        now = time.monotonic()
        self.window.candidate_peers = {"peer": peer, "wifi": wifi}
        self.window.lan_peers = dict(self.window.candidate_peers)
        self.window._verified_routes = {
            "peer": {(peer.host, peer.port): (peer, now)},
            "wifi": {(wifi.host, wifi.port): (wifi, now)},
        }
        self.window.discovery.generation = 1
        self.window.discovery.transitioning = True
        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: routes), patch.object(
            app, "adapter_states", return_value=[]
        ):
            self.window.handle_discovery({"peers": [], "generation": 1,
                                          "transitioning": True, "reason": "transition",
                                          "changed_interfaces": {3}})
        self.assertEqual(set(self.window.lan_peers), {"wifi"})
        self.assertNotIn("peer", self.window._verified_routes)

    def test_failed_transfer_preflight_hides_peer_and_waits(self):
        peer = self._availability_peer()
        self.window.workflow_active = True
        self.window.candidate_peers = {"peer": peer}
        self.window.lan_peers = {"peer": peer}
        self.window._verified_routes = {"peer": {(peer.host, peer.port): (peer, time.monotonic())}}
        self.window.selected_endpoint = {"route": "lan", "device_id": "peer", "name": "Peer",
                                         "supports_wifi_direct": False, "lan_attempted": set()}
        self.window._preflight_pending = True
        self.window._candidate_lan_routes = Mock(return_value=[peer])
        self.window.handle_peer_verification({"preflight": True, "generation": 0,
                                              "attempt_id": self.window.attempt_id,
                                              "route": peer, "verified": False})
        self.window.network.send_files.assert_not_called()
        self.assertEqual(self.window.lan_peers, {})
        self.assertTrue(self.window._waiting_lan)

    def test_cancelled_preflight_result_cannot_start_transfer(self):
        peer = self._availability_peer()
        self.window.workflow_active = True
        self.window._preflight_pending = True
        self.window._show_final_transfer = Mock()
        self.window.finish_transfer = Mock()
        self.window.cancel_button = Mock()
        self.window.cancel_transfer()
        self.window.handle_peer_verification({"preflight": True, "generation": 0,
                                              "attempt_id": self.window.attempt_id,
                                              "route": peer, "verified": True})
        self.window.network.send_files.assert_not_called()
        self.window.finish_transfer.assert_called_once_with(False)

    def test_affected_network_change_waits_after_unaccepted_send(self):
        peer = self._availability_peer()
        self.window.workflow_active = True
        self.window.selected_endpoint = {"route": "lan", "device_id": "peer", "name": "Peer",
                                         "lan_attempted": {(peer.host, peer.port)}}
        self.window._active_lan_route = peer
        self.window._preflight_pending = False
        self.window.network.interrupt_unaccepted_send.return_value = True
        self.window.discovery.generation = 1
        self.window.discovery.transitioning = True
        self.window._show_final_transfer = Mock()
        with patch.object(app, "rank_lan_routes", return_value=[]), patch.object(
            app, "adapter_states", return_value=[]
        ):
            self.window.handle_discovery({"peers": [], "generation": 1,
                                          "transitioning": True, "reason": "transition",
                                          "changed_interfaces": {3}})
        self.assertTrue(self.window._network_retry_pending)
        self.window.network.interrupt_unaccepted_send.assert_called_once()
        self.window.finish_transfer_result(SimpleNamespace(transfer_id="send", succeeded=False, cancelled=True))
        self.assertTrue(self.window._waiting_lan)
        self.window._show_final_transfer.assert_not_called()
        self.assertEqual(self.window.selected_endpoint["lan_attempted"], set())

    def setUp(self):
        self.window = object.__new__(app.MainWindow)
        w = self.window
        for name in ("network", "store", "status", "progress", "radio", "scan_timer", "radio_status", "identity",
                     "receive_file_label", "receive_summary_label", "receive_rate_label", "final_state_label",
                     "transfer_duration_label",
                     "dismiss_button", "open_folder_button", "cancel_button", "transport_badge", "downloads_button",
                     "idle_transfer_icon", "idle_transfer_separator", "transfer_separator"):
            setattr(w, name, Mock())
        w.store.peer.return_value = None
        w.receive_file_label.fontMetrics.return_value.horizontalAdvance.return_value = 100
        w.palette = Mock()
        w.palette.return_value.color.return_value.lightness.return_value = 200
        w.identity.device_id = "self"
        w.workflow_active = True
        w.receiving = False
        w.incoming_radio_id = "endpoint"
        w.receive_offer_active = False
        w.send_started = False
        w.send_started_at = None
        w._receive_started_at = None
        w._receive_info = {}
        w._last_progress = None
        w._panel_mode = "active"
        w._cancel_requested = False
        w._network_retry_pending = False
        w._selections = []
        w._selection_pending = False
        w._send_transfer_id = "send"
        w._receive_transfer_id = None
        w._retired_receives = set()
        w._incoming_request_id = None
        w._session_bytes = {"send": 0, "receive": 0}
        w._counted_transfers = set()
        w._final_folder = None
        w.attempt_id = "attempt"
        w.pending_radio_id = "endpoint"
        w.pending_peer = None
        w.paths = ["file"]
        w.radio_peers = {}
        w.candidate_peers = {}
        w.lan_peers = {}
        w._availability_generation = 0
        w._availability_grace_until = 0.0
        w._verified_routes = {}
        w._verification_pending = set()
        w._verification_retry_at = {}
        w._verification_failures = {}
        w._endpoint_probe_failures = {}
        w._endpoint_probe_retry_at = {}
        w._last_ranked_routes = {}
        w._verification_pool = Mock()
        w._closing = False
        w.application_status = Mock()
        w.discovery = None
        w._discovery_start_failed = False
        w._active_warnings = {}
        w._dismissed_warnings = set()
        w._render_application_warnings = Mock()
        w._radio_scan_failed = False
        w._network_problem = False
        w._last_ethernet_state = None
        w._waiting_warned = False
        w._managed_rules_known = False
        w.identity.fallback_storage = False
        w.radio_status.text.return_value = ""
        w._waiting_lan = False
        w.bridge = Mock()
        w.receive_details = Mock()
        w.receive_details.isVisible.return_value = False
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
        self.window.discovery.generation = 0
        self.window.discovery.routes_for.return_value = [wifi, cable]
        self.window.store.rank_endpoints.side_effect = lambda _id, endpoints: endpoints
        self.window.workflow_active = False
        self.window.set_transfer_transport = Mock()
        self.window.set_busy = Mock()
        item = Mock()
        item.data.return_value = "lan:peer"

        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: [cable, wifi]):
            self.window._verified_routes = {"peer": {(cable.host, cable.port): (cable, time.monotonic())}}
            self.window.device_clicked(item)
            self.window.handle_peer_verification({"preflight": True, "generation": 0,
                                                  "attempt_id": self.window.attempt_id,
                                                  "route": cable, "verified": True})

        self.window.network.send_files.assert_called_once_with(
            cable, ["file"], expected_public_key="key", local_address="169.254.10.2",
            transfer_id=self.window._send_transfer_id
        )

    def test_transfer_waits_for_address_then_resumes_from_fresh_route(self):
        peer = app.DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer", "key")
        peer.supports_wifi_direct = False
        fresh = app.DiscoveredPeer("service", "169.254.52.43", 43123, "peer", "Peer", "key")
        fresh.local_interface = "169.254.37.44"
        self.window.lan_peers = {"peer": peer}
        self.window.discovery = Mock()
        self.window.discovery.generation = 0
        self.window.discovery.routes_for.return_value = [peer]
        self.window.store.rank_endpoints.side_effect = lambda _id, endpoints: endpoints
        self.window.workflow_active = False
        self.window.set_transfer_transport = Mock()
        item = Mock()
        item.data.return_value = "lan:peer"
        self.window._current_lan_routes = Mock(side_effect=[[], [fresh]])
        with patch.object(app, "rank_lan_routes", side_effect=lambda routes: routes):
            self.window.device_clicked(item)
            self.window.network.send_files.assert_not_called()
            self.assertTrue(self.window._waiting_lan)
            self.window.retry_waiting_transfer()
            self.window.discovery.routes_for.return_value = [fresh]
            self.window.handle_peer_verification({"preflight": True, "generation": 0,
                                                  "attempt_id": self.window.attempt_id,
                                                  "route": fresh, "verified": True})
        self.window.network.send_files.assert_called_once_with(
            fresh, ["file"], expected_public_key="key", local_address="169.254.37.44",
            transfer_id=self.window._send_transfer_id)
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
        self.window._current_lan_routes = Mock(return_value=[])
        with patch.object(app, "rank_lan_routes", return_value=[]):
            self.window.device_clicked(item)
        self.window.radio.connect_wifi_direct.assert_called_once()
        self.window.network.send_files.assert_not_called()
        self.assertFalse(getattr(self.window, "_waiting_lan", False))

    def test_radio_advertisement_is_candidate_not_online(self):
        self.window.devices = Mock()
        self.window.device_instruction = Mock()
        self.window._add_device_section = Mock()
        self.window._add_empty_device_row = Mock()
        self.window._add_device_row = Mock()
        self.window.store.peers.return_value = []
        self.window.radio_peers = {"endpoint": {"device_id": "peer", "name": "Peer"}}
        self.window.refresh_nearby_devices = app.MainWindow.refresh_nearby_devices.__get__(self.window)
        self.window.refresh_nearby_devices()
        rows = [call.args[0] for call in self.window._add_device_row.call_args_list]
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["online"])
        self.assertTrue(rows[0]["candidate"])
        self.window._add_device_section.assert_not_called()

    def test_online_devices_precede_candidates_and_offline_devices(self):
        self.window.devices = Mock()
        self.window.device_instruction = Mock()
        self.window._add_device_row = Mock()
        self.window._add_device_section = Mock()
        self.window.store.peers.return_value = [
            {"device_id": "offline", "name": "Offline", "alias": "Saved name"}]
        self.window.lan_peers = {"online": app.DiscoveredPeer(
            "service", "192.168.1.2", 43123, "online", "Online", physical_ethernet=True)}
        self.window.radio_peers = {"endpoint": {"device_id": "candidate", "name": "Candidate"}}
        self.window.refresh_nearby_devices = app.MainWindow.refresh_nearby_devices.__get__(self.window)
        self.window.refresh_nearby_devices()
        rows = [call.args[0] for call in self.window._add_device_row.call_args_list]
        self.assertEqual([row["device_id"] for row in rows], ["online", "candidate", "offline"])
        self.assertEqual([row["detail"] for row in rows], ["LAN", "Wi-Fi Direct", ""])
        self.assertEqual(rows[-1]["name"], "Saved name")
        self.assertIsNone(rows[-1]["target"])
        self.window._add_device_section.assert_called_once_with("Offline")

    def test_idle_status_reports_network_failure_and_recovery(self):
        self.window.workflow_active = False
        self.window.discovery = Mock()
        self.window.lan_peers = {"peer": Mock()}
        self.window._network_problem = True
        self.window._update_network_status(False)
        self.assertIn("failed", self.window.status.setText.call_args.args[0])
        self.window._network_problem = False
        self.window._update_network_status(False)
        self.assertIn("ready", self.window.status.setText.call_args.args[0])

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
        self.window._start_transfer_preflight = Mock()
        failure = SimpleNamespace(transfer_id="send", succeeded=False, may_fallback=True, cancelled=False)
        self.window.finish_transfer_result(failure)
        self.window._start_transfer_preflight.assert_called_once_with(second)
        self.window._send_transfer_id = "retry"
        failure.transfer_id = "retry"
        self.window.finish_transfer_result(failure)
        self.window.network.send_files.assert_not_called()
        self.window.finish_transfer.assert_called_once_with(False)

    def test_fallback_recalculates_route_after_network_change(self):
        old = app.DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer", "key")
        fresh = app.DiscoveredPeer("service", "169.254.52.43", 43123, "peer", "Peer", "key")
        fresh.local_interface = "169.254.37.44"
        self.window.discovery = Mock()
        self.window._current_lan_routes = Mock(return_value=[fresh])
        self.window._start_transfer_preflight = Mock()
        self.window.selected_endpoint = {"route": "lan", "device_id": "peer", "name": "Peer",
                                         "lan_routes": [old], "lan_route_index": 0,
                                         "lan_attempted": {(old.host, old.port)}}
        failure = SimpleNamespace(transfer_id="send", succeeded=False, may_fallback=True, cancelled=False)
        self.window.finish_transfer_result(failure)
        self.window._start_transfer_preflight.assert_called_once_with(fresh)
        self.assertEqual(self.window._current_lan_routes.call_count, 1)

    def test_accepted_offer_failure_does_not_try_another_endpoint(self):
        self.window.selected_endpoint = {"route": "lan", "lan_routes": [Mock(), Mock()],
                                         "lan_route_index": 0}
        self.window.finish_transfer = Mock()
        failure = SimpleNamespace(transfer_id="send", succeeded=False, may_fallback=False, cancelled=False)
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

    def test_late_transfer_callbacks_do_not_update_or_retry_during_shutdown(self):
        w = self.window
        w._closing = True
        w._network_retry_pending = True
        w._wait_for_lan_route = Mock()
        w._show_sender_failure = Mock()
        w.update_transfer_activity(app.TransferActivity("send", "send", app.TransferPhase.CONNECT))
        w.finish_transfer_result(SimpleNamespace(transfer_id="send", cancelled=True))
        w.final_state_label.setText.assert_not_called()
        w._wait_for_lan_route.assert_not_called()
        w._show_sender_failure.assert_not_called()

    def test_confirmed_transport_badge_updates_after_lan_fallback(self):
        self.window.transport_badge = Mock()
        self.window.palette = Mock()
        self.window.palette.return_value.color.return_value.lightness.return_value = 200
        self.window._network_problem = True
        self.window.set_transfer_transport(None)
        self.window.transport_badge.hide.assert_called_once()
        self.window.set_transfer_transport(app.TransportMethod.LAN)
        self.window.transport_badge.setText.assert_called_with("LAN")
        self.window.set_transfer_transport(app.TransportMethod.ETHERNET)
        self.window.transport_badge.setText.assert_called_with("Ethernet")
        self.assertFalse(self.window._network_problem)

    def test_sender_progress_shows_speed_and_remaining_time(self):
        for name in ("receive_file_label", "receive_summary_label", "receive_rate_label",
                     "receive_details"):
            setattr(self.window, name, Mock())
        progress = SimpleNamespace(percent=62, direction="send", transfer_id="send", current_file="large-test.bin",
                                   file_index=1, total_files=1, files_completed=0,
                                   bytes_transferred=620, total_bytes=1000,
                                   bytes_per_second=74_200_000, eta_seconds=8)
        self.window.update_progress(progress)
        self.window.receive_file_label.setText.assert_not_called()
        self.window.receive_rate_label.setText.assert_called_with("70.8 MB/s")
        self.assertIn("8", self.window.transfer_duration_label.setText.call_args.args[0])

    def test_activity_uses_only_the_current_transfer_id_and_direction(self):
        window = self.window
        for phase, label in (
            (app.TransferPhase.MANIFEST, "Preparing files and checksums…"),
            (app.TransferPhase.CONNECT, "Connecting…"),
            (app.TransferPhase.APPROVAL, "Waiting for receiver approval…"),
            (app.TransferPhase.STREAM, "Transferring…"),
            (app.TransferPhase.VERIFY, "Verifying…"),
        ):
            window.update_transfer_activity(app.TransferActivity("send", "send", phase))
            window.final_state_label.setText.assert_called_with(label)
        window.final_state_label.reset_mock()
        window.update_transfer_activity(app.TransferActivity("older", "send", app.TransferPhase.APPROVAL, "LAN"))
        window.update_transfer_activity(app.TransferActivity("send", "receive", app.TransferPhase.VERIFY))
        window.update_progress(SimpleNamespace(direction="send", transfer_id="older"))
        window.finish_transfer_result(SimpleNamespace(transfer_id="older", succeeded=True, transferred_bytes=50))
        window.finish_receive(SimpleNamespace(transfer_id="older", status="failed"))
        window.final_state_label.setText.assert_not_called()
        self.assertIsNone(window._last_progress)
        self.assertEqual(window._session_bytes, {"send": 0, "receive": 0})
        self.assertTrue(window.workflow_active)

    def test_stale_incoming_radio_event_cannot_change_current_transfer(self):
        window = self.window
        window.workflow_active = False
        window.receiving = True
        window._incoming_request_id = "current"
        window.handle_wifi_connected({**self.event, "attempt_id": None, "request_id": "old"})
        window.handle_radio_event({"event": "wifi_direct_connection_status", "status": "DISCONNECTED",
                                   "id": "endpoint", "request_id": "old"})
        window.network.register_link.assert_not_called()
        window.network.clear_links.assert_not_called()
        self.assertTrue(window.receiving)

    def test_live_progress_waits_for_integrity_before_100_percent(self):
        progress = SimpleNamespace(percent=100, direction="send", transfer_id="send", current_file="notes.txt",
                                   file_index=1, total_files=1, files_completed=1,
                                   bytes_transferred=100, total_bytes=100,
                                   bytes_per_second=50, eta_seconds=0)
        self.window.update_progress(progress)
        self.window.progress.setValue.assert_called_with(99)
        self.window.receive_summary_label.setText.assert_called_with("100 B / 100 B")

    def test_offline_trusted_device_can_be_revoked(self):
        self.window.store.peer.return_value = {"name": "Offline device", "blocked": False}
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
            direction="receive", transfer_id="receive", percent=50, current_file="movie.mp4", file_index=2,
            total_files=4, files_completed=1, bytes_transferred=512,
            total_bytes=1024, bytes_per_second=256, eta_seconds=2,
        )
        self.window.workflow_active = False
        self.window.receiving = True
        self.window._receive_transfer_id = "receive"
        app.MainWindow.update_progress(self.window, progress)
        self.window.progress.setValue.assert_called_once_with(50)
        self.window.receive_file_label.setText.assert_not_called()
        self.window.receive_summary_label.setText.assert_called_once_with("512 B / 1.0 KB  ·  1/4 files")
        self.window.receive_rate_label.setText.assert_called_once_with("256 B/s")
        self.window.transfer_duration_label.setText.assert_called_once_with("2s remaining")
        self.window.receive_details.show.assert_called_once_with()

    def test_application_status_follows_discovery_readiness_without_peers(self):
        w = self.window
        w._refresh_application_status()
        w.application_status.setAccessibleName.assert_called_with("Connecting")
        w.discovery = Mock(transitioning=False)
        w._refresh_application_status()
        w.application_status.setAccessibleName.assert_called_with("Ready")
        w.discovery.transitioning = True
        w._refresh_application_status()
        w.application_status.setAccessibleName.assert_called_with("Connecting")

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
        app.MainWindow.begin_receive(self.window, {"transfer_id": "receive"})
        self.assertTrue(self.window.receiving)
        self.window.set_busy.assert_called_once_with(True)

    def test_receive_completion_is_shown_after_workflow_reset(self):
        self.window.receiving = True
        self.window.reset_workflow = Mock()
        self.window._receive_transfer_id = "receive"
        completion = SimpleNamespace(
            transfer_id="receive", file_count=2, files=("one.txt", "two.txt"), total_bytes=12,
            received_bytes=12, status="completed", elapsed_seconds=4.0,
            stream_seconds=2.0, method=None,
            sender_name="Office Laptop",
            destination=r"C:\Users\User\Downloads\Local Secure Share\Office Laptop",
        )

        app.MainWindow.finish_receive(self.window, completion)

        self.window.reset_workflow.assert_called_once_with(reset_link=False)
        self.window.final_state_label.setText.assert_called_with("Completed")
        self.window.final_state_label.setToolTip.assert_called_with("Received from Office Laptop")
        self.window.open_folder_button.setVisible.assert_called_with(True)

    def test_session_counts_success_once_per_direction_and_transfer_id(self):
        self.window.finish_transfer = Mock()
        self.window._show_final_transfer = Mock()
        sent = SimpleNamespace(transfer_id="same", succeeded=True, transferred_bytes=7,
                               total_bytes=100, files=("file",), method=None)
        self.window._send_transfer_id = sent.transfer_id
        self.window.finish_transfer_result(sent)
        self.window.finish_transfer_result(sent)
        self.assertEqual(self.window._session_bytes["send"], 7)
        self.assertEqual(self.window._show_final_transfer.call_count, 1)
        self.window.workflow_active = False
        self.window.receiving = True
        self.window._receive_transfer_id = "same"
        self.window.reset_workflow = Mock(side_effect=lambda **_kwargs: setattr(self.window, "receiving", False))
        received = SimpleNamespace(status="completed", transfer_id="same", received_bytes=5,
                                   total_bytes=99, sender_name="Peer", destination="", files=())
        self.window.finish_receive(received)
        self.window.finish_receive(received)
        self.assertEqual(self.window._session_bytes, {"send": 7, "receive": 5})
        self.assertEqual(self.window._show_final_transfer.call_count, 2)
        failed = SimpleNamespace(transfer_id="failed", succeeded=False, cancelled=True,
                                 transferred_bytes=9, total_bytes=9)
        self.window.finish_transfer_result(failed)
        declined = SimpleNamespace(status="declined", transfer_id="declined", received_bytes=3,
                                   total_bytes=3, sender_name="Peer", destination="", files=())
        self.window.finish_receive(declined)
        self.assertEqual(self.window._session_bytes, {"send": 7, "receive": 5})

    def test_idle_restores_counters_after_result_dismissal(self):
        self.window.workflow_active = False
        self.window.receiving = False
        self.window._session_bytes = {"send": 23, "receive": 42}
        self.window.set_transfer_transport = Mock()
        self.window.discovery = None
        self.window._update_network_status = Mock()
        self.window.clear_completed_transfer()
        self.window.receive_file_label.setText.assert_called_with("No active transfers")
        self.window.final_state_label.hide.assert_called()
        self.window.receive_summary_label.setText.assert_called_with("↑ Sent 23 B")
        self.window.receive_rate_label.setText.assert_called_with("↓ Received 42 B")
        self.window.receive_details.show.assert_called()

    def test_nonblocking_warnings_stack_and_recur_after_resolution(self):
        w = self.window
        w.radio_ready = False
        w.show_transfer_message("LAN discovery unavailable: Startup failed")
        w.application_status.setAccessibleName.assert_called_with("Attention")
        w.application_status.setToolTip.assert_called_with("Nearby discovery is unavailable.")
        w.discovery = Mock(transitioning=False, info=SimpleNamespace(addresses=[b"local"]))
        w.identity.fallback_storage = True
        w.radio_status.text.return_value = "Wi-Fi Direct unavailable"
        w._refresh_application_status()
        w.application_status.setAccessibleName.assert_called_with("Ready")
        self.assertEqual(set(w._active_warnings), {"radio", "keychain"})
        w.dismiss_warning("radio")
        w._refresh_application_status()
        self.assertEqual(w._dismissed_warnings, {"radio"})
        self.assertIn("keychain", w._active_warnings)
        w.discovery.transitioning = True
        w._refresh_application_status()
        w.application_status.setAccessibleName.assert_called_with("Connecting")
        w.discovery.transitioning = False
        w.radio_status.text.return_value = "Wi-Fi Direct ready"
        w._refresh_application_status()
        self.assertEqual(set(w._active_warnings), {"keychain"})
        self.assertFalse(w._dismissed_warnings)
        w.identity.fallback_storage = False
        w._refresh_application_status()
        w.application_status.setAccessibleName.assert_called_with("Ready")
        w.application_status.setToolTip.assert_called_with("")
        w.radio_status.text.return_value = "Wi-Fi Direct unavailable"
        w._refresh_application_status()
        w.application_status.setAccessibleName.assert_called_with("Ready")
        self.assertEqual(set(w._active_warnings), {"radio"})

    def test_successful_send_keeps_details_without_popup(self):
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
                    self.window, SimpleNamespace(transfer_id="send", succeeded=True, files=("report.pdf",),
                                                 total_bytes=7, transferred_bytes=7,
                                                 elapsed_seconds=4.2, stream_seconds=2.0,
                                                 method=None)
                )

        app.QMessageBox.information.assert_not_called()
        self.window.progress.setValue.assert_called_with(100)
        self.window.receive_rate_label.setText.assert_called_with("Avg 4 B/s")
        self.window.transfer_duration_label.setText.assert_called_with("2.0 s")
        self.window.final_state_label.setText.assert_called_with("Completed")
        self.window.final_state_label.setToolTip.assert_called_with("Sent to Office Laptop")
        self.window.dismiss_button.show.assert_called_once_with()
        self.window.finish_transfer.assert_called_once_with(True)

    def test_failed_send_does_not_show_success_popup(self):
        self.window.finish_transfer = Mock()
        app.QMessageBox.information = Mock()
        result = SimpleNamespace(transfer_id="send", succeeded=False, cancelled=True)

        app.MainWindow.finish_transfer_result(self.window, result)

        app.QMessageBox.information.assert_not_called()
        self.window.final_state_label.setText.assert_called_with("Cancelled")
        self.window.finish_transfer.assert_called_once_with(False)

    def test_declined_send_keeps_zero_progress_and_reason(self):
        self.window.finish_transfer = Mock()
        self.window.set_transfer_transport = Mock()
        result = SimpleNamespace(transfer_id="send", succeeded=False, cancelled=False, may_fallback=False,
                                 phase="receiver_approval", message="Transfer declined",
                                 files=("notes.txt",), total_bytes=100,
                                 transferred_bytes=0, elapsed_seconds=3.0,
                                 stream_seconds=None, method="LAN")
        self.window.finish_transfer_result(result)
        self.window.final_state_label.setText.assert_called_with("Declined")
        self.window.progress.setValue.assert_called_with(0)
        self.window.finish_transfer.assert_called_once_with(False)

    def test_failed_verification_never_leaves_progress_at_100(self):
        self.window.finish_transfer = Mock()
        self.window.set_transfer_transport = Mock()
        result = SimpleNamespace(transfer_id="send", succeeded=False, cancelled=False, may_fallback=False,
                                 phase="receiver_verification", message="File integrity verification failed",
                                 files=("notes.txt",), total_bytes=100,
                                 transferred_bytes=100, elapsed_seconds=5.0,
                                 stream_seconds=2.0, method="Ethernet")
        self.window.finish_transfer_result(result)
        self.window.progress.setValue.assert_called_with(99)
        self.window.receive_summary_label.setText.assert_called_with("100 B / 100 B")
        self.window.final_state_label.setText.assert_called_with(
            "Failed: File integrity verification failed")

    def test_receiver_decline_keeps_inline_result(self):
        self.window.receiving = True
        self.window.reset_workflow = Mock()
        self.window.set_transfer_transport = Mock()
        self.window._receive_transfer_id = "receive"
        completion = SimpleNamespace(transfer_id="receive", status="declined", reason="Transfer declined",
                                     sender_name="Peer", files=("notes.txt",),
                                     total_bytes=100, received_bytes=0,
                                     elapsed_seconds=2.0, stream_seconds=None,
                                     method="LAN", destination="")
        self.window.finish_receive(completion)
        self.window.final_state_label.setText.assert_called_with("Declined")
        self.window.progress.setValue.assert_called_with(0)
        self.window.open_folder_button.setVisible.assert_called_with(False)

    def test_workflow_reset_keeps_last_transfer_details(self):
        self.window.file_list = Mock()
        self.window.set_transfer_transport = Mock()
        self.window.reset_transfer_details = Mock()
        self.window.set_busy = Mock()
        self.window.refresh_nearby_devices = Mock()
        self.window.reset_workflow(reset_link=False)
        self.window.reset_transfer_details.assert_not_called()
        self.window.set_transfer_transport.assert_not_called()
        self.window.set_busy.assert_called_with(False)

    def test_open_folder_uses_completed_receive_destination(self):
        self.window._final_folder = r"C:\Users\User\Downloads"
        self.window.open_final_folder()
        app.QUrl.fromLocalFile.assert_called_with(self.window._final_folder)
        app.QDesktopServices.openUrl.assert_called_once()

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
