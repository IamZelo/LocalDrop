import unittest
import socket
import threading
from unittest.mock import Mock, patch

from zeroconf import ServiceInfo

from secure_share import discovery
from secure_share.discovery import Discovery, DiscoveredPeer
from secure_share.ethernet import AdapterState, EthernetAddress
from secure_share.protocol import SERVICE_TYPE


class DiscoveryTests(unittest.TestCase):
    def test_stabilization_window_is_configurable_and_bounded(self):
        with patch.dict(discovery.os.environ, {"LOCALDROP_NETWORK_STABILIZE_SECONDS": "1.5"}):
            self.assertEqual(discovery.stabilization_seconds(), 1.5)
        with patch.dict(discovery.os.environ, {"LOCALDROP_NETWORK_STABILIZE_SECONDS": "60"}):
            self.assertEqual(discovery.stabilization_seconds(), 10.0)
    def test_startup_without_connected_address_does_not_advertise_stale_address(self):
        with patch.object(discovery, "adapter_states", return_value=[]):
            self.assertEqual(discovery._ipv4_addresses(), [socket.inet_aton("127.0.0.1")])

    def test_network_signature_tracks_cable_ip_and_wifi_changes(self):
        cable = AdapterState("Ethernet", 3, 6, True, True, ())
        apipa = AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),))
        wifi = AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.22", 24),))
        with patch.object(discovery, "adapter_states", side_effect=[[cable], [apipa], [apipa, wifi]]), patch.object(
            discovery, "_ipv4_addresses", return_value=[socket.inet_aton("127.0.0.1")]
        ):
            signatures = [Discovery.network_signature() for _ in range(3)]
        self.assertEqual(len(set(signatures)), 3)

    def test_network_signature_tracks_dhcp_apipa_and_reconnection(self):
        dhcp = AdapterState("Ethernet", 3, 6, True, True, (("192.168.1.19", 24),))
        apipa = AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),))
        disconnected = AdapterState("Ethernet", 3, 6, False, True, ())
        snapshots = [[dhcp], [disconnected], [apipa], [dhcp]]
        with patch.object(discovery, "adapter_states", side_effect=snapshots), patch.object(
            discovery, "_ipv4_addresses", return_value=[socket.inet_aton("127.0.0.1")]
        ), patch.object(discovery, "_default_route_source", return_value=None):
            signatures = [Discovery.network_signature() for _ in snapshots]
        self.assertNotEqual(signatures[0], signatures[1])
        self.assertNotEqual(signatures[1], signatures[2])
        self.assertNotEqual(signatures[2], signatures[3])
        self.assertEqual(signatures[0], signatures[3])

    def test_network_signature_tracks_default_route_change(self):
        wifi = AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.19", 24),))
        with patch.object(discovery, "adapter_states", return_value=[wifi]), patch.object(
            discovery, "_ipv4_addresses", return_value=[socket.inet_aton("192.168.1.19")]
        ), patch.object(discovery, "_default_route_source",
                        side_effect=["192.168.1.19", None]):
            self.assertNotEqual(Discovery.network_signature(), Discovery.network_signature())

    def test_ethernet_link_local_is_advertised(self):
        interface = EthernetAddress("169.254.10.2", 16, 12, "Ethernet")
        state = AdapterState("Ethernet", 12, 6, True, True, ((interface.address, 16),))
        with patch.object(discovery, "adapter_states", return_value=[state]):
            addresses = discovery._ipv4_addresses()
        self.assertIn(socket.inet_aton(interface.address), addresses)

    def test_snapshot_prefers_ethernet_and_marks_source_interface(self):
        peer_wifi = DiscoveredPeer("peer", "192.168.1.20", 45000, "device", "Peer")
        peer_cable = DiscoveredPeer("peer", "169.254.10.3", 45000, "device", "Peer",
                                    physical_ethernet=True)
        owner = object.__new__(Discovery)
        owner.peers = {"peer": {peer_wifi.host: peer_wifi, peer_cable.host: peer_cable}}
        interface = EthernetAddress("169.254.10.2", 16, 12, "Ethernet")
        with patch.object(discovery, "ethernet_addresses", return_value=[interface]):
            chosen = owner._snapshot()
        self.assertEqual(chosen[0].host, peer_cable.host)
        self.assertEqual(chosen[0].local_interface, interface.address)
        self.assertEqual(chosen[0].interface_index, 12)

    def test_peer_ethernet_hint_distinguishes_two_apipa_endpoints(self):
        info = Mock(port=45000, name="peer")
        info.properties = {b"id": b"device", b"name": b"Peer", b"key": b"eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg=",
                           b"v": b"1", b"eth": b"169.254.37.44"}
        info.parsed_scoped_addresses.return_value = ["169.254.83.107", "169.254.37.44"]
        peers = discovery.peers_from_service(info, "self")
        self.assertEqual([(peer.host, peer.physical_ethernet) for peer in peers],
                         [("169.254.83.107", False), ("169.254.37.44", True)])
        owner = object.__new__(Discovery)
        owner.peers = {"peer": {peer.host: peer for peer in peers}}
        with patch.object(discovery, "ethernet_addresses", return_value=[
            EthernetAddress("169.254.52.43", 16, 3, "Cable")
        ]):
            chosen = owner._snapshot()[0]
        self.assertEqual(chosen.host, "169.254.37.44")

    def test_dns_sd_service_label_fits_protocol_limit(self):
        label = SERVICE_TYPE.split(".", 1)[0].removeprefix("_")
        self.assertLessEqual(len(label.encode("utf-8")), 15)

    def test_profile_rename_replaces_immutable_service_info(self):
        discovery = object.__new__(Discovery)
        discovery.device_id = "device-id"
        discovery.display_name = "Old Name"
        discovery.port = 43123
        discovery.public_key = "public-key"
        discovery.capabilities = frozenset({"lan"})
        discovery.instance = f"LocalSecureShare-device-id.{SERVICE_TYPE}"
        discovery.server = "computer.local."
        discovery.registration_lock = threading.Lock()
        discovery.zc = Mock()
        discovery.info = ServiceInfo(
            SERVICE_TYPE, discovery.instance, port=discovery.port,
            properties={"id": discovery.device_id, "name": "Old Name", "v": "1",
                        "key": discovery.public_key, "cap": "lan"},
            server=discovery.server, addresses=[socket.inet_aton("192.168.1.2")],
        )
        previous = discovery.info

        discovery.update_display_name("New Name")

        self.assertIsNot(discovery.info, previous)
        self.assertEqual(discovery.info.properties[b"name"], b"New Name")
        self.assertEqual(discovery.display_name, "New Name")
        discovery.zc.update_service.assert_called_once_with(discovery.info)

    def test_network_change_recreates_sockets_and_clears_stale_routes(self):
        owner = object.__new__(Discovery)
        owner.registration_lock = threading.RLock()
        owner.lock = threading.Lock()
        owner._stop_monitor = threading.Event()
        owner._network_signature = ("old",)
        owner._pending_signature = None
        owner._pending_since = 0
        owner.network_signature = Mock(return_value=("new",))
        old_browser = owner.browser = Mock()
        old_zeroconf = owner.zc = Mock()
        owner.generation = 0
        owner.peers = {"old": {"host": Mock()}}
        owner.on_change = Mock()
        owner._registration_info = Mock(return_value=Mock())
        owner.display_name = "Owner"
        with patch.object(discovery, "Zeroconf") as zeroconf, patch.object(
            discovery, "ServiceBrowser") as browser, patch.object(
            discovery, "_ipv4_addresses", return_value=[socket.inet_aton("169.254.1.2")]
        ), patch.object(owner, "log_interfaces"):
            self.assertFalse(owner.poll_network_change(now=1))
            self.assertEqual(owner.generation, 1)
            self.assertFalse(owner.poll_network_change(now=2))
            self.assertTrue(owner.poll_network_change(now=4))
        old_browser.cancel.assert_called_once()
        old_zeroconf.close.assert_called_once()
        browser.assert_called_once()
        zeroconf.assert_called_once()
        self.assertEqual(owner.on_change.call_count, 2)
        self.assertEqual(owner.on_change.call_args_list, [unittest.mock.call([]),
                                                            unittest.mock.call([])])
        self.assertEqual(owner.peers, {})
        self.assertEqual(owner.generation, 1)
        owner.close()
        zeroconf.return_value.close.assert_called_once()

    def test_old_service_callback_is_ignored_after_transition_starts(self):
        owner = object.__new__(Discovery)
        owner.lock = threading.Lock()
        owner.peers = {}
        owner.generation = 1
        owner.on_change = Mock()
        peer = DiscoveredPeer("service", "169.254.52.43", 43123, "peer", "Peer")
        owner._update_service("service", [peer], generation=0)
        self.assertEqual(owner.peers, {})
        owner.on_change.assert_not_called()

    def test_waits_for_ipv4_but_restarts_after_bounded_timeout(self):
        owner = object.__new__(Discovery)
        owner.registration_lock = threading.RLock()
        owner.lock = threading.Lock()
        owner._stop_monitor = threading.Event()
        owner._network_signature = ("old",)
        owner._pending_signature = None
        owner._pending_since = 0
        owner.network_signature = Mock(return_value=("new",))
        owner.browser = Mock()
        owner.zc = Mock()
        owner.generation = 0
        owner.peers = {}
        owner.on_change = Mock()
        owner._registration_info = Mock(return_value=Mock())
        owner.display_name = "Owner"
        waiting = AdapterState("Ethernet", 3, 6, True, True, ())
        with patch.object(discovery, "adapter_states", return_value=[waiting]), patch.object(
            discovery, "Zeroconf"), patch.object(discovery, "ServiceBrowser"), patch.object(
            discovery, "_ipv4_addresses", return_value=[socket.inet_aton("127.0.0.1")]
        ), patch.object(owner, "log_interfaces"):
            self.assertFalse(owner.poll_network_change(now=1))
            self.assertTrue(owner.transitioning)
            self.assertFalse(owner.poll_network_change(now=10))
            self.assertTrue(owner.poll_network_change(now=22))
            self.assertFalse(owner.transitioning)

    def test_addressed_wifi_does_not_wait_for_unrelated_ethernet(self):
        owner = object.__new__(Discovery)
        owner.registration_lock = threading.RLock()
        owner.lock = threading.Lock()
        owner._stop_monitor = threading.Event()
        owner._network_signature = ("old",)
        owner._pending_signature = None
        owner._pending_since = 0
        owner.network_signature = Mock(return_value=("new",))
        owner.browser = Mock()
        owner.zc = Mock()
        owner.generation = 0
        owner.peers = {}
        owner.on_change = Mock()
        owner._registration_info = Mock(return_value=Mock())
        owner.display_name = "Owner"
        cable = AdapterState("Ethernet", 3, 6, True, True, ())
        wifi = AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.19", 24),))
        with patch.object(discovery, "adapter_states", return_value=[cable, wifi]), patch.object(
            discovery, "Zeroconf") as zeroconf, patch.object(discovery, "ServiceBrowser"), patch.object(
            discovery, "_ipv4_addresses", return_value=[socket.inet_aton("192.168.1.19")]
        ), patch.object(owner, "log_interfaces"):
            self.assertFalse(owner.poll_network_change(now=1))
            self.assertTrue(owner.poll_network_change(now=4))
        zeroconf.assert_called_once()

    def test_rapid_changes_debounce_to_one_restart(self):
        owner = object.__new__(Discovery)
        owner.registration_lock = threading.RLock()
        owner.lock = threading.Lock()
        owner._stop_monitor = threading.Event()
        owner._network_signature = ("old",)
        owner._pending_signature = None
        owner._pending_since = 0
        owner.network_signature = Mock(side_effect=[("new1",), ("new2",), ("new2",), ("new2",)])
        owner.browser = Mock()
        owner.zc = Mock()
        owner.generation = 0
        owner.peers = {}
        owner.on_change = Mock()
        owner._registration_info = Mock(return_value=Mock())
        owner.display_name = "Owner"
        with patch.object(discovery, "adapter_states", return_value=[]), patch.object(
            discovery, "Zeroconf") as zeroconf, patch.object(discovery, "ServiceBrowser"), patch.object(
            discovery, "_ipv4_addresses", return_value=[socket.inet_aton("169.254.1.2")]
        ), patch.object(owner, "log_interfaces"):
            self.assertFalse(owner.poll_network_change(now=1))
            self.assertFalse(owner.poll_network_change(now=2))
            self.assertFalse(owner.poll_network_change(now=3))
            self.assertTrue(owner.poll_network_change(now=5))
        zeroconf.assert_called_once()
        self.assertEqual(owner.on_change.call_count, 3)

    def test_reverted_change_clears_transition_without_restart(self):
        owner = object.__new__(Discovery)
        owner._network_signature = ("old",)
        owner._pending_signature = None
        owner._pending_since = 0
        owner.network_signature = Mock(side_effect=[("new",), ("old",)])
        owner.lock = threading.Lock()
        owner.peers = {}
        owner.listener = Mock()
        owner.generation = 0
        owner.on_change = Mock()
        owner.log_interfaces = Mock()
        with patch.object(discovery, "adapter_states", return_value=[]):
            self.assertFalse(owner.poll_network_change(now=1))
            self.assertTrue(owner.transitioning)
            self.assertFalse(owner.poll_network_change(now=2))
        self.assertFalse(owner.transitioning)
        self.assertEqual(owner.on_change.call_count, 2)


if __name__ == "__main__":
    unittest.main()
