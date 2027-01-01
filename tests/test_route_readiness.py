import unittest
from unittest.mock import patch

from secure_share.discovery import DiscoveredPeer
from secure_share.ethernet import AdapterState
from secure_share import route_readiness
from secure_share.route_readiness import rank_lan_routes


class RouteReadinessTests(unittest.TestCase):
    def test_route_decision_logs_only_when_source_changes(self):
        peer = DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer")
        states = [AdapterState("Wi-Fi", 8, 71, True, True,
                               (("192.168.1.19", 24), ("192.168.1.21", 24)))]
        route_readiness._route_log_state.clear()
        with patch.object(route_readiness.logger, "debug") as debug:
            rank_lan_routes([peer], states, lambda _host: "192.168.1.19")
            rank_lan_routes([peer], states, lambda _host: "192.168.1.19")
            rank_lan_routes([peer], states, lambda _host: "192.168.1.21")
        self.assertEqual(debug.call_count, 2)

    def test_windows_without_connected_interfaces_has_no_lan_candidate(self):
        peer = DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer")
        with patch.object(route_readiness.sys, "platform", "win32"):
            self.assertEqual(rank_lan_routes([peer], []), [])

    def test_physical_apipa_route_beats_vpn_selected_by_kernel(self):
        cable = DiscoveredPeer("service", "169.254.37.44", 43123, "peer", "Peer",
                               physical_ethernet=True)
        vpn = DiscoveredPeer("service", "169.254.83.107", 43123, "peer", "Peer")
        states = [AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),)),
                  AdapterState("VPN", 9, 53, True, False, (("169.254.10.10", 16),))]
        routes = rank_lan_routes([vpn, cable], states,
                                 lambda _host: "169.254.10.10")
        self.assertEqual([route.host for route in routes], [cable.host, vpn.host])
        self.assertEqual(routes[0].local_interface, "169.254.52.43")

    def test_old_router_endpoint_is_skipped_after_apipa_transition(self):
        old = DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer")
        states = [AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),))]
        self.assertEqual(rank_lan_routes([old], states, lambda _host: "169.254.52.43"), [])

    def test_unaffected_wifi_and_routed_virtual_interface_remain_usable(self):
        wifi = DiscoveredPeer("service", "192.168.1.22", 43123, "peer", "Peer")
        virtual = DiscoveredPeer("service", "172.20.176.2", 43123, "peer", "Peer")
        states = [AdapterState("Ethernet", 3, 6, False, True, ()),
                  AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.19", 24),)),
                  AdapterState("Virtual", 9, 6, True, False, (("172.20.176.1", 24),))]
        sources = {wifi.host: "192.168.1.19", virtual.host: "172.20.176.1"}
        routes = rank_lan_routes([virtual, wifi], states, sources.get)
        self.assertEqual([route.host for route in routes], [wifi.host, virtual.host])

    def test_link_local_endpoint_requires_link_local_source(self):
        peer = DiscoveredPeer("service", "169.254.37.44", 43123, "peer", "Peer")
        states = [AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.19", 24),))]
        self.assertEqual(rank_lan_routes([peer], states, lambda _host: "192.168.1.19"), [])
