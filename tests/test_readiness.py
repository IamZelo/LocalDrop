import unittest

from secure_share.ethernet import AdapterState
from secure_share.readiness import EthernetState, PeerState, assess


class ReadinessTests(unittest.TestCase):
    def test_missing_disconnected_and_initializing_adapters(self):
        cable = AdapterState("Ethernet", 3, 6, False, True, ())
        self.assertEqual(assess([]).ethernet, EthernetState.NO_ADAPTER)
        self.assertEqual(assess([cable]).ethernet, EthernetState.DISCONNECTED)
        self.assertFalse(assess([cable]).needs_assistance)
        waiting = AdapterState("Ethernet", 3, 6, True, True, ())
        report = assess([waiting])
        self.assertEqual(report.ethernet, EthernetState.WAITING_FOR_ADDRESS)
        self.assertTrue(report.needs_assistance)

    def test_apipa_and_dhcp_need_no_ip_configuration(self):
        for address, expected in (("169.254.52.43", EthernetState.APIPA),
                                  ("192.168.1.22", EthernetState.IPV4)):
            state = AdapterState("Ethernet", 3, 6, True, True, ((address, 16),))
            report = assess([state], peer_discovered=True)
            self.assertEqual(report.ethernet, expected)
            self.assertEqual(report.peer, PeerState.DISCOVERED)
            self.assertFalse(report.needs_assistance)
            self.assertEqual(assess([state], connection_succeeded=True).peer, PeerState.READY)

    def test_discovery_tcp_and_firewall_diagnostics_are_distinct(self):
        state = AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),))
        self.assertEqual(assess([state], discovery_available=False).peer, PeerState.DISCOVERY_UNAVAILABLE)
        self.assertEqual(assess([state], tcp_failed=True).peer, PeerState.TCP_FAILED)
        self.assertEqual(assess([state], tcp_failed=True, firewall_rule_missing=True).peer,
                         PeerState.FIREWALL_SUSPECTED)
        self.assertEqual(assess([state], firewall_block_confirmed=True).peer,
                         PeerState.FIREWALL_CONFIRMED)
