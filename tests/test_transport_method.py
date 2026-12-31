import unittest

from secure_share.connectivity import Transport
from secure_share.ethernet import AdapterState
from secure_share.transport_method import TransportMethod, classify_transport


class TransportMethodTests(unittest.TestCase):
    def test_established_socket_classifies_direct_router_wifi_and_radio(self):
        states = [AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),)),
                  AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.22", 24),))]
        self.assertEqual(classify_transport(Transport.LAN, "169.254.52.43", 3, states,
                                            remote_address="169.254.37.44"),
                         TransportMethod.ETHERNET)
        self.assertEqual(classify_transport(Transport.LAN, "192.168.1.22", None, states,
                                            remote_address="192.168.1.19"),
                         TransportMethod.LAN)
        self.assertEqual(classify_transport(Transport.WIFI_DIRECT, "192.168.137.2", None, states),
                         TransportMethod.WIFI_DIRECT)

    def test_virtual_or_ambiguous_interface_is_lan(self):
        virtual = AdapterState("Virtual", 9, 6, True, False, (("169.254.83.107", 16),))
        self.assertEqual(classify_transport(Transport.LAN, "169.254.83.107", None, [virtual]),
                         TransportMethod.LAN)
        cable = AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),))
        self.assertEqual(classify_transport(Transport.LAN, "169.254.52.43", None, [cable, cable]),
                         TransportMethod.LAN)
        self.assertEqual(classify_transport(Transport.LAN, "169.254.52.43", 8, [cable]),
                         TransportMethod.LAN)

    def test_router_based_wired_and_ambiguous_apipa_are_lan(self):
        cable = AdapterState("Ethernet", 3, 6, True, True, (("192.168.1.19", 24),))
        self.assertEqual(classify_transport(Transport.LAN, "192.168.1.19", 3, [cable],
                                            remote_address="192.168.1.22"), TransportMethod.LAN)
        self.assertEqual(classify_transport(Transport.LAN, "192.168.1.19", 3, [cable],
                                            remote_address="169.254.52.43"), TransportMethod.LAN)

    def test_managed_direct_connection_can_identify_static_address(self):
        cable = AdapterState("Ethernet", 3, 6, True, True, (("192.168.50.1", 24),))
        self.assertEqual(classify_transport(Transport.LAN, "192.168.50.1", 3, [cable],
                                            remote_address="192.168.50.2",
                                            direct_connection=True), TransportMethod.ETHERNET)
