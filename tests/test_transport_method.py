import unittest

from secure_share.connectivity import Transport
from secure_share.ethernet import AdapterState
from secure_share.transport_method import TransportMethod, classify_transport


class TransportMethodTests(unittest.TestCase):
    def test_established_socket_classifies_cable_wifi_and_radio(self):
        states = [AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),)),
                  AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.22", 24),))]
        self.assertEqual(classify_transport(Transport.LAN, "169.254.52.43", 3, states),
                         TransportMethod.ETHERNET)
        self.assertEqual(classify_transport(Transport.LAN, "192.168.1.22", None, states),
                         TransportMethod.WIFI_LAN)
        self.assertEqual(classify_transport(Transport.WIFI_DIRECT, "192.168.137.2", None, states),
                         TransportMethod.WIFI_DIRECT)

    def test_virtual_or_ambiguous_interface_is_unknown(self):
        virtual = AdapterState("Virtual", 9, 6, True, False, (("169.254.83.107", 16),))
        self.assertEqual(classify_transport(Transport.LAN, "169.254.83.107", None, [virtual]),
                         TransportMethod.UNKNOWN_LAN)
        cable = AdapterState("Ethernet", 3, 6, True, True, (("169.254.52.43", 16),))
        self.assertEqual(classify_transport(Transport.LAN, "169.254.52.43", None, [cable, cable]),
                         TransportMethod.UNKNOWN_LAN)
        self.assertEqual(classify_transport(Transport.LAN, "169.254.52.43", 8, [cable]),
                         TransportMethod.UNKNOWN_LAN)
