import ctypes
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from secure_share import ethernet


class EthernetTests(unittest.TestCase):
    def test_matching_route_prefers_longest_ethernet_prefix(self):
        interfaces = [
            ethernet.EthernetAddress("169.254.10.2", 16, 4, "Cable"),
            ethernet.EthernetAddress("169.254.10.2", 24, 5, "Specific"),
            ethernet.EthernetAddress("192.168.1.2", 24, 6, "Office"),
        ]
        self.assertEqual(ethernet.matching_ethernet("169.254.10.3", interfaces).interface_index, 5)
        self.assertIsNone(ethernet.matching_ethernet("192.168.2.3", interfaces))
        self.assertIsNone(ethernet.matching_ethernet("169.254.10.3", interfaces[2:]))

    def test_windows_adapter_parser_keeps_active_ethernet_link_local(self):
        # Construct the Win32 structures in memory to exercise their offsets and
        # linked pointers without requiring Windows hardware in this test run.
        raw = (ctypes.c_ubyte * 16)()
        raw[0] = socket.AF_INET
        raw[4:8] = socket.inet_aton("169.254.10.2")
        unicast = ethernet._UnicastAddress()
        unicast.address.pointer = ctypes.addressof(raw)
        unicast.address.length = len(raw)
        unicast.prefix_length = 16
        adapter = ethernet._AdapterAddress()
        adapter.interface_index = 12
        adapter.if_type = ethernet.IF_TYPE_ETHERNET_CSMACD
        adapter.oper_status = ethernet.IF_OPER_STATUS_UP
        adapter.friendly_name = "Ethernet"
        adapter.first_unicast = ctypes.pointer(unicast)
        wifi = ethernet._AdapterAddress()
        wifi.interface_index = 3
        wifi.if_type = 71
        wifi.oper_status = ethernet.IF_OPER_STATUS_UP
        wifi.first_unicast = ctypes.pointer(unicast)
        wifi.next = ctypes.pointer(adapter)

        class FakeApi:
            def __call__(self, _family, _flags, _reserved, buffer, _size):
                ctypes.memmove(buffer, ctypes.byref(wifi), ctypes.sizeof(wifi))
                return 0

        with patch.object(ethernet.sys, "platform", "win32"), patch.object(
            ctypes, "WinDLL", create=True, return_value=SimpleNamespace(GetAdaptersAddresses=FakeApi())
        ):
            found = ethernet.ethernet_addresses()
        self.assertEqual(found, [ethernet.EthernetAddress("169.254.10.2", 16, 12, "Ethernet")])


if __name__ == "__main__":
    unittest.main()
