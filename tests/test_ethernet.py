import ctypes
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from secure_share import ethernet


class EthernetTests(unittest.TestCase):
    def test_tentative_duplicate_and_expired_addresses_are_not_ready(self):
        self.assertFalse(ethernet.address_ready(1, 3600))
        self.assertFalse(ethernet.address_ready(2, 3600))
        self.assertFalse(ethernet.address_ready(3, 3600))
        self.assertFalse(ethernet.address_ready(4, 0))
        self.assertTrue(ethernet.address_ready(4, 3600))
    def test_windows_hardware_flags_reject_virtual_and_endpoint_interfaces(self):
        class FakeIfEntry:
            argtypes = None
            restype = None
            def __call__(self, row):
                prefix = ctypes.cast(row, ctypes.POINTER(ethernet._MibIfRow2Prefix)).contents
                prefix.flags = {3: 0x05, 4: 0, 5: 0x85}[prefix.interface_index]
                return 0

        with patch.object(ctypes, "WinDLL", create=True,
                          return_value=SimpleNamespace(GetIfEntry2=FakeIfEntry())):
            self.assertTrue(ethernet._is_physical_adapter(3))
            self.assertFalse(ethernet._is_physical_adapter(4))
            self.assertFalse(ethernet._is_physical_adapter(5))

    def test_only_physical_connected_ethernet_is_prioritized(self):
        states = [
            ethernet.AdapterState("USB Ethernet", 3, 6, True, True, (("169.254.52.43", 16),)),
            ethernet.AdapterState("Virtual Ethernet", 8, 6, True, False, (("169.254.83.107", 16),)),
            ethernet.AdapterState("Wi-Fi", 9, 71, True, True, (("192.168.1.2", 24),)),
            ethernet.AdapterState("Unplugged", 10, 6, False, True, ()),
        ]
        with patch.object(ethernet, "adapter_states", return_value=states):
            self.assertEqual([item.address for item in ethernet.ethernet_addresses()], ["169.254.52.43"])

    def test_connected_ethernet_without_ipv4_is_initializing(self):
        state = ethernet.AdapterState("Cable", 3, 6, True, True, ())
        with patch.object(ethernet, "adapter_states", return_value=[state]):
            self.assertEqual(ethernet.ethernet_addresses(), [])
        self.assertTrue(state.connected and state.physical and not state.addresses)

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
        unicast.dad_state = 4
        unicast.valid_lifetime = 3600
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

        class FakeIfEntry:
            def __call__(self, row):
                prefix = ctypes.cast(row, ctypes.POINTER(ethernet._MibIfRow2Prefix)).contents
                prefix.flags = 0x05 if prefix.interface_index == 12 else 0
                return 0

        with patch.object(ethernet.sys, "platform", "win32"), patch.object(
            ctypes, "WinDLL", create=True, return_value=SimpleNamespace(
                GetAdaptersAddresses=FakeApi(), GetIfEntry2=FakeIfEntry())
        ):
            found = ethernet.ethernet_addresses()
        self.assertEqual(found, [ethernet.EthernetAddress("169.254.10.2", 16, 12, "Ethernet")])


if __name__ == "__main__":
    unittest.main()
