"""Windows Ethernet IPv4 addresses used by LAN discovery and route selection."""

from __future__ import annotations

import ctypes
import ipaddress
import logging
import socket
import sys
from dataclasses import dataclass

logger = logging.getLogger(__name__)

IF_TYPE_ETHERNET_CSMACD = 6
IF_OPER_STATUS_UP = 1
ERROR_BUFFER_OVERFLOW = 111
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_SKIP_DNS_SERVER = 0x0008
GAA_FLAG_INCLUDE_ALL_INTERFACES = 0x0100


@dataclass(frozen=True)
class EthernetAddress:
    address: str
    prefix_length: int
    interface_index: int
    name: str
    physical: bool = True

    def contains(self, remote_address: str) -> bool:
        remote = ipaddress.IPv4Address(remote_address)
        local = ipaddress.IPv4Address(self.address)
        if local.is_link_local != remote.is_link_local:
            return False
        network = ipaddress.IPv4Network((self.address, self.prefix_length), strict=False)
        return remote in network


class _SocketAddress(ctypes.Structure):
    _fields_ = [("pointer", ctypes.c_void_p), ("length", ctypes.c_int)]


class _UnicastAddress(ctypes.Structure):
    pass


_UnicastAddress._fields_ = [
    ("alignment", ctypes.c_uint64),
    ("next", ctypes.POINTER(_UnicastAddress)),
    ("address", _SocketAddress),
    ("prefix_origin", ctypes.c_uint32),
    ("suffix_origin", ctypes.c_uint32),
    ("dad_state", ctypes.c_uint32),
    ("valid_lifetime", ctypes.c_uint32),
    ("preferred_lifetime", ctypes.c_uint32),
    ("lease_lifetime", ctypes.c_uint32),
    ("prefix_length", ctypes.c_ubyte),
]


class _AdapterAddress(ctypes.Structure):
    pass


_AdapterAddress._fields_ = [
    ("length", ctypes.c_uint32),
    ("interface_index", ctypes.c_uint32),
    ("next", ctypes.POINTER(_AdapterAddress)),
    ("adapter_name", ctypes.c_char_p),
    ("first_unicast", ctypes.POINTER(_UnicastAddress)),
    ("first_anycast", ctypes.c_void_p),
    ("first_multicast", ctypes.c_void_p),
    ("first_dns", ctypes.c_void_p),
    ("dns_suffix", ctypes.c_wchar_p),
    ("description", ctypes.c_wchar_p),
    ("friendly_name", ctypes.c_wchar_p),
    ("physical_address", ctypes.c_ubyte * 8),
    ("physical_address_length", ctypes.c_uint32),
    ("flags", ctypes.c_uint32),
    ("mtu", ctypes.c_uint32),
    ("if_type", ctypes.c_uint32),
    ("oper_status", ctypes.c_uint32),
    ("ipv6_if_index", ctypes.c_uint32),
]


@dataclass(frozen=True)
class AdapterState:
    name: str
    interface_index: int
    interface_type: int
    connected: bool
    physical: bool
    addresses: tuple[tuple[str, int], ...]
    # IPv4 DAD state and whether Windows still reports a valid lifetime.
    address_metadata: tuple[tuple[str, int, bool], ...] = ()


def address_ready(dad_state: int, valid_lifetime: int) -> bool:
    """Only Windows preferred, valid IPv4 addresses can seed new routes."""
    return dad_state == 4 and valid_lifetime > 0


class _MibIfRow2Prefix(ctypes.Structure):
    """MIB_IF_ROW2 through InterfaceAndOperStatusFlags (Windows WCHAR is 16-bit)."""
    _fields_ = [("interface_luid", ctypes.c_uint64), ("interface_index", ctypes.c_uint32),
                ("interface_guid", ctypes.c_ubyte * 16),
                ("alias", ctypes.c_uint16 * 257), ("description", ctypes.c_uint16 * 257),
                ("physical_length", ctypes.c_uint32), ("physical_address", ctypes.c_ubyte * 32),
                ("permanent_address", ctypes.c_ubyte * 32),
                ("mtu", ctypes.c_uint32), ("type", ctypes.c_uint32),
                ("tunnel_type", ctypes.c_uint32), ("media_type", ctypes.c_uint32),
                ("physical_medium", ctypes.c_uint32), ("access_type", ctypes.c_uint32),
                ("direction_type", ctypes.c_uint32), ("flags", ctypes.c_ubyte)]


def _is_physical_adapter(index: int) -> bool:
    """GetIfEntry2 reports hardware and connector flags for real NICs."""
    try:
        api = ctypes.WinDLL("Iphlpapi.dll").GetIfEntry2
        api.argtypes = (ctypes.c_void_p,)
        api.restype = ctypes.c_uint32
        row = ctypes.create_string_buffer(2048)
        prefix = ctypes.cast(row, ctypes.POINTER(_MibIfRow2Prefix)).contents
        prefix.interface_index = index
        if api(row):
            return False
        # HardwareInterface, ConnectorPresent, !FilterInterface, !EndPointInterface.
        return prefix.flags & 0x85 == 0x05 and not prefix.flags & 0x02
    except (OSError, AttributeError) as exc:
        logger.warning("Could not classify interface %d: %s", index, exc)
        return False


def adapter_states() -> list[AdapterState]:
    """Snapshot Windows adapters, including connected Ethernet awaiting an IPv4 address."""
    if sys.platform != "win32":
        return []
    try:
        api = ctypes.WinDLL("Iphlpapi.dll").GetAdaptersAddresses
    except OSError as exc:
        logger.warning("Could not inspect network interfaces: %s", exc)
        return []
    api.argtypes = (ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                    ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32))
    api.restype = ctypes.c_uint32
    size = ctypes.c_uint32(15_000)
    flags = (GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
             | GAA_FLAG_INCLUDE_ALL_INTERFACES)
    for _ in range(3):
        buffer = ctypes.create_string_buffer(size.value)
        try:
            result = api(socket.AF_INET, flags, None, buffer, ctypes.byref(size))
        except OSError as exc:
            logger.warning("Could not inspect network interfaces: %s", exc)
            return []
        if result == ERROR_BUFFER_OVERFLOW:
            continue
        if result:
            logger.warning("GetAdaptersAddresses failed: Windows error %d", result)
            return []
        states = []
        adapter = ctypes.cast(buffer, ctypes.POINTER(_AdapterAddress))
        while adapter:
            item = adapter.contents
            addresses = []
            address_metadata = []
            unicast = item.first_unicast
            while unicast:
                entry = unicast.contents
                if entry.address.pointer and entry.address.length >= 8 and 0 < entry.prefix_length <= 32:
                    raw = ctypes.string_at(entry.address.pointer, entry.address.length)
                    if int.from_bytes(raw[:2], "little") == socket.AF_INET:
                        address = socket.inet_ntoa(raw[4:8])
                        value = ipaddress.IPv4Address(address)
                        if not value.is_unspecified and not value.is_loopback and (value.is_private or value.is_link_local):
                            preferred = address_ready(entry.dad_state, entry.valid_lifetime)
                            address_metadata.append((address, int(entry.dad_state), entry.valid_lifetime > 0))
                            if preferred:
                                addresses.append((address, int(entry.prefix_length)))
                unicast = entry.next
            states.append(AdapterState(item.friendly_name or item.description or "Adapter",
                                       int(item.interface_index), int(item.if_type),
                                       item.oper_status == IF_OPER_STATUS_UP,
                                       _is_physical_adapter(int(item.interface_index)), tuple(addresses),
                                       tuple(address_metadata)))
            adapter = item.next
        return states
    logger.warning("GetAdaptersAddresses buffer kept growing")
    return []


def ethernet_addresses() -> list[EthernetAddress]:
    return [EthernetAddress(address, prefix, state.interface_index, state.name)
            for state in adapter_states()
            if state.physical and state.connected and state.interface_type == IF_TYPE_ETHERNET_CSMACD
            for address, prefix in state.addresses]


def matching_ethernet(remote_address: str, addresses: list[EthernetAddress]) -> EthernetAddress | None:
    matches = [item for item in addresses if item.contains(remote_address)]
    return max(matches, key=lambda item: item.prefix_length, default=None)
