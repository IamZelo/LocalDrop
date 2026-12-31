"""Classify the topology of an established connection conservatively."""

from __future__ import annotations

import ipaddress
import logging
from enum import Enum

from .connectivity import Transport
from .ethernet import AdapterState, IF_TYPE_ETHERNET_CSMACD, adapter_states

logger = logging.getLogger(__name__)


class TransportMethod(str, Enum):
    ETHERNET = "Ethernet"
    LAN = "LAN"
    WIFI_DIRECT = "Wi-Fi Direct"


def classify_transport(transport: Transport, local_address: str,
                       interface_index: int | None = None,
                       states: list[AdapterState] | None = None,
                       remote_address: str | None = None,
                       direct_connection: bool = False) -> TransportMethod:
    if transport == Transport.WIFI_DIRECT:
        return TransportMethod.WIFI_DIRECT
    states = adapter_states() if states is None else states
    matching = [state for state in states if state.connected and state.physical and
                (interface_index is None or state.interface_index == interface_index) and
                any(address == local_address for address, _prefix in state.addresses)]
    if len(matching) != 1:
        return TransportMethod.LAN
    state = matching[0]
    logger.debug("Established LAN socket local=%s remote=%s interface=%s type=%s",
                 local_address, remote_address, state.interface_index, state.interface_type)
    if state.interface_type != IF_TYPE_ETHERNET_CSMACD or not remote_address:
        return TransportMethod.LAN
    try:
        local_ip = ipaddress.ip_address(local_address)
        remote_ip = ipaddress.ip_address(remote_address)
    except ValueError:
        return TransportMethod.LAN
    if direct_connection or (local_ip.is_link_local and remote_ip.is_link_local):
        return TransportMethod.ETHERNET
    return TransportMethod.LAN
