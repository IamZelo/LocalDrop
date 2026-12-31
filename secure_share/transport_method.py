"""Classify the transport from an established socket and adapter metadata."""

from __future__ import annotations

from enum import Enum

from .connectivity import Transport
from .ethernet import AdapterState, IF_TYPE_ETHERNET_CSMACD, adapter_states

IF_TYPE_IEEE80211 = 71


class TransportMethod(str, Enum):
    ETHERNET = "Ethernet"
    WIFI_LAN = "Wi-Fi LAN"
    WIFI_DIRECT = "Wi-Fi Direct"
    UNKNOWN_LAN = "LAN — Unknown interface"


def classify_transport(transport: Transport, local_address: str,
                       interface_index: int | None = None,
                       states: list[AdapterState] | None = None) -> TransportMethod:
    if transport == Transport.WIFI_DIRECT:
        return TransportMethod.WIFI_DIRECT
    if not local_address:
        return TransportMethod.UNKNOWN_LAN
    states = adapter_states() if states is None else states
    matching = [state for state in states if state.connected and
                (interface_index is None or state.interface_index == interface_index) and
                any(address == local_address for address, _prefix in state.addresses)]
    if len(matching) != 1 or not matching[0].physical:
        return TransportMethod.UNKNOWN_LAN
    if matching[0].interface_type == IF_TYPE_ETHERNET_CSMACD:
        return TransportMethod.ETHERNET
    if matching[0].interface_type == IF_TYPE_IEEE80211:
        return TransportMethod.WIFI_LAN
    return TransportMethod.UNKNOWN_LAN
