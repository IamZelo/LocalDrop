"""Actionable Ethernet readiness states without changing Windows configuration."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .ethernet import AdapterState, IF_TYPE_ETHERNET_CSMACD


class EthernetState(str, Enum):
    NO_ADAPTER = "no_adapter"
    DISCONNECTED = "disconnected"
    WAITING_FOR_ADDRESS = "waiting_for_address"
    APIPA = "apipa"
    IPV4 = "ipv4"


class PeerState(str, Enum):
    DISCOVERY_UNAVAILABLE = "discovery_unavailable"
    NOT_DISCOVERED = "not_discovered"
    DISCOVERED = "discovered"
    TCP_FAILED = "tcp_failed"
    FIREWALL_SUSPECTED = "firewall_suspected"
    FIREWALL_CONFIRMED = "firewall_confirmed"
    READY = "ready"


@dataclass(frozen=True)
class Readiness:
    ethernet: EthernetState
    peer: PeerState
    message: str
    interface_index: int | None = None
    interface_name: str | None = None
    address: str | None = None

    @property
    def needs_assistance(self) -> bool:
        return self.ethernet == EthernetState.WAITING_FOR_ADDRESS or self.peer in {
            PeerState.DISCOVERY_UNAVAILABLE, PeerState.TCP_FAILED,
            PeerState.FIREWALL_SUSPECTED, PeerState.FIREWALL_CONFIRMED,
        }


def assess(states: list[AdapterState], *, discovery_available: bool = True,
           peer_discovered: bool = False, tcp_failed: bool = False,
           firewall_rule_missing: bool = False, firewall_block_confirmed: bool = False,
           connection_succeeded: bool = False) -> Readiness:
    cables = [state for state in states if state.physical
              and state.interface_type == IF_TYPE_ETHERNET_CSMACD]
    if not cables:
        return Readiness(EthernetState.NO_ADAPTER, PeerState.NOT_DISCOVERED,
                         "No physical Ethernet adapter found. Wi-Fi sharing remains available.")
    connected = [state for state in cables if state.connected]
    if not connected:
        return Readiness(EthernetState.DISCONNECTED, PeerState.NOT_DISCOVERED,
                         "Connect an Ethernet cable to use a direct wired transfer.")
    addressed = [(state, address) for state in connected for address, _prefix in state.addresses]
    if not addressed:
        state = connected[0]
        return Readiness(EthernetState.WAITING_FOR_ADDRESS, PeerState.NOT_DISCOVERED,
                         "Waiting for Windows to assign an Ethernet address. This can take a minute.",
                         state.interface_index, state.name)
    state, address = addressed[0]
    kind = EthernetState.APIPA if address.startswith("169.254.") else EthernetState.IPV4
    if connection_succeeded:
        peer, message = PeerState.READY, "Ethernet is ready for transfers."
    elif firewall_block_confirmed:
        peer, message = PeerState.FIREWALL_CONFIRMED, "Windows Firewall blocked this connection. Review LocalDrop's network rules."
    elif tcp_failed and firewall_rule_missing:
        peer, message = PeerState.FIREWALL_SUSPECTED, "The peer was found but the connection failed. A firewall rule may be needed."
    elif tcp_failed:
        peer, message = PeerState.TCP_FAILED, "The peer was found but could not be reached. Check its app and network connection."
    elif not discovery_available:
        peer, message = PeerState.DISCOVERY_UNAVAILABLE, "Nearby discovery is unavailable. Check the network and retry."
    elif not peer_discovered:
        peer, message = PeerState.NOT_DISCOVERED, "Ethernet has an address. Open LocalDrop on the other computer and retry."
    else:
        peer, message = PeerState.DISCOVERED, "The other computer was found. Select it to check the connection."
    return Readiness(kind, peer, message, state.interface_index, state.name, address)
