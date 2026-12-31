"""Use current interface and kernel routing information for LAN candidates."""

from __future__ import annotations

import ipaddress
import logging
import socket
import sys
from dataclasses import replace
from typing import Callable

from .discovery import DiscoveredPeer
from .ethernet import AdapterState, IF_TYPE_ETHERNET_CSMACD, adapter_states

logger = logging.getLogger(__name__)


def routed_source(host: str) -> str | None:
    """Ask the routing table for a source address without sending a packet."""
    candidate = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        candidate.connect((host, 9))
        return candidate.getsockname()[0]
    except OSError:
        return None
    finally:
        candidate.close()


def rank_lan_routes(routes: list[DiscoveredPeer],
                    states: list[AdapterState] | None = None,
                    source_for: Callable[[str], str | None] = routed_source) -> list[DiscoveredPeer]:
    """Discard unusable endpoints and bind each candidate to a current interface."""
    states = adapter_states() if states is None else states
    # Non-Windows platforms do not expose the Windows adapter snapshot.
    if not states:
        return list(routes) if sys.platform != "win32" else []
    available = {address: (state, prefix) for state in states if state.connected
                 for address, prefix in state.addresses}
    ranked: list[tuple[int, DiscoveredPeer]] = []
    for route in routes:
        try:
            remote = ipaddress.IPv4Address(route.host)
        except ipaddress.AddressValueError:
            continue
        source = source_for(route.host)
        # For a peer advertising a physical Ethernet endpoint, explicitly
        # prefer a compatible cable interface even if a VPN wins the OS route.
        cable = next(((address, state) for state in states if state.connected and state.physical
                      and state.interface_type == IF_TYPE_ETHERNET_CSMACD
                      for address, prefix in state.addresses
                      if route.physical_ethernet and
                      remote in ipaddress.IPv4Network((address, prefix), strict=False)
                      and ipaddress.IPv4Address(address).is_link_local == remote.is_link_local), None)
        if cable:
            source, state = cable
            priority = 0
        elif source in available:
            state, prefix = available[source]
            if remote not in ipaddress.IPv4Network((source, prefix), strict=False):
                logger.debug("Skipping nonlocal endpoint remote=%s source=%s prefix=%d",
                             route.host, source, prefix)
                continue
            priority = 1 if state.physical else 2
        else:
            logger.debug("Skipping endpoint without current route remote=%s source=%s", route.host, source)
            continue
        if remote.is_link_local != ipaddress.IPv4Address(source).is_link_local:
            logger.debug("Skipping incompatible link-local endpoint remote=%s source=%s", route.host, source)
            continue
        updated = (route if route.local_interface == source
                   and route.interface_index == state.interface_index else
                   replace(route, local_interface=source,
                           interface_index=state.interface_index))
        ranked.append((priority, updated))
        logger.debug("Ranked endpoint remote=%s source=%s interface=%s priority=%d",
                     route.host, source, state.interface_index, priority)
    return [route for _priority, route in sorted(ranked, key=lambda item: item[0])]
