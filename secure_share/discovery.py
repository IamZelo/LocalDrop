from __future__ import annotations

import ipaddress
import logging
import os
import socket
import sys
import threading
import time
from dataclasses import dataclass, replace
from typing import Callable

from zeroconf import IPVersion, ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf

from .connectivity import Transport
from .ethernet import EthernetAddress, adapter_states, ethernet_addresses, matching_ethernet
from .identity import unb64
from .protocol import SERVICE_TYPE

DISCOVERY_VERSION = 1
LAN_CAPABILITY = frozenset({"lan", "readiness_probe_v1"})
# Zeroconf host records commonly use a 120-second TTL.  Expiring observations
# sooner can remove a healthy peer before the browser receives its refresh.
STALE_AFTER = 180.0
logger = logging.getLogger("secure_share.discovery")


def stabilization_seconds() -> float:
    try:
        return min(10.0, max(0.5, float(os.environ.get("LOCALDROP_NETWORK_STABILIZE_SECONDS", "3"))))
    except ValueError:
        return 3.0


def _default_route_source() -> str | None:
    """Observe the selected default route without sending traffic."""
    candidate = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        candidate.connect(("192.0.2.1", 9))
        return candidate.getsockname()[0]
    except OSError:
        return None
    finally:
        candidate.close()


def _usable_ipv4(address: str, *, remote: bool = False) -> bool:
    try:
        value = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    return (value.version == 4 and not value.is_unspecified and not value.is_multicast
            and (not remote or not value.is_loopback)
            and (value.is_private or value.is_link_local or (value.is_loopback and not remote)))


def _ipv4_addresses() -> list[bytes]:
    addresses: list[str] = []

    def add(address: str) -> None:
        if _usable_ipv4(address) and address not in addresses:
            addresses.append(address)

    if sys.platform == "win32":
        for state in adapter_states():
            if state.connected:
                for address, _prefix in state.addresses:
                    add(address)
        if not addresses:
            addresses.append("127.0.0.1")
        return [socket.inet_aton(address) for address in sorted(addresses)]
    # Put the default-route interface first. This prevents WSL, Hyper-V, VPN,
    # and hotspot adapters from becoming the preferred LAN endpoint merely
    # because their numeric address sorts first.
    for probe in (("192.0.2.1", 9), ("198.51.100.1", 9)):
        candidate = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            candidate.connect(probe)
            add(candidate.getsockname()[0])
        except OSError:
            pass
        finally:
            candidate.close()
    try:
        for result in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM):
            add(result[4][0])
    except OSError:
        pass
    for interface in ethernet_addresses():
        add(interface.address)
    if not addresses:
        addresses.append("127.0.0.1")
    return [socket.inet_aton(address) for address in addresses]


@dataclass(frozen=True)
class DiscoveredPeer:
    service_name: str
    host: str
    port: int
    device_id: str
    display_name: str
    public_key: str = ""
    protocol_version: int = DISCOVERY_VERSION
    transport: Transport = Transport.LAN
    local_interface: str | None = None
    fresh_at: float = 0.0
    capabilities: frozenset[str] = LAN_CAPABILITY
    interface_index: int | None = None
    physical_ethernet: bool = False

    @property
    def supports_wifi_direct(self) -> bool:
        return "wifi_direct" in self.capabilities


def peers_from_service(info: ServiceInfo, own_device_id: str, now: float | None = None) -> list[DiscoveredPeer]:
    try:
        props = {bytes(k).decode("utf-8"): bytes(v).decode("utf-8") for k, v in info.properties.items()}
        device_id, display_name, public_key = props["id"].strip(), props["name"].strip(), props["key"].strip()
        version = int(props["v"])
        capabilities = frozenset(value.strip() for value in props.get("cap", "lan").split(",")
                                 if value.strip()) or LAN_CAPABILITY
        if not device_id or device_id == own_device_id or not display_name or version < 1:
            return []
        if not 0 < int(info.port) < 65536 or len(unb64(public_key)) != 32:
            return []
    except (KeyError, TypeError, ValueError, UnicodeError):
        return []
    result, seen = [], set()
    observed_at = now if now is not None else time.monotonic()
    for address in info.parsed_scoped_addresses():
        address = address.split("%", 1)[0]
        if address in seen or not _usable_ipv4(address, remote=True):
            continue
        seen.add(address)
        ethernet_hint = address in props.get("eth", "").split(",")
        result.append(DiscoveredPeer(info.name, address, int(info.port), device_id, display_name,
                                     public_key, version, Transport.LAN, None, observed_at, capabilities,
                                     None, ethernet_hint))
    return result


def _route_score(peer: DiscoveredPeer, local_addresses: list[str]) -> tuple[int, int, int, float]:
    remote = ipaddress.IPv4Address(peer.host)
    prefix_match = 0
    for address in local_addresses:
        local = ipaddress.IPv4Address(address)
        difference = int(local) ^ int(remote)
        prefix_match = max(prefix_match, 32 if difference == 0 else 32 - difference.bit_length())
    # Prefer a matching Ethernet route; otherwise retain the existing LAN
    # preference for private addresses over APIPA/link-local addresses.
    return (1 if peer.physical_ethernet and peer.interface_index is not None else 0,
            0 if remote.is_link_local else 1, prefix_match, peer.fresh_at)


def _ethernet_route(peer: DiscoveredPeer, interfaces: list[EthernetAddress]) -> DiscoveredPeer:
    match = matching_ethernet(peer.host, interfaces)
    if match is None:
        return peer
    return replace(peer, local_interface=match.address, interface_index=match.interface_index)


class _Listener(ServiceListener):
    def __init__(self, owner: "Discovery", generation: int = 0):
        self.owner = owner
        self.generation = generation

    def add_service(self, zc: Zeroconf, service_type: str, name: str) -> None:
        self._update(zc, service_type, name)

    def update_service(self, zc: Zeroconf, service_type: str, name: str) -> None:
        self._update(zc, service_type, name)

    def remove_service(self, zc: Zeroconf, service_type: str, name: str) -> None:
        self.owner._remove(name, generation=self.generation)

    def _update(self, zc: Zeroconf, service_type: str, name: str) -> None:
        info = zc.get_service_info(service_type, name, timeout=1500)
        if not info:
            return
        self.owner._update_service(name, peers_from_service(info, self.owner.device_id),
                                   generation=self.generation)


class Discovery:
    def __init__(
        self,
        device_id: str,
        display_name: str,
        port: int,
        public_key: str | Callable[[list[DiscoveredPeer]], None],
        on_change: Callable[[list[DiscoveredPeer]], None] | None = None,
        capabilities: frozenset[str] = LAN_CAPABILITY,
    ):
        if on_change is None:
            on_change = public_key  # backwards-compatible four-argument form
            public_key = ""
        self.device_id = device_id
        self.display_name = display_name
        self.port = port
        self.public_key = str(public_key)
        self.on_change = on_change
        self.capabilities = capabilities
        self.peers: dict[str, dict[str, DiscoveredPeer]] = {}
        self.lock = threading.Lock()
        self.registration_lock = threading.RLock()
        self._closed = False
        self.generation = 0
        self.changed_interfaces: set[int] = set()
        self.change_reason = "initial"
        self._stop_monitor = threading.Event()
        self.zc = Zeroconf(ip_version=IPVersion.V4Only)
        self.instance = f"LocalSecureShare-{device_id[:10]}.{SERVICE_TYPE}"
        self.server = f"{socket.gethostname().replace('.', '-')}.local."
        self.info = self._registration_info(display_name, _ipv4_addresses())
        self.zc.register_service(self.info)
        self.listener = _Listener(self)
        self.browser = ServiceBrowser(self.zc, SERVICE_TYPE, self.listener)
        self._network_signature = self.network_signature()
        self.transitioning = False
        self._transition_started = 0.0
        self.log_interfaces()
        self._pending_signature = None
        self._pending_since = 0.0
        self._monitor = threading.Thread(target=self._monitor_network, name="lan-network-monitor", daemon=True)
        self._monitor.start()

    @staticmethod
    def network_signature() -> tuple:
        states = adapter_states()
        return (tuple(sorted((state.interface_index, state.interface_type, state.connected,
                              state.physical, state.addresses, state.address_metadata) for state in states
                             if state.physical or state.addresses)),
                tuple(_ipv4_addresses()), _default_route_source())

    @staticmethod
    def log_interfaces() -> None:
        for state in adapter_states():
            if not state.physical and not state.addresses:
                continue
            logger.debug("Interface %s index=%d type=%d %s connected=%s IPv4=%s",
                        state.name, state.interface_index, state.interface_type,
                        "physical" if state.physical else "virtual", state.connected, state.addresses)
            if state.physical and state.connected and state.interface_type == 6 and not state.addresses:
                logger.info("Ethernet %s is initializing; waiting for DHCP or APIPA", state.name)

    def _monitor_network(self) -> None:
        while not self._stop_monitor.wait(3):
            try:
                self.poll_network_change()
            except Exception:
                logger.exception("Network change check failed; will retry")

    def poll_network_change(self, now: float | None = None) -> bool:
        """Debounce adapter changes and rebuild sockets after the state settles."""
        signature = self.network_signature()
        current = time.monotonic() if now is None else now
        if signature == self._network_signature:
            if getattr(self, "transitioning", False):
                self.transitioning = False
                self.listener.generation = self.generation
                if getattr(self, "info", None) is not None:
                    try:
                        self.refresh_registration()
                    except OSError:
                        logger.debug("Address advertisement restore deferred", exc_info=True)
                with self.lock:
                    snapshot = self._snapshot()
                self.change_reason = "restored"
                self.on_change(snapshot)
                logger.info("Network configuration restored; discovery remains active")
            self._pending_signature = None
            return False
        if signature != self._pending_signature:
            self._pending_signature, self._pending_since = signature, current
            self.generation += 1
            new_transition = not getattr(self, "transitioning", False)
            if new_transition:
                self._transition_started = current
                self.changed_interfaces = set()
            previous_interfaces = {
                item[0]: item for item in self._network_signature[0]
                if isinstance(item, tuple) and item and isinstance(item[0], int)
            } if self._network_signature and isinstance(self._network_signature[0], tuple) else {}
            current_interfaces = {
                item[0]: item for item in signature[0]
                if isinstance(item, tuple) and item and isinstance(item[0], int)
            } if signature and isinstance(signature[0], tuple) else {}
            self.changed_interfaces.update(index for index in previous_interfaces.keys() | current_interfaces.keys()
                                           if previous_interfaces.get(index) != current_interfaces.get(index))
            if len(signature) > 2 and len(self._network_signature) > 2 and signature[2] != self._network_signature[2]:
                sources = {signature[2], self._network_signature[2]}
                self.changed_interfaces.update(
                    item[0] for item in (*previous_interfaces.values(), *current_interfaces.values())
                    if any(address in sources for address, _prefix in item[4])
                )
            self.transitioning = True
            if new_transition:
                logger.info("Network configuration changed; waiting for addresses to settle")
            logger.debug("Network configuration previous=%s pending=%s",
                         self._network_signature, signature)
            self.log_interfaces()
            if getattr(self, "info", None) is not None:
                try:
                    self.refresh_registration()
                except OSError:
                    logger.debug("Address advertisement update deferred until discovery restart",
                                 exc_info=True)
            self.change_reason = "transition"
            self.on_change([])
            return False
        states = adapter_states()
        waiting = (any(state.physical and state.connected and state.interface_type == 6
                       and not state.addresses for state in states)
                   and not any(state.connected and state.addresses for state in states))
        if waiting and current - self._transition_started < 20:
            return False
        if waiting:
            logger.warning("Ethernet address still unavailable after 20 seconds; refreshing other interfaces")
        if current - self._pending_since < stabilization_seconds():
            return False
        with self.registration_lock:
            if self._stop_monitor.is_set():
                return False
            logger.info("Recreating mDNS sockets after network configuration change")
            logger.debug("Network configuration settled=%s", signature)
            self.browser.cancel()
            self.zc.close()
            with self.lock:
                self.peers.clear()
            self.zc = Zeroconf(ip_version=IPVersion.V4Only)
            self.info = self._registration_info(self.display_name, _ipv4_addresses())
            self.zc.register_service(self.info)
            self.listener = _Listener(self, self.generation)
            self.browser = ServiceBrowser(self.zc, SERVICE_TYPE, self.listener)
            self._network_signature = signature
            self._pending_signature = None
            self.transitioning = False
        self.change_reason = "restart"
        self.on_change([])
        logger.info("Discovery refreshed")
        return True

    def _registration_info(self, display_name: str, addresses: list[bytes]) -> ServiceInfo:
        ethernet = ",".join(item.address for item in ethernet_addresses())
        return ServiceInfo(
            SERVICE_TYPE,
            self.instance,
            port=self.port,
            properties={"id": self.device_id, "name": display_name, "v": str(DISCOVERY_VERSION),
                        "key": self.public_key, "cap": ",".join(sorted(self.capabilities)),
                        "eth": ethernet},
            server=self.server,
            addresses=addresses,
        )

    def _snapshot(self) -> list[DiscoveredPeer]:
        latest: dict[str, DiscoveredPeer] = {}
        local_addresses = [socket.inet_ntoa(value) for value in _ipv4_addresses()]
        interfaces = ethernet_addresses()
        for services in self.peers.values():
            for peer in services.values():
                peer = _ethernet_route(peer, interfaces)
                if (peer.device_id not in latest
                        or _route_score(peer, local_addresses) > _route_score(latest[peer.device_id], local_addresses)):
                    latest[peer.device_id] = peer
        return list(latest.values())

    def routes_for(self, device_id: str) -> list[DiscoveredPeer]:
        with self.lock:
            interfaces = ethernet_addresses()
            return [_ethernet_route(peer, interfaces)
                    for services in self.peers.values() for peer in services.values()
                    if peer.device_id == device_id]

    def _update_service(self, name: str, peers: list[DiscoveredPeer], generation: int | None = None) -> None:
        if not peers:
            return
        with self.lock:
            if generation is not None and generation != self.generation:
                return
            previous = self.peers.get(name, {})
            self.peers[name] = {peer.host: peer for peer in peers}
            snapshot = self._snapshot()
        if not previous or set(previous) != {peer.host for peer in peers}:
            logger.debug("Discovered candidate %s endpoints=%s", peers[0].display_name,
                         [peer.host for peer in peers])
        self.change_reason = "updated"
        self.on_change(snapshot)

    def _remove(self, name: str, generation: int | None = None) -> None:
        with self.lock:
            if generation is not None and generation != self.generation:
                return
            removed = self.peers.pop(name, None)
            snapshot = self._snapshot()
        if removed:
            logger.info("Peer advertisement removed: %s", name)
        self.change_reason = "removed"
        self.on_change(snapshot)

    def refresh_registration(self) -> None:
        addresses = _ipv4_addresses()
        with self.registration_lock:
            if addresses != self.info.addresses:
                updated = self._registration_info(self.display_name, addresses)
                self.zc.update_service(updated)
                self.info = updated

    def update_display_name(self, display_name: str) -> None:
        with self.registration_lock:
            updated = self._registration_info(display_name, list(self.info.addresses))
            self.zc.update_service(updated)
            self.info = updated
            self.display_name = display_name

    def refresh(self) -> None:
        """Re-advertise current addresses and issue a fresh browse for LAN peers."""
        with self.registration_lock:
            self.refresh_registration()
            self.browser.cancel()
            self.browser = ServiceBrowser(self.zc, SERVICE_TYPE, self.listener)
        logger.debug("Restarted mDNS browse for an immediate LAN refresh")

    def prune(self, now: float | None = None) -> None:
        cutoff = (now or time.monotonic()) - STALE_AFTER
        with self.lock:
            changed = False
            for name, routes in list(self.peers.items()):
                current = {host: peer for host, peer in routes.items() if peer.fresh_at >= cutoff}
                changed |= len(current) != len(routes)
                if current:
                    self.peers[name] = current
                else:
                    del self.peers[name]
            snapshot = self._snapshot() if changed else None
        if snapshot is not None:
            self.change_reason = "pruned"
            self.on_change(snapshot)

    def close(self) -> None:
        self._stop_monitor.set()
        with self.registration_lock:
            if getattr(self, "_closed", False):
                return
            self._closed = True
            self.browser.cancel()
            # Zeroconf.close() withdraws registered services.
            self.zc.close()
        if getattr(self, "_monitor", None) is not None and self._monitor is not threading.current_thread():
            self._monitor.join(5)
            if self._monitor.is_alive():
                logger.warning("mDNS network monitor did not stop within 5 seconds")
