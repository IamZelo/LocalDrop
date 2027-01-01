from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import uuid
from collections import deque
from contextlib import ExitStack
from pathlib import Path
from dataclasses import dataclass, replace
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .discovery import DiscoveredPeer
from .connectivity import TransferActivity, TransferPhase, TransferResult, Transport
from .identity import Identity, export_private_key_pem, unb64, verify
from .protocol import (CHUNK_SIZE, FOLDER_CAPABILITY, MAX_CONTROL, canonical, recv_frame,
                       send_chunk, send_control, unique_filename, validate_manifest, validate_path, validate_tree)
from .storage import LocalStore
from .transfer_paths import Directory, guarded_directory, scan_sources
from .transport_method import TransportMethod, classify_transport


logger = logging.getLogger("secure_share.network")
CONNECT_TIMEOUT = 20
CONNECT_ATTEMPTS = 4
CONNECT_RETRY_DELAY = 2
APPROVAL_TIMEOUT = 330
STREAM_TIMEOUT = 60
LAN_AUTH_TTL = 240
LAN_MISSING_GRACE = 30
DEFAULT_LISTEN_PORT = 43123


def listener_port() -> int:
    """A stable port keeps consented firewall rules valid across restarts."""
    value = int(os.environ.get("LOCALDROP_LISTEN_PORT", str(DEFAULT_LISTEN_PORT)))
    if not 1024 <= value <= 65535:
        raise ValueError("LOCALDROP_LISTEN_PORT must be between 1024 and 65535")
    return value


@dataclass(frozen=True)
class TransferApproval:
    destination: str
    always_accept: bool = False


@dataclass(frozen=True)
class TransferProgress:
    transfer_id: str
    direction: str
    current_file: str
    file_index: int
    total_files: int
    files_completed: int
    bytes_transferred: int
    total_bytes: int
    percent: int
    bytes_per_second: float
    eta_seconds: float | None


@dataclass(frozen=True)
class ReceiveCompletion:
    sender_name: str
    file_count: int
    total_bytes: int
    destination: str
    status: str = "completed"
    reason: str = ""
    files: tuple[str, ...] = ()
    received_bytes: int = 0
    elapsed_seconds: float | None = None
    stream_seconds: float | None = None
    method: str | None = None
    transfer_id: str = ""


class _ProgressTracker:
    """Build throttled progress snapshots from a short rolling speed window."""

    def __init__(self, callback: Callable[[TransferProgress], None], transfer_id: str,
                 direction: str, total_bytes: int, total_files: int):
        self.callback = callback
        self.transfer_id = transfer_id
        self.direction = direction
        self.total_bytes = total_bytes
        self.total_files = total_files
        now = time.monotonic()
        self.samples: deque[tuple[float, int]] = deque([(now, 0)])
        self.last_emit = 0.0

    def update(self, bytes_transferred: int, current_file: str, file_index: int,
               files_completed: int, *, force: bool = False) -> None:
        now = time.monotonic()
        self.samples.append((now, bytes_transferred))
        cutoff = now - 2.0
        while len(self.samples) > 2 and self.samples[1][0] <= cutoff:
            self.samples.popleft()
        if not force and now - self.last_emit < 0.2:
            return
        started_at, started_bytes = self.samples[0]
        elapsed = now - started_at
        speed = ((bytes_transferred - started_bytes) / elapsed) if elapsed > 0 else 0.0
        remaining = max(0, self.total_bytes - bytes_transferred)
        eta = remaining / speed if speed > 0 else None
        if self.total_bytes:
            percent = min(100, int(bytes_transferred * 100 / self.total_bytes))
        else:
            percent = 100 if files_completed >= self.total_files else 0
        self.callback(TransferProgress(
            self.transfer_id, self.direction, current_file, file_index,
            self.total_files, files_completed, bytes_transferred, self.total_bytes,
            percent, speed, eta,
        ))
        self.last_emit = now


class NetworkError(Exception):
    def __init__(self, message: str, *, phase: str = "connect", retryable: bool = False,
                 offer_sent: bool = False):
        super().__init__(message)
        self.phase, self.retryable, self.offer_sent = phase, retryable, offer_sent


class TransferCancelled(NetworkError):
    def __init__(self, phase: str = "file_stream"):
        super().__init__("Transfer canceled", phase=phase)


@dataclass(frozen=True)
class RouteAuthorization:
    remote_address: str
    transport: Transport
    session_id: str
    expires_at: float
    local_address: str | None = None
    missing_since: float | None = None


class InteractionCallbacks:
    def __init__(self, accept_transfer: Callable[[dict, list[dict]], TransferApproval | str | None],
                 status: Callable[[str], None], progress: Callable[[TransferProgress], None],
                 transfer_finished: Callable[[bool], None],
                 receive_finished: Callable[[ReceiveCompletion | None], None] = lambda _result: None,
                 result_finished: Callable[[TransferResult], None] | None = None,
                 route_started: Callable[[TransportMethod], None] | None = None,
                 trust_changed: Callable[[], None] | None = None,
                 receive_started: Callable[[dict], None] | None = None,
                 unauthorized_route: Callable[[str], None] | None = None,
                 activity: Callable[[TransferActivity], None] | None = None):
        self.accept_transfer = accept_transfer
        self.status = status
        self.progress = progress
        self.transfer_finished = transfer_finished
        self.receive_finished = receive_finished
        self.result_finished = result_finished
        self.route_started = route_started
        self.trust_changed = trust_changed
        self.receive_started = receive_started
        self.unauthorized_route = unauthorized_route
        self.activity = activity


def _local_address(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    return ip.is_private or ip.is_link_local or ip.is_loopback


def _identity_payload(identity: Identity) -> dict:
    return {"device_id": identity.device_id, "name": identity.display_name, "public_key": identity.public_b64}


class NetworkManager:
    def __init__(self, identity: Identity, store: LocalStore, callbacks: InteractionCallbacks):
        self.identity = identity
        self.store = store
        self.callbacks = callbacks
        self.running = True
        self._link_condition = threading.Condition()
        self._links: set[tuple[str, str]] = set()
        self._authorizations: dict[tuple[str, str], RouteAuthorization] = {}
        self._send_lock = threading.Lock()
        self._receive_lock = threading.Lock()
        self._client_slots = threading.BoundedSemaphore(4)
        self._worker_lock = threading.Lock()
        self._workers: set[threading.Thread] = set()
        self._clients: set[socket.socket] = set()
        self._transfer_state_lock = threading.Lock()
        self._send_cancel_event: threading.Event | None = None
        self._receive_cancel_event: threading.Event | None = None
        self._send_socket = None
        self._send_accepted = False
        self._receive_socket = None
        self._server_context = self._make_server_context()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        elif sys.platform != "win32":
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        requested_port = listener_port() if sys.platform == "win32" else 0
        try:
            self.listener.bind(("0.0.0.0", requested_port))
        except OSError as exc:
            self.listener.close()
            raise RuntimeError(f"LocalDrop TCP port {requested_port} is unavailable; close another instance "
                               "or set LOCALDROP_LISTEN_PORT before starting") from exc
        self.listener.listen(16)
        self.listener.settimeout(1)
        self.port = self.listener.getsockname()[1]
        logger.info("File listener ready on 0.0.0.0:%d (TLS 1.3)", self.port)
        self._start_worker(self._accept_loop, "share-listener")

    def _start_worker(self, target: Callable[[], None], name: str) -> None:
        if not hasattr(self, "_worker_lock"):
            self._worker_lock = threading.Lock()
        if not hasattr(self, "_workers"):
            self._workers = set()
        def run() -> None:
            try:
                target()
            finally:
                with self._worker_lock:
                    self._workers.discard(threading.current_thread())

        worker = threading.Thread(target=run, name=name)
        with self._worker_lock:
            self._workers.add(worker)
        worker.start()

    def _make_server_context(self) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        handle = tempfile.NamedTemporaryFile(prefix="lss-key-", suffix=".pem", delete=False)
        try:
            handle.write(export_private_key_pem(self.identity))
            handle.close()
            context.load_cert_chain(str(self.identity.certificate_path), handle.name)
        finally:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
        return context

    def _set_transfer_socket(self, direction: str, sock) -> None:
        with self._transfer_state_lock:
            setattr(self, f"_{direction}_socket", sock)

    def _clear_transfer_state(self, direction: str, cancel_event: threading.Event) -> None:
        with self._transfer_state_lock:
            if getattr(self, f"_{direction}_cancel_event") is cancel_event:
                setattr(self, f"_{direction}_cancel_event", None)
                setattr(self, f"_{direction}_socket", None)

    @staticmethod
    def _check_cancelled(cancel_event: threading.Event, phase: str) -> None:
        if cancel_event.is_set():
            raise TransferCancelled(phase)

    def cancel_active_transfer(self) -> bool:
        """Cancel active network work and close sockets to interrupt blocking I/O."""
        with self._transfer_state_lock:
            active = False
            sockets = []
            for direction in ("send", "receive"):
                event = getattr(self, f"_{direction}_cancel_event")
                if event is not None:
                    event.set()
                    active = True
                sock = getattr(self, f"_{direction}_socket")
                if sock is not None:
                    sockets.append(sock)
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        return active

    def interrupt_unaccepted_send(self) -> bool:
        """Stop only a sender whose offer has not been accepted yet."""
        with self._transfer_state_lock:
            if getattr(self, "_send_accepted", False) or self._send_cancel_event is None:
                return False
            self._send_cancel_event.set()
            sock = self._send_socket
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        return True

    def _connect(self, peer: DiscoveredPeer, expected_public_key: str | None = None,
                 timeout: float = CONNECT_TIMEOUT, local_address: str | None = None,
                 cancel_event: threading.Event | None = None, readiness: bool = False):
        if not _local_address(peer.host):
            raise NetworkError("Refusing an address that is not local or link-local")
        if readiness and not expected_public_key:
            raise NetworkError("Readiness verification requires a peer identity")
        raw = socket.socket(socket.AF_INET6 if ":" in peer.host else socket.AF_INET, socket.SOCK_STREAM)
        wrapped = None
        phase = "tcp_connect"
        interface_index = getattr(peer, "interface_index", None)
        try:
            if cancel_event:
                self._check_cancelled(cancel_event, phase)
                self._set_transfer_socket("send", raw)
            raw.settimeout(timeout)
            if interface_index is not None and sys.platform == "win32":
                # IP_UNICAST_IF takes the Windows interface index in network byte order.
                raw.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", interface_index))
            if local_address:
                raw.bind((local_address, 0))
            logger.debug("TCP connecting local=%s interface_index=%s remote=%s:%d timeout=%ss",
                        local_address, interface_index, peer.host, peer.port, timeout)
            raw.connect((peer.host, peer.port))
            actual_local = raw.getsockname()[0]
            logger.debug("TCP connected local=%s remote=%s:%d interface_index=%s",
                        actual_local, peer.host, peer.port, interface_index)
            if local_address and actual_local != local_address:
                raise NetworkError(f"Selected local address {local_address}, but socket used {actual_local}")
            phase = "tls_handshake"
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            wrapped = context.wrap_socket(raw, server_hostname=None)
            if cancel_event:
                self._set_transfer_socket("send", wrapped)
                self._check_cancelled(cancel_event, phase)
            cert = x509.load_der_x509_certificate(wrapped.getpeercert(binary_form=True))
            raw_key = cert.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            if expected_public_key and raw_key != unb64(expected_public_key):
                raise NetworkError("The remote device identity changed; transfer stopped")
            method = classify_transport(peer.transport, actual_local, interface_index,
                                        remote_address=peer.host)
            if not readiness:
                self._send_method = method
                logger.info("Established %s transfer connection remote=%s:%d", method.value, peer.host, peer.port)
                if self.callbacks.route_started:
                    self.callbacks.route_started(method)
                logger.info("TLS established remote=%s:%d", peer.host, peer.port)
            return wrapped
        except Exception as exc:
            (logger.debug if readiness or phase == "tcp_connect" else logger.warning)(
                "Connection failed phase=%s remote=%s:%d local=%s: %s",
                phase, peer.host, peer.port, local_address, exc)
            logger.debug("Connection failure details", exc_info=True)
            (wrapped or raw).close()
            if cancel_event and cancel_event.is_set():
                raise TransferCancelled(phase) from exc
            raise NetworkError(f"{phase} to {peer.host}:{peer.port}: {exc}", phase=phase,
                               retryable=phase == "tcp_connect") from exc

    def verify_route(self, peer: DiscoveredPeer, timeout: float = 2.0) -> bool:
        """Verify listener and TLS identity without offering or recording a file."""
        trusted = self.store.peer(peer.device_id)
        if trusted and (trusted["blocked"] or trusted["public_key"] != peer.public_key):
            logger.debug("Readiness identity rejected device=%s remote=%s", peer.device_id, peer.host)
            return False
        sock = None
        try:
            sock = self._connect(peer, trusted["public_key"] if trusted else peer.public_key,
                                 timeout=timeout, local_address=peer.local_interface,
                                 readiness=True)
            sock.settimeout(timeout)
            nonce = uuid.uuid4().hex
            send_control(sock, {"type": "readiness_probe", "nonce": nonce})
            kind, response = recv_frame(sock)
            return kind == "json" and response == {"type": "readiness_ack", "nonce": nonce}
        except (OSError, NetworkError, ValueError) as exc:
            logger.debug("Readiness verification failed device=%s remote=%s: %s",
                         peer.device_id, peer.host, exc)
            return False
        finally:
            if sock is not None:
                sock.close()

    def authorize_route(self, remote_address: str, transport: Transport, session_id: str,
                        ttl: float = 120, local_address: str | None = None) -> None:
        if not _local_address(remote_address):
            raise ValueError("Route authorization must use a local address")
        authorization = RouteAuthorization(remote_address, transport, session_id,
                                           time.monotonic() + ttl, local_address)
        with self._link_condition:
            previous = self._authorizations.get((remote_address, session_id))
            self._authorizations[(remote_address, session_id)] = authorization
            self._link_condition.notify_all()
        logger.debug("Authorization %s transport=%s remote=%s session=%s expires_at=%.3f",
                     "renewed" if previous else "created", transport.value, remote_address,
                     session_id, authorization.expires_at)

    def sync_lan_routes(self, routes: list[DiscoveredPeer], now: float | None = None) -> None:
        """Renew visible LAN routes; allow short empty mDNS snapshots to recover."""
        current = time.monotonic() if now is None else now
        if not hasattr(self, "_lan_auth_logged_at"):
            self._lan_auth_logged_at = {}
        desired = {(route.host, f"mdns:{route.device_id}:{route.host}"): route
                   for route in routes}
        with self._link_condition:
            for key, route in desired.items():
                previous = self._authorizations.get(key)
                authorization = RouteAuthorization(route.host, Transport.LAN, key[1],
                                                   current + LAN_AUTH_TTL, route.local_interface)
                self._authorizations[key] = authorization
                if (previous is None or previous.local_address != route.local_interface or
                        current - self._lan_auth_logged_at.get(key, float("-inf")) >= 60):
                    logger.debug("LAN authorization %s remote=%s session=%s local=%s expires_at=%.3f",
                                 "renewed" if previous else "created", route.host, key[1],
                                 route.local_interface, authorization.expires_at)
                    self._lan_auth_logged_at[key] = current
            for key, value in list(self._authorizations.items()):
                if value.transport != Transport.LAN or key in desired or value.missing_since is not None:
                    continue
                self._authorizations[key] = replace(value, missing_since=current)
                logger.debug("LAN authorization missing remote=%s session=%s reason=discovery_snapshot_missing "
                             "grace_until=%.3f", value.remote_address, value.session_id,
                             current + LAN_MISSING_GRACE)
            self._prune_authorizations_locked(current)
            self._link_condition.notify_all()

    def _prune_authorizations_locked(self, now: float) -> None:
        for key, value in list(self._authorizations.items()):
            reason = ("expired" if value.expires_at <= now else
                      "discovery_missing" if value.transport == Transport.LAN
                      and value.missing_since is not None
                      and now - value.missing_since >= LAN_MISSING_GRACE else None)
            if reason:
                del self._authorizations[key]
                if hasattr(self, "_lan_auth_logged_at"):
                    self._lan_auth_logged_at.pop(key, None)
                logger.debug("Authorization removed transport=%s remote=%s session=%s "
                             "reason=%s expires_at=%.3f", value.transport.value, value.remote_address,
                             value.session_id, reason, value.expires_at)

    def register_link(self, local_address: str, remote_address: str) -> None:
        """Compatibility wrapper for a Wi-Fi Direct route authorization."""
        self.authorize_route(remote_address, Transport.WIFI_DIRECT, "wifi-direct", 330, local_address)

    def clear_links(self) -> None:
        """End Wi-Fi Direct sessions without revoking discovered LAN routes."""
        with self._link_condition:
            self._links.clear()
            for key, value in list(self._authorizations.items()):
                if value.transport == Transport.WIFI_DIRECT:
                    del self._authorizations[key]
                    logger.debug("Authorization removed transport=%s remote=%s session=%s "
                                 "reason=wifi_direct_cleanup expires_at=%.3f",
                                 value.transport.value, value.remote_address, value.session_id,
                                 value.expires_at)

    def clear_lan_authorizations(self, reason: str = "explicit_lan_reset") -> None:
        """Explicit LAN teardown; never use for a temporary empty discovery list."""
        with self._link_condition:
            for key, value in list(self._authorizations.items()):
                if value.transport == Transport.LAN:
                    del self._authorizations[key]
                    if hasattr(self, "_lan_auth_logged_at"):
                        self._lan_auth_logged_at.pop(key, None)
                    logger.debug("Authorization removed transport=%s remote=%s session=%s "
                                 "reason=%s expires_at=%.3f", value.transport.value,
                                 value.remote_address, value.session_id, reason, value.expires_at)

    def invalidate_changed_lan_routes(self, current_addresses: set[str]) -> None:
        """Immediately drop LAN routes whose receiving interface disappeared."""
        with self._link_condition:
            for key, value in list(self._authorizations.items()):
                if value.transport != Transport.LAN:
                    continue
                if value.local_address in current_addresses:
                    continue
                del self._authorizations[key]
                if hasattr(self, "_lan_auth_logged_at"):
                    self._lan_auth_logged_at.pop(key, None)
                logger.debug("Authorization removed transport=lan remote=%s session=%s "
                             "reason=network_interface_changed local=%s expires_at=%.3f",
                             value.remote_address, value.session_id, value.local_address,
                             value.expires_at)

    def _accept_loop(self) -> None:
        while self.running:
            try:
                client, address = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self._client_slots.acquire(blocking=False):
                client.close()
                continue
            with self._worker_lock:
                self._clients.add(client)
            self._start_worker(lambda: self._run_client(client, address), "share-client")

    def _run_client(self, client, address) -> None:
        try:
            self._handle_client(client, address)
        finally:
            with self._worker_lock:
                self._clients.discard(client)
            self._client_slots.release()

    def _handle_client(self, raw, address) -> None:
        endpoint = (raw.getsockname()[0], address[0])
        with self._link_condition:
            # A queued Qt endpoint notification may arrive just after TCP accept.
            def matching_authorization() -> RouteAuthorization | None:
                now = time.monotonic()
                self._prune_authorizations_locked(now)
                return next((value for value in self._authorizations.values()
                             if value.remote_address == address[0]
                             and value.local_address in (None, endpoint[0])), None)
            allowed = self._link_condition.wait_for(
                lambda: matching_authorization() is not None or not self.running,
                2,
            )
            authorization = matching_authorization() if allowed and self.running else None
            allowed = authorization is not None
        if not allowed:
            with self._link_condition:
                expected = sorted({value.remote_address for value in self._authorizations.values()})
            logger.warning("Rejected socket outside an authorized transfer route: %s; expected sources=%s",
                           endpoint, expected)
            callback = getattr(self.callbacks, "unauthorized_route", None)
            now = time.monotonic()
            if (callback and self.running and _local_address(address[0])
                    and now - getattr(self, "_last_rejected_refresh", float("-inf")) >= 10):
                self._last_rejected_refresh = now
                callback(address[0])
            raw.close()
            return
        sock = None
        receiving = False
        method = TransportMethod.LAN
        cancel_event = threading.Event()
        completion = None
        try:
            raw.settimeout(CONNECT_TIMEOUT)
            sock = self._server_context.wrap_socket(raw, server_side=True)
            with self._worker_lock:
                self._clients.discard(raw)
                self._clients.add(sock)
            sock.settimeout(CONNECT_TIMEOUT)
            kind, first = recv_frame(sock)
            if kind != "json" or not isinstance(first, dict):
                raise NetworkError("Expected a control message")
            if first.get("type") == "readiness_probe":
                nonce = first.get("nonce")
                if not isinstance(nonce, str) or len(nonce) != 32 or any(
                    character not in "0123456789abcdef" for character in nonce
                ):
                    raise NetworkError("Invalid readiness nonce")
                send_control(sock, {"type": "readiness_ack", "nonce": nonce})
                logger.debug("Readiness probe answered remote=%s local=%s", address[0], endpoint[0])
                return
            if first == {"type": "capability_query", "capability": FOLDER_CAPABILITY}:
                send_control(sock, {"type": "capability_ack", "capability": FOLDER_CAPABILITY})
                kind, first = recv_frame(sock)
                if kind != "json" or not isinstance(first, dict):
                    raise NetworkError("Expected a transfer offer")
            if first.get("type") != "offer":
                raise NetworkError("Unknown request")
            receiving = self._receive_lock.acquire(blocking=False)
            if not receiving:
                logger.debug("Receiver busy; declined incoming offer remote=%s", address[0])
                send_control(sock, {"type": "decision", "accepted": False, "reason": "Receiver busy"})
                return
            with self._transfer_state_lock:
                self._receive_cancel_event = cancel_event
                self._receive_socket = sock
            self._receive_offer_started = False
            self._receive_accepted = False
            route_transport = (authorization.transport if authorization.local_address in (None, endpoint[0])
                               else Transport.LAN)
            method = classify_transport(route_transport, endpoint[0], remote_address=address[0])
            logger.info("Accepted %s transfer connection from %s", method.value, address[0])
            if self.callbacks.route_started:
                self.callbacks.route_started(method)
            sock.settimeout(APPROVAL_TIMEOUT)
            completion = self._receive_files(sock, first, cancel_event, method)
        except TransferCancelled:
            logger.info("Incoming transfer canceled remote=%s", address)
            if receiving and getattr(self, "_receive_offer_started", False):
                completion = self._receive_outcome(first, "cancelled", "Transfer canceled", method)
        except Exception as exc:
            if not receiving:
                logger.debug("Incoming control connection failed remote=%s: %s", address[0], exc,
                             exc_info=True)
            elif cancel_event.is_set():
                logger.info("Incoming transfer canceled remote=%s", address)
                if getattr(self, "_receive_offer_started", False):
                    completion = self._receive_outcome(first, "cancelled", "Transfer canceled", method)
            else:
                logger.warning("Incoming transfer failed remote=%s: %s", address, exc)
                logger.debug("Incoming transfer failure details", exc_info=True)
                if getattr(self, "_receive_offer_started", False):
                    completion = self._receive_outcome(first, "failed", str(exc), method)
                    try:
                        if self._receive_accepted:
                            send_control(sock, {"type": "result", "status": "failed", "reason": str(exc)})
                        else:
                            send_control(sock, {"type": "decision", "accepted": False, "reason": str(exc)})
                    except (OSError, ValueError):
                        pass
                else:
                    self.callbacks.status(f"Incoming connection failed: {exc}")
        finally:
            if receiving:
                self._clear_transfer_state("receive", cancel_event)
                try:
                    if completion is not None:
                        self.callbacks.receive_finished(completion)
                finally:
                    self._receive_lock.release()
            try:
                (sock or raw).close()
            except OSError:
                pass
            with self._worker_lock:
                self._clients.discard(sock or raw)

    def _receive_outcome(self, offer: dict, status: str, reason: str,
                         method: TransportMethod) -> ReceiveCompletion:
        files = offer.get("files", [])
        sender = offer.get("sender", {})
        now = time.monotonic()
        offer_started = getattr(self, "_receive_offer_started_at", None)
        stream_started = getattr(self, "_receive_stream_started_at", None)
        return ReceiveCompletion(str(sender.get("name") or "Nearby device"), len(files),
                                 sum(int(item.get("size", 0)) for item in files), "",
                                 status=status, reason=reason,
                                 files=self._offer_roots(offer),
                                 received_bytes=getattr(self, "_receive_actual_bytes", 0),
                                 elapsed_seconds=now - offer_started if offer_started is not None else None,
                                 stream_seconds=now - stream_started if stream_started is not None else None,
                                 method=method.value, transfer_id=str(offer.get("transfer_id", "")))


    @staticmethod
    def _offer_roots(offer: dict) -> tuple[str, ...]:
        return tuple(name for name in (*offer.get("directories", ()),
                                       *(item["name"] for item in offer["files"])) if "/" not in name)

    def _activity(self, transfer_id: str, direction: str, phase: TransferPhase,
                  method: TransportMethod | None = None) -> None:
        callback = getattr(self.callbacks, "activity", None)
        if callback:
            callback(TransferActivity(transfer_id, direction, phase, method.value if method else None))

    def send_files(self, peer: DiscoveredPeer, paths: list[Path], *,
                   expected_public_key: str | None = None, local_address: str | None = None,
                   transfer_id: str | None = None) -> None:
        if not self._send_lock.acquire(blocking=False):
            logger.warning("Ignoring duplicate send request for %s", peer.device_id)
            return
        cancel_event = threading.Event()
        transfer_id = transfer_id or uuid.uuid4().hex
        with self._transfer_state_lock:
            self._send_cancel_event = cancel_event
            self._send_socket = None
            self._send_method = None
            self._send_accepted = False
        def work():
            route_started = time.monotonic()
            succeeded = False
            offer_sent = False
            sent = 0
            files: list[dict] = []
            roots: tuple[str, ...] = ()
            file_count = None
            declined = False
            stream_started_at: float | None = None
            stream_finished_at: float | None = None
            failure: Exception | None = None
            sock = None
            phase = "manifest"
            try:
                trusted = self.store.peer(peer.device_id)
                if not expected_public_key and not trusted:
                    raise NetworkError("Missing receiver public key; rediscover the device")
                if trusted and (trusted["blocked"] or (expected_public_key and trusted["public_key"] != expected_public_key)):
                    raise NetworkError("Device blocked or identity changed")
                self._activity(transfer_id, "send", TransferPhase.MANIFEST)

                def check_manifest_cancelled() -> None:
                    self._check_cancelled(cancel_event, "manifest")

                selections, sources, directories = scan_sources(paths, check_manifest_cancelled)
                roots = tuple(item.path.name for item in selections)
                file_count = len(sources)
                if directories:
                    # Reject structure and size limits before checksumming the data.
                    validate_tree([{"name": source.name, "size": source.size, "sha256": "0" * 64}
                                   for source in sources], directories)
                elif len(sources) > 100:
                    raise ValueError("An ordinary transfer may contain at most 100 files")
                for source in sources:
                    check_manifest_cancelled()
                    digest = hashlib.sha256()
                    with source.open() as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            check_manifest_cancelled()
                            digest.update(chunk)
                    files.append({"name": source.name, "size": source.size,
                                  "sha256": digest.hexdigest()})
                offer = {
                    "type": "offer", "version": 2 if directories else 1, "transfer_id": transfer_id,
                    "sender": _identity_payload(self.identity), "files": files, "time": int(time.time()),
                }
                if directories:
                    offer["directories"] = directories
                offer["signature"] = self.identity.sign(canonical(offer))
                if len(canonical(offer)) > MAX_CONTROL:
                    raise ValueError("The signed file manifest exceeds the size limit")
                phase = "connect"
                self._activity(transfer_id, "send", TransferPhase.CONNECT)
                connect_error = None
                # LAN discovery can supply several addresses. Give each address
                # one TCP attempt so a dead APIPA endpoint cannot consume the
                # whole connection budget. Radio negotiation may still settle.
                attempts = 1 if peer.transport == Transport.LAN else CONNECT_ATTEMPTS
                for attempt in range(1, attempts + 1):
                    self._check_cancelled(cancel_event, "connect")
                    try:
                        sock = self._connect(
                            peer,
                            trusted["public_key"] if trusted else expected_public_key,
                            timeout=8,
                            local_address=local_address,
                            cancel_event=cancel_event,
                        )
                        break
                    except NetworkError as exc:
                        connect_error = exc
                        if not exc.retryable or attempt == attempts:
                            raise
                        logger.warning(
                            "%s route is not ready; retrying TCP connection in %ss: %s",
                            getattr(getattr(peer, "transport", Transport.WIFI_DIRECT), "value", "route")
                            .replace("_", " ").title(), CONNECT_RETRY_DELAY,
                            exc,
                        )
                        if cancel_event.wait(CONNECT_RETRY_DELAY):
                            raise TransferCancelled("connect")
                if sock is None and connect_error:
                    raise connect_error
                if directories:
                    query = {"type": "capability_query", "capability": FOLDER_CAPABILITY}
                    try:
                        send_control(sock, query)
                        kind, answer = recv_frame(sock)
                    except (OSError, ValueError) as exc:
                        raise NetworkError("The receiver did not confirm folder support. Update the receiver app.") from exc
                    if kind != "json" or answer != {**query, "type": "capability_ack"}:
                        raise NetworkError("The receiver does not support folder transfers. Update the receiver app.")
                phase = "receiver_approval"
                sock.settimeout(APPROVAL_TIMEOUT)
                logger.info("Transfer %s waiting for approval remote=%s:%d", transfer_id, peer.host, peer.port)
                send_control(sock, offer)
                offer_sent = True
                self._activity(transfer_id, "send", TransferPhase.APPROVAL, self._send_method)
                kind, decision = recv_frame(sock)
                self._check_cancelled(cancel_event, "receiver_approval")
                if (kind != "json" or not isinstance(decision, dict)
                        or decision.get("type", "decision") != "decision"
                        or not isinstance(decision.get("accepted"), bool)):
                    raise NetworkError("Invalid transfer decision")
                if not decision["accepted"]:
                    reason = str(decision.get("reason") or "Transfer declined")
                    declined = decision.get("status") == "declined" or reason == "Transfer declined"
                    raise NetworkError(reason)
                with self._transfer_state_lock:
                    self._send_accepted = True
                if not trusted and expected_public_key:
                    self.store.trust_peer(peer.device_id, peer.display_name, expected_public_key)
                    if self.callbacks.trust_changed:
                        self.callbacks.trust_changed()
                phase = "file_stream"
                sock.settimeout(STREAM_TIMEOUT)
                self._activity(transfer_id, "send", TransferPhase.STREAM, self._send_method)
                stream_started_at = time.monotonic()
                total = sum(item["size"] for item in files)
                tracker = _ProgressTracker(
                    self.callbacks.progress, transfer_id, "send", total, len(files)
                )
                for index, source in enumerate(sources):
                    self._check_cancelled(cancel_event, "file_stream")
                    tracker.update(sent, source.name, index + 1, index, force=True)
                    send_control(sock, {"type": "file_start", "index": index})
                    digest = hashlib.sha256()
                    with source.open() as stream:
                        remaining = source.size
                        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
                            self._check_cancelled(cancel_event, "file_stream")
                            remaining -= len(chunk)
                            if remaining < 0:
                                raise ValueError(f"Source file changed: {source.path}")
                            digest.update(chunk)
                            send_chunk(sock, chunk)
                            sent += len(chunk)
                            tracker.update(sent, source.name, index + 1, index)
                        if remaining or digest.hexdigest() != files[index]["sha256"]:
                            raise ValueError(f"Source file changed: {source.path}")
                    send_control(sock, {"type": "file_end", "index": index})
                    tracker.update(sent, source.name, index + 1, index + 1, force=True)
                send_control(sock, {"type": "transfer_end"})
                stream_finished_at = time.monotonic()
                phase = "receiver_verification"
                self._activity(transfer_id, "send", TransferPhase.VERIFY, self._send_method)
                kind, result = recv_frame(sock)
                self._check_cancelled(cancel_event, "receiver_verification")
                if kind != "json" or not isinstance(result, dict) or result.get("type", "result") != "result":
                    raise NetworkError("Invalid transfer result")
                if result.get("status") != "complete":
                    raise NetworkError(result.get("reason", "Receiver could not verify the files"))
                succeeded = True
                self._record_completed_transfer(transfer_id, peer.device_id, "sent", offer, self._send_method)
            except Exception as exc:
                failure = exc
                if isinstance(exc, TransferCancelled) or cancel_event.is_set():
                    failure = exc if isinstance(exc, TransferCancelled) else TransferCancelled(phase)
                    logger.info("Transfer %s canceled phase=%s", transfer_id, phase)
                else:
                    (logger.debug if isinstance(exc, NetworkError) and exc.retryable
                     and not offer_sent else logger.warning)(
                        "Transfer %s failed phase=%s remote=%s:%d: %s",
                        transfer_id, phase, peer.host, peer.port, exc)
                    logger.debug("Transfer failure details", exc_info=True)
            finally:
                try:
                    if sock:
                        sock.close()
                except Exception:
                    pass
                method = getattr(self._send_method, "value", None)
                self._clear_transfer_state("send", cancel_event)
                with self._transfer_state_lock:
                    self._send_accepted = False
                self._send_lock.release()
                transport = getattr(peer, "transport", None) or Transport.LAN
                if not isinstance(failure, TransferCancelled):
                    try:
                        self.store.record_route(peer.device_id, transport.value,
                                                f"{peer.host}:{peer.port}",
                                                time.monotonic() - route_started, succeeded)
                    except Exception:
                        logger.exception("Could not save route outcome for transfer %s", transfer_id)
                if self.callbacks.result_finished:
                    phase_value = next((value for value in TransferPhase if value.value == phase), TransferPhase.CONNECT)
                    retryable = isinstance(failure, NetworkError) and getattr(failure, "retryable", False)
                    self.callbacks.result_finished(TransferResult(
                        succeeded, TransferPhase.COMPLETE if succeeded else phase_value,
                        retryable, offer_sent, "" if succeeded else str(failure),
                        transport=transport,
                        cancelled=isinstance(failure, TransferCancelled),
                        files=roots,
                        total_bytes=sum(item["size"] for item in files),
                        transferred_bytes=sent,
                        elapsed_seconds=time.monotonic() - route_started,
                        stream_seconds=((stream_finished_at or time.monotonic()) - stream_started_at
                                        if stream_started_at is not None else None),
                        method=method,
                        transfer_id=transfer_id,
                        declined=declined,
                        file_count=file_count,
                    ))
                self.callbacks.transfer_finished(succeeded)
        self._start_worker(work, "share-sender")

    def _receive_files(self, sock, offer: dict,
                       cancel_event: threading.Event | None = None,
                       method: TransportMethod = TransportMethod.LAN) -> ReceiveCompletion | None:
        cancel_event = cancel_event or threading.Event()
        self._check_cancelled(cancel_event, "offer")
        signature = offer.pop("signature", "")
        sender = offer.get("sender", {})
        device_id = str(sender.get("device_id") or "")
        sender_name = str(sender.get("name") or "Nearby device")
        sender_public_key = str(sender.get("public_key") or "")
        if not device_id or not sender_public_key:
            send_control(sock, {"type": "decision", "accepted": False, "reason": "Invalid sender identity"})
            return
        trusted = self.store.peer(device_id)
        if trusted and (trusted["blocked"] or trusted["public_key"] != sender_public_key):
            send_control(sock, {"type": "decision", "accepted": False, "reason": "Device identity changed"})
            return
        # A first transfer is trust-on-accept: prove ownership of the public key
        # in the signed offer, then store it only if the receiver accepts.
        verify(trusted["public_key"] if trusted else sender_public_key, signature, canonical(offer))
        if trusted and trusted.get("advertised_name") != sender_name:
            self.store.update_peer_name(device_id, sender_name)
            trusted = self.store.peer(device_id)
        if abs(int(time.time()) - int(offer.get("time", 0))) > 300:
            raise NetworkError("Stale transfer offer")
        try:
            uuid.UUID(hex=offer.get("transfer_id", ""))
        except (ValueError, TypeError):
            raise NetworkError("Invalid transfer identifier")
        version = offer.get("version", 1)
        if type(version) is not int or version not in (1, 2) or (version == 1 and "directories" in offer):
            send_control(sock, {"type": "decision", "accepted": False,
                                "reason": "Unsupported transfer manifest version"})
            return None
        try:
            if version == 2:
                offer["files"], offer["directories"] = validate_tree(offer.get("files"), offer.get("directories"))
            else:
                offer["files"] = validate_manifest(offer.get("files"))
        except ValueError as exc:
            send_control(sock, {"type": "decision", "accepted": False, "reason": f"Invalid manifest: {exc}"})
            return None
        self._receive_offer_started_at = time.monotonic()
        self._receive_stream_started_at = None
        self._receive_actual_bytes = 0
        transfer_id = offer["transfer_id"]
        if self.callbacks.receive_started:
            self.callbacks.receive_started({"sender_name": sender_name,
                                            "transfer_id": transfer_id, "method": method.value,
                                            "files": self._offer_roots(offer),
                                            "total_bytes": sum(item["size"] for item in offer["files"]),
                                            "file_count": len(offer["files"])})
        self._receive_offer_started = True
        offered_by = trusted or {
            "device_id": device_id,
            "name": sender_name,
            "public_key": sender_public_key,
            "blocked": False,
        }
        logger.info("Incoming offer transfer=%s sender=%s files=%d", offer["transfer_id"], sender_name, len(offer["files"]))
        self._activity(transfer_id, "receive", TransferPhase.APPROVAL, method)
        folder = (TransferApproval(str(_automatic_destination(sender_name)))
                  if trusted and trusted.get("auto_accept")
                  else self.callbacks.accept_transfer({**offered_by, "transfer_id": transfer_id}, offer["files"]))
        self._check_cancelled(cancel_event, "receiver_approval")
        if not folder:
            send_control(sock, {"type": "decision", "accepted": False, "reason": "Transfer declined",
                                "status": "declined"} if version == 2 else
                         {"type": "decision", "accepted": False, "reason": "Transfer declined"})
            return self._receive_outcome(offer, "declined", "Transfer declined", method)
        approval = folder if isinstance(folder, TransferApproval) else TransferApproval(str(folder))
        destination_dir = Path(approval.destination).absolute()
        if not trusted:
            self.store.trust_peer(device_id, sender_name, sender_public_key,
                                  auto_accept=approval.always_accept)
            trusted = self.store.peer(device_id)
            if self.callbacks.trust_changed:
                self.callbacks.trust_changed()
        elif approval.always_accept:
            self.store.set_auto_accept(device_id, True)
            if self.callbacks.trust_changed:
                self.callbacks.trust_changed()
        required = sum(int(item["size"]) for item in offer["files"])
        created_dirs: list[tuple[str, ...]] = []
        with guarded_directory(destination_dir, create=True) as approved:
            if required > shutil.disk_usage(destination_dir).free:
                send_control(sock, {"type": "decision", "accepted": False, "reason": "Insufficient disk space"})
                return self._receive_outcome(offer, "failed", "Insufficient disk space", method)
            try:
                with ExitStack() as containers:
                    root = approved
                    prefix: tuple[str, ...] = ()
                    if version == 2:
                        root = self._create_receive_container(approved, containers)
                        prefix = (root.path.name,)
                        created_dirs.append(prefix)
                        for name in offer["directories"]:
                            self._check_cancelled(cancel_event, "receiver_approval")
                            parts = tuple(name.split("/"))
                            with root.descendant(parts[:-1]) as parent, parent.child(parts[-1], exclusive=True):
                                created_dirs.append(prefix + parts)
                    sock.settimeout(STREAM_TIMEOUT)
                    self._check_cancelled(cancel_event, "receiver_approval")
                    send_control(sock, {"type": "decision", "accepted": True})
                    self._receive_accepted = True
                    received = self._receive_stream(sock, offer, cancel_event, method, root, required)
                    destination_dir = root.path
            except Exception:
                # Keep verified files as for v1. Remove only directories we created
                # that are still empty, with the same parent checks used for writes.
                for parts in reversed(created_dirs):
                    try:
                        with approved.descendant(parts[:-1]) as parent:
                            parent.remove_empty_directory(parts[-1])
                    except (OSError, ValueError):
                        pass
                raise
        stream_finished_at = time.monotonic()
        send_control(sock, {"type": "result", "status": "complete"})
        self._record_completed_transfer(transfer_id, sender["device_id"], "received", offer, method)
        return ReceiveCompletion(sender_name, len(offer["files"]), required, str(destination_dir),
                                 files=self._offer_roots(offer), received_bytes=received,
                                 elapsed_seconds=stream_finished_at - self._receive_offer_started_at,
                                 stream_seconds=stream_finished_at - self._receive_stream_started_at,
                                 method=method.value, transfer_id=transfer_id)

    def _record_completed_transfer(self, transfer_id: str, device_id: str, direction: str,
                                   offer: dict, method: TransportMethod | None) -> None:
        try:
            self.store.record_transfer(transfer_id, device_id, direction,
                                       {"files": offer["files"], "directories": offer.get("directories", []),
                                        "transport": method.value if method else None}, "complete")
        except Exception:
            logger.exception("Could not save the completed transfer %s", transfer_id)

    @staticmethod
    def _create_receive_container(parent: Directory, containers: ExitStack) -> Directory:
        occupied = {name.upper().casefold() for name in parent.names()}
        for index in range(len(occupied) + 100):
            name = "Received files" if index == 0 else f"Received files ({index})"
            if name.upper().casefold() not in occupied:
                try:
                    return containers.enter_context(parent.child(name, exclusive=True))
                except FileExistsError:
                    continue
        raise OSError("Could not create a new folder for this transfer")

    def _receive_stream(self, sock, offer: dict, cancel_event: threading.Event,
                        method: TransportMethod, destination_dir: Directory, total: int) -> int:
        transfer_id = offer["transfer_id"]
        self._receive_stream_started_at = time.monotonic()
        self._activity(transfer_id, "receive", TransferPhase.STREAM, method)
        received = 0
        tracker = _ProgressTracker(
            self.callbacks.progress, transfer_id, "receive", total,
            len(offer["files"]),
        )
        for expected_index, manifest in enumerate(offer["files"]):
            if expected_index:
                self._activity(transfer_id, "receive", TransferPhase.STREAM, method)
            self._check_cancelled(cancel_event, "file_stream")
            kind, start = recv_frame(sock)
            if kind != "json" or start != {"index": expected_index, "type": "file_start"}:
                raise NetworkError("Invalid file sequence")
            name = manifest["name"]
            parts = tuple(name.split("/"))
            digest = hashlib.sha256()
            count = 0
            tracker.update(received, manifest["name"], expected_index + 1,
                           expected_index, force=True)
            with destination_dir.descendant(parts[:-1]) as parent:
                leaf = parts[-1] if "directories" in offer else unique_filename(name, parent.names())
                with parent.partial_file(leaf) as (output, publish):
                    while count < manifest["size"]:
                        self._check_cancelled(cancel_event, "file_stream")
                        kind, chunk = recv_frame(sock)
                        self._check_cancelled(cancel_event, "file_stream")
                        if kind != "chunk" or not chunk or count + len(chunk) > manifest["size"]:
                            raise NetworkError("Invalid file chunk")
                        output.write(chunk)
                        digest.update(chunk)
                        count += len(chunk)
                        received += len(chunk)
                        self._receive_actual_bytes = received
                        tracker.update(received, manifest["name"], expected_index + 1,
                                       expected_index)
                    self._check_cancelled(cancel_event, "file_stream")
                    kind, end = recv_frame(sock)
                    if kind != "json" or end != {"index": expected_index, "type": "file_end"}:
                        raise NetworkError("Missing file terminator")
                    self._activity(transfer_id, "receive", TransferPhase.VERIFY, method)
                    if digest.hexdigest() != manifest["sha256"]:
                        raise NetworkError("File integrity verification failed")
                    self._check_cancelled(cancel_event, "receiver_verification")
                    publish()
                tracker.update(received, manifest["name"], expected_index + 1,
                               expected_index + 1, force=True)
        self._check_cancelled(cancel_event, "file_stream")
        kind, end = recv_frame(sock)
        self._check_cancelled(cancel_event, "file_stream")
        if kind != "json" or end != {"type": "transfer_end"}:
            raise NetworkError("Missing transfer terminator")
        return received

    def close(self) -> None:
        if not self.running:
            return
        self.running = False
        self.cancel_active_transfer()
        with self._link_condition:
            self._links.clear()
            self._link_condition.notify_all()
        self.listener.close()
        with self._worker_lock:
            clients = list(self._clients)
        for client in clients:
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            client.close()

    def join(self, timeout: float = 10) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            with self._worker_lock:
                workers = [worker for worker in self._workers if worker is not threading.current_thread()]
            if not workers:
                return True
            for worker in workers:
                worker.join(max(0, deadline - time.monotonic()))
            if time.monotonic() >= deadline:
                with self._worker_lock:
                    remaining = [worker.name for worker in self._workers if worker.is_alive()]
                if remaining:
                    logger.error("TCP workers still active after shutdown timeout: %s", remaining)
                return not remaining


def _automatic_destination(device_name: str) -> Path:
    safe = "".join(character if character.isalnum() or character in " .-_" else "_"
                   for character in device_name).strip(" .")[:80] or "Unknown device"
    try:
        validate_path(safe, nested=False)
    except ValueError:
        safe = "Unknown device"
    return Path.home() / "Downloads" / "Local Secure Share" / safe
