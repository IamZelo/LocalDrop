from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import platform
import sys
import threading
import traceback
import uuid
from typing import Callable

from .identity import b64, unb64

MAGIC = b"LSS1"
CUSTOM_OUI = bytes((0xFA, 0xCE, 0x01))
IE_PROPERTY = "System.Devices.WiFiDirect.InformationElements"
logger = logging.getLogger("secure_share.radio.winrt")


class RadioOperationError(RuntimeError):
    def __init__(self, phase: str, message: str, *, status: str | None = None):
        super().__init__(message)
        self.phase = phase
        self.status = status


def _enum_name(value: object) -> str:
    return str(getattr(value, "name", value))


def _enum_member(enum_type, name: str):
    """Resolve enum names across PyWinRT projections that use lower/upper case."""
    for candidate in (name.lower(), name.upper(), name):
        value = getattr(enum_type, candidate, None)
        if value is not None:
            return value
    raise ValueError(f"Unsupported {enum_type.__name__} value: {name}")


def _exception_event(error_event: str, exc: BaseException, attempt_id: str | None = None) -> dict:
    raw_hresult = getattr(exc, "hresult", getattr(exc, "winerror", None))
    if isinstance(raw_hresult, int):
        hresult = f"0x{raw_hresult & 0xFFFFFFFF:08X} ({raw_hresult})"
    else:
        hresult = None
    return {
        "event": error_event,
        "message": str(exc) or repr(exc),
        "phase": getattr(exc, "phase", "unknown"),
        "status": getattr(exc, "status", None),
        "exception_type": type(exc).__name__,
        "hresult": hresult,
        "traceback": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)),
        "attempt_id": attempt_id,
    }


REQUIRED_MODULES = (
    "winrt.runtime",
    "winrt.windows.devices.enumeration",
    "winrt.windows.devices.wifidirect",
    "winrt.windows.foundation",
    "winrt.windows.foundation.collections",
    "winrt.windows.security.cryptography",
    "winrt.windows.storage.streams",
)


def available() -> bool:
    return not missing_modules()


def missing_modules() -> list[str]:
    missing = []
    for module in REQUIRED_MODULES:
        try:
            __import__(module)
        except (ImportError, ModuleNotFoundError):
            missing.append(module)
    return missing


def _advertisement_payload(device_id: str, port: int, token: bytes,
                           public_key: str, display_name: str = "") -> bytes:
    identity = device_id.encode("utf-8")
    name = display_name.strip().encode("utf-8")
    if len(identity) > 64:
        raise ValueError("device identity is too long for Wi-Fi Direct discovery")
    if len(name) > 80:
        raise ValueError("device name is too long for Wi-Fi Direct discovery")
    public_key_raw = unb64(public_key) if public_key else b""
    return (MAGIC + token + port.to_bytes(2, "big") + bytes((len(identity),)) + identity
            + public_key_raw + bytes((len(name),)) + name)


def _parse_advertisement_payload(value: bytes) -> tuple[str, int, str, str, str] | None:
    if len(value) < 15 or not value.startswith(MAGIC):
        return None
    token = value[4:12].hex().upper()
    port = int.from_bytes(value[12:14], "big")
    identity_length = value[14]
    identity_end = 15 + identity_length
    key_end = identity_end + 32
    if len(value) < key_end:
        return None
    try:
        device_id = value[15:identity_end].decode("utf-8", errors="strict")
    except UnicodeError:
        return None
    public_key = b64(value[identity_end:key_end])
    display_name = ""
    if len(value) > key_end:
        name_length = value[key_end]
        name_end = key_end + 1 + name_length
        if len(value) < name_end:
            return None
        try:
            display_name = value[key_end + 1:name_end].decode("utf-8", errors="strict").strip()
        except UnicodeError:
            return None
    if not token or not port or not device_id:
        return None
    return token, port, device_id, public_key, display_name


class PythonWinRTRadio:
    """Windows Wi-Fi Direct discovery and connection control via PyWinRT."""

    def __init__(
        self, device_id: str, port: int, on_event: Callable[[dict], None], public_key: str = "",
        display_name: str = "",
    ):
        self.device_id = device_id
        self.public_key = public_key
        self.display_name = display_name
        self.on_event = on_event
        self.port = port
        self.loop: asyncio.AbstractEventLoop | None = None
        self.stop_event: asyncio.Event | None = None
        self.started = False
        self.start_error: str | None = None
        self.main_task: asyncio.Task | None = None
        self.stopped = False
        self.wifi_publisher = None
        self.wifi_group_owner = False
        self.wifi_listener = None
        self.wifi_watcher = None
        self.wifi_scan_devices: dict[str, object] = {}
        self.wifi_scan_matches: set[str] = set()
        self.connections: dict[str, object] = {}
        self.event_tokens: list[tuple[object, str, object]] = []
        self._wifi_direct_in_progress = False
        self._scanning = False
        self.connect_task = None
        self.command_tasks = set()
        self._pending_decisions: set[threading.Event] = set()
        self.token = hashlib.sha256(device_id.encode() + os.urandom(32)).digest()[:8]

    @property
    def supported(self) -> bool:
        return available()

    def start(self) -> bool:
        if not self.supported:
            self.start_error = f"Missing Python WinRT modules: {', '.join(missing_modules())}"
            logger.debug("%s", self.start_error)
            return False
        try:
            self.loop = asyncio.get_event_loop()
        except RuntimeError:
            self.start_error = "The radio worker asyncio event loop has not been installed"
            logger.debug("Python WinRT startup requires a worker asyncio event loop", exc_info=True)
            return False
        if self.loop.is_closed():
            self.start_error = "The Qt asyncio event loop is closed"
            return False
        logger.info("Starting in-process Python WinRT radio backend on its worker event loop")
        self.main_task = self.loop.create_task(self._run_main(), name="python-winrt-radio")
        return True

    async def _run_main(self) -> None:
        try:
            await self._main()
        except Exception as exc:
            logger.warning("Wi-Fi Direct unavailable. LAN and Ethernet remain available: %s", exc)
            logger.debug("Python WinRT radio task failure", exc_info=True)
            self.start_error = str(exc)
            event = _exception_event("fatal", exc)
            event["message"] = f"Python WinRT radio failed: {event['message']}"
            self.on_event(event)
        finally:
            self._stop_radios()

    async def _main(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.stop_event = asyncio.Event()
        logger.info(
            "Radio diagnostics: Windows=%s Python=%s thread=%s",
            platform.platform(), sys.version.replace("\n", " "), threading.current_thread().name,
        )
        self.publisher_ready = asyncio.Event()
        self._start_wifi_direct()
        try:
            await asyncio.wait_for(self.publisher_ready.wait(), 20)
        except TimeoutError as exc:
            raise RadioOperationError("wifi_direct_startup", "Windows did not start the Wi-Fi Direct publisher within 20 seconds. Check Wi-Fi, Mobile Hotspot, and adapter support.") from exc
        self.started = True
        self.on_event({"event": "ready", "wifi_direct": True, "implementation": "python-winrt"})
        await self.stop_event.wait()


    @staticmethod
    def _buffer(data: bytes):
        from winrt.windows.security.cryptography import CryptographicBuffer

        return CryptographicBuffer.create_from_byte_array(data)

    @staticmethod
    def _bytes(buffer) -> bytes:
        try:
            return bytes(buffer)
        except TypeError:
            from winrt.windows.security.cryptography import CryptographicBuffer

            return bytes(CryptographicBuffer.copy_to_byte_array(buffer))

    def _remember_event(self, owner, event: str, token) -> None:
        self.event_tokens.append((owner, event, token))


    def _start_wifi_direct(self) -> None:
        from winrt.windows.devices.wifidirect import (
            WiFiDirectAdvertisementListenStateDiscoverability,
            WiFiDirectAdvertisementPublisher,
            WiFiDirectConnectionListener,
            WiFiDirectInformationElement,
        )

        self.wifi_publisher = WiFiDirectAdvertisementPublisher()
        advertisement = self.wifi_publisher.advertisement
        advertisement.listen_state_discoverability = WiFiDirectAdvertisementListenStateDiscoverability.INTENSIVE
        advertisement.is_autonomous_group_owner_enabled = True
        element = WiFiDirectInformationElement()
        element.oui = self._buffer(CUSTOM_OUI)
        element.oui_type = 1
        element.value = self._buffer(_advertisement_payload(
            self.device_id, self.port, self.token, self.public_key, self.display_name
        ))
        advertisement.information_elements.append(element)
        token = self.wifi_publisher.add_status_changed(self._publisher_status_changed)
        self._remember_event(self.wifi_publisher, "status_changed", token)

        if self.wifi_listener is None:
            self.wifi_listener = WiFiDirectConnectionListener()
            token = self.wifi_listener.add_connection_requested(self._connection_requested)
            self._remember_event(self.wifi_listener, "connection_requested", token)
        self.wifi_publisher.start()

    def _publisher_status_changed(self, _sender, args) -> None:
        status, error = _enum_name(args.status), _enum_name(args.error)
        logger.debug("Wi-Fi Direct publisher status=%s error=%s", status, error)
        if status.startswith("STARTED") and self.loop and hasattr(self, "publisher_ready"):
            self.loop.call_soon_threadsafe(self.publisher_ready.set)
        self.on_event({"event": "wifi_direct_status", "status": status, "error": error})

    def _connection_requested(self, _sender, args) -> None:
        try:
            request = args.get_connection_request()
            information = request.device_information
            logger.info(
                "Incoming Wi-Fi Direct connection request id=%s name=%r paired=%s can_pair=%s",
                information.id, information.name, information.pairing.is_paired, information.pairing.can_pair,
            )
            assert self.loop
            self.loop.call_soon_threadsafe(
                lambda: self._schedule(self._approve_incoming_request(request))
            )
        except Exception as exc:
            logger.exception("Could not open incoming Wi-Fi Direct connection request")
            event = _exception_event("wifi_direct_error", exc)
            event["phase"] = "wifi_direct_request"
            self.on_event(event)

    async def _approve_incoming_request(self, request) -> None:
        if self._wifi_direct_in_progress:
            request.close()
            return
        self._wifi_direct_in_progress = True
        request_id = uuid.uuid4().hex
        try:
            decision = threading.Event()
            self._pending_decisions.add(decision)
            event = {
                "event": "wifi_direct_connection_request",
                "name": request.device_information.name or "Nearby device",
                "id": request.device_information.id,
                "request_id": request_id,
                "accepted": False,
                "_decision": decision,
            }
            self.on_event(event)
            decided = await asyncio.to_thread(decision.wait, 30)
            if not decided or not event["accepted"]:
                logger.info("Incoming Wi-Fi Direct request was declined or timed out")
                return
            logger.info("Incoming transport accepted; file approval is still required")
            await asyncio.wait_for(self._accept_request(request, request_id), 90)
        except TimeoutError:
            self.on_event({"event": "wifi_direct_error", "phase": "wifi_direct_accept", "request_id": request_id,
                           "message": "Incoming Wi-Fi Direct negotiation timed out after 90 seconds"})
        finally:
            if "decision" in locals():
                self._pending_decisions.discard(decision)
            request.close()
            self._wifi_direct_in_progress = False

    async def _pair_for_wifi_direct(self, information, is_go_intent: bool = False):
        from winrt.windows.devices.wifidirect import (
            WiFiDirectConfigurationMethod,
            WiFiDirectConnectionParameters,
            WiFiDirectPairingProcedure,
        )

        parameters = WiFiDirectConnectionParameters()
        parameters.preference_ordered_configuration_methods.append(WiFiDirectConfigurationMethod.PUSH_BUTTON)
        # Use INVITATION procedure by default for connecting to an Autonomous Group Owner (SoftAP)
        parameters.preferred_pairing_procedure = WiFiDirectPairingProcedure.INVITATION
        parameters.group_owner_intent = 15 if is_go_intent else 0
        return parameters, information

    async def _accept_request(self, request, request_id: str) -> None:
        from winrt.windows.devices.wifidirect import WiFiDirectDevice

        try:
            information = request.device_information
            logger.info(
                "Accepting Wi-Fi Direct endpoint id=%s name=%r paired=%s can_pair=%s",
                information.id, information.name, information.pairing.is_paired, information.pairing.can_pair,
            )
            logger.info("Instantiating accepted Wi-Fi Direct device from %s", information.id)
            # An incoming request is already an OS-approved invitation. Do
            # not start the PushButton pairing ceremony here; on some Windows
            # 11 adapters it blocks for 30 seconds and returns FAILED.
            # Some Windows 11 / adapter combinations expose the request as a
            # temporary ``..._PendingRequest`` device id.  FromIdAsync can
            # hang for that id even though the actual endpoint is available.
            # Try both forms, and treat a timeout like a failed attempt so the
            # compatibility retries below still run.
            device_ids = [information.id]
            pending_suffix = "_PendingRequest"
            if information.id.endswith(pending_suffix):
                device_ids.append(information.id[:-len(pending_suffix)])

            async def from_id(device_id, parameters=None):
                try:
                    if parameters is None:
                        return await asyncio.wait_for(
                            WiFiDirectDevice.from_id_async(device_id), 15
                        )
                    return await asyncio.wait_for(
                        WiFiDirectDevice.from_id_async(device_id, parameters), 15
                    )
                except TimeoutError:
                    logger.warning("Wi-Fi Direct FromIdAsync timed out for %s", device_id)
                    return None

            device = None
            for device_id in device_ids:
                device = await from_id(device_id)
                if device is not None:
                    break
            if device is None:
                from winrt.windows.devices.wifidirect import (
                    WiFiDirectConfigurationMethod,
                    WiFiDirectConnectionParameters,
                    WiFiDirectPairingProcedure,
                )
                parameters = WiFiDirectConnectionParameters()
                parameters.preference_ordered_configuration_methods.append(
                    WiFiDirectConfigurationMethod.PUSH_BUTTON
                )
                parameters.preferred_pairing_procedure = WiFiDirectPairingProcedure.INVITATION
                parameters.group_owner_intent = 15
                logger.info("Direct accept returned None; retrying with INVITATION parameters (intent=15)")
                for device_id in device_ids:
                    device = await from_id(device_id, parameters)
                    if device is not None:
                        break
            if device is None:
                parameters.preferred_pairing_procedure = WiFiDirectPairingProcedure.GROUP_OWNER_NEGOTIATION
                logger.info("INVITATION accept returned None; retrying with GROUP_OWNER_NEGOTIATION parameters")
                for device_id in device_ids:
                    device = await from_id(device_id, parameters)
                    if device is not None:
                        break
            if device is None:
                await asyncio.sleep(1.0)
                for device_id in device_ids:
                    device = await from_id(device_id)
                    if device is not None:
                        break
            if device is None:
                raise RadioOperationError(
                    "wifi_direct_accept", "Windows returned no Wi-Fi Direct device for the accepted request"
                )
            self._track_connection(device, information.name, request_id=request_id)
        except Exception as exc:
            logger.exception("Incoming Wi-Fi Direct request failed")
            event = _exception_event("wifi_direct_error", exc)
            event["phase"] = "wifi_direct_accept"
            event["request_id"] = request_id
            self.on_event(event)

    def scan_wifi_direct(self) -> None:
        if not self.started:
            raise RuntimeError("Wi-Fi Direct is not ready yet")
        if self._wifi_direct_in_progress or self._scanning:
            self.on_event({"event": "wifi_direct_scan_complete", "count": 0, "skipped": True})
            return
        if self.wifi_publisher is None:
            self._start_wifi_direct()
        self._schedule(self._scan_wifi_direct())

    async def _scan_wifi_direct(self) -> None:
        from winrt.windows.devices.enumeration import DeviceInformation
        from winrt.windows.devices.wifidirect import WiFiDirectDevice, WiFiDirectDeviceSelectorType

        if self._wifi_direct_in_progress or self._scanning:
            self.on_event({"event": "wifi_direct_scan_complete", "count": 0, "skipped": True})
            return

        self._scanning = True
        try:
            selector = WiFiDirectDevice.get_device_selector(WiFiDirectDeviceSelectorType.ASSOCIATION_ENDPOINT)
            find_all = getattr(
                DeviceInformation,
                "find_all_async_aqs_filter_and_additional_properties",
                DeviceInformation.find_all_async,
            )
            devices = await asyncio.wait_for(find_all(selector, [IE_PROPERTY]), 25)
            found = 0
            for device in devices:
                self.wifi_scan_devices[device.id] = device
                if self._process_wifi_device(device):
                    found += 1
            self.on_event({"event": "wifi_direct_scan_complete", "count": found})
        except Exception as exc:
            logger.warning("Wi-Fi Direct scan failed: %s", exc)
            logger.debug("Wi-Fi Direct scan failure", exc_info=True)
            self.on_event(_exception_event("wifi_direct_scan_error", exc))
        finally:
            self._scanning = False

    def _process_wifi_device(self, device) -> bool:
        from winrt.windows.devices.wifidirect import WiFiDirectInformationElement

        try:
            parsed = None
            elements = WiFiDirectInformationElement.create_from_device_information(device)
            logger.debug("Inspecting %d information element(s) for Wi-Fi Direct endpoint %s", len(elements), device.id)
            for element in elements:
                value = self._bytes(element.value)
                if element.oui_type == 1 and self._bytes(element.oui) == CUSTOM_OUI:
                    parsed = _parse_advertisement_payload(value)
                if parsed:
                    break
            if parsed and parsed[2] != self.device_id:
                peer_token, port, device_id, public_key, display_name = parsed
                self.wifi_scan_matches.add(device.id)
                logger.info(
                    "Matched Wi-Fi Direct endpoint id=%s name=%r token=%s port=%s device_id=%s has_key=%s",
                    device.id, device.name, peer_token, port, device_id, bool(public_key),
                )
                self.on_event(
                    {"event": "wifi_direct_peer", "id": device.id,
                     "name": display_name or device.name,
                     "paired": device.pairing.is_paired, "token": peer_token,
                     "port": port, "device_id": device_id, "public_key": public_key}
                )
                return True
            else:
                logger.debug("Wi-Fi Direct endpoint %s did not contain the app information element", device.id)
                return False
        except OSError as exc:
            logger.debug("Wi-Fi Direct endpoint %s has no readable information elements: %s", getattr(device, "id", "unknown"), exc)
            return False
        except Exception as exc:
            logger.warning("Could not inspect Wi-Fi Direct endpoint %s: %s", getattr(device, "id", "unknown"), exc)
            return False

    def update_display_name(self, display_name: str) -> None:
        self.display_name = display_name
        if self.started:
            self._schedule(self._restart_advertisement())

    async def _restart_advertisement(self) -> None:
        old_publisher = self.wifi_publisher
        if old_publisher is not None:
            for owner, event, token in list(self.event_tokens):
                if owner is old_publisher:
                    try:
                        getattr(owner, f"remove_{event}")(token)
                    except Exception:
                        pass
                    self.event_tokens.remove((owner, event, token))
            try:
                old_publisher.stop()
            except Exception:
                pass
        self.wifi_publisher = None
        self._start_wifi_direct()

    def connect_wifi_direct(self, device_id: str, attempt_id: str) -> None:
        if not self.started:
            raise RuntimeError("Wi-Fi Direct is not ready yet")
        if self.wifi_publisher is None:
            self._start_wifi_direct()
        if self._wifi_direct_in_progress or (self.connect_task and not self.connect_task.done()):
            raise RuntimeError("A Wi-Fi Direct connection is already in progress")
        self.connect_task = self._schedule(self._connect_attempt(device_id, attempt_id))

    async def _connect_attempt(self, device_id: str, attempt_id: str) -> None:
        try:
            await asyncio.wait_for(self._connect_wifi_direct(device_id, attempt_id), 90)
        except TimeoutError:
            self.on_event({"event": "wifi_direct_error", "attempt_id": attempt_id,
                           "phase": "wifi_direct_connect", "message": "Wi-Fi Direct connection timed out after 90 seconds"})


    async def _connect_wifi_direct(self, device_id: str, attempt_id: str) -> None:
        from winrt.windows.devices.enumeration import DeviceInformation
        from winrt.windows.devices.wifidirect import (
            WiFiDirectAdvertisementPublisherStatus,
            WiFiDirectDevice,
        )

        self._wifi_direct_in_progress = True
        publisher_stopped = False
        try:
            while self._scanning:
                await asyncio.sleep(0.1)
            if self.wifi_watcher is not None:
                try:
                    self.wifi_watcher.stop()
                except Exception:
                    pass

            if self.wifi_publisher is not None:
                try:
                    if self.wifi_publisher.status == WiFiDirectAdvertisementPublisherStatus.STARTED:
                        logger.info("Stopping Wi-Fi Direct publisher to connect as client")
                        self.wifi_publisher.stop()
                        publisher_stopped = True
                except Exception as exc:
                    logger.warning("Could not stop Wi-Fi Direct publisher: %s", exc)

            information = await DeviceInformation.create_from_id_async(device_id)
            if information is None:
                raise RadioOperationError(
                    "wifi_direct_connect", "The selected Wi-Fi Direct endpoint disappeared before connection"
                )
            logger.info(
                "Starting Wi-Fi Direct connection id=%s name=%r paired=%s can_pair=%s",
                device_id, information.name, information.pairing.is_paired, information.pairing.can_pair,
            )
            parameters, information = await self._pair_for_wifi_direct(information, is_go_intent=False)
            from winrt.windows.devices.wifidirect import WiFiDirectPairingProcedure

            # 1. Preferred path: connect via INVITATION parameters (for connecting to an Autonomous Group Owner)
            logger.info("Opening Wi-Fi Direct endpoint via INVITATION parameters (intent=0)")
            try:
                device = await asyncio.wait_for(
                    WiFiDirectDevice.from_id_async(information.id, parameters), 20
                )
            except TimeoutError:
                logger.warning("Wi-Fi Direct FromIdAsync with INVITATION timed out")
                device = None

            # 2. Try with GROUP_OWNER_NEGOTIATION parameters
            if device is None:
                logger.info("INVITATION returned None; retrying with GROUP_OWNER_NEGOTIATION parameters")
                parameters.preferred_pairing_procedure = WiFiDirectPairingProcedure.GROUP_OWNER_NEGOTIATION
                try:
                    device = await asyncio.wait_for(
                        WiFiDirectDevice.from_id_async(information.id, parameters), 20
                    )
                except TimeoutError:
                    logger.warning("Wi-Fi Direct FromIdAsync with GROUP_OWNER_NEGOTIATION timed out")
                    device = None

            # 3. Direct FromIdAsync without parameters
            if device is None:
                logger.info("Parameters returned None; retrying direct FromIdAsync without parameters")
                try:
                    device = await asyncio.wait_for(
                        WiFiDirectDevice.from_id_async(information.id), 15
                    )
                except TimeoutError:
                    logger.warning("Direct FromIdAsync timed out")
                    device = None

            # 4. If endpoint was marked paired and failed, clear stale profile and retry
            if device is None and getattr(information, "pairing", None) and information.pairing.is_paired:
                logger.info("Connection failed on paired endpoint; clearing stale profile and retrying")
                try:
                    result = await asyncio.wait_for(information.pairing.unpair_async(), 10)
                    logger.info("Wi-Fi Direct stale-profile cleanup status=%s", _enum_name(result.status))
                    refreshed = await DeviceInformation.create_from_id_async(information.id)
                    if refreshed is not None:
                        parameters.preferred_pairing_procedure = WiFiDirectPairingProcedure.INVITATION
                        try:
                            device = await asyncio.wait_for(
                                WiFiDirectDevice.from_id_async(refreshed.id, parameters), 20
                            )
                        except TimeoutError:
                            device = None
                except Exception as unpair_err:
                    logger.warning("Unpair retry failed: %s", unpair_err)

            if device is None:
                raise RadioOperationError(
                    "wifi_direct_connect", "Windows returned no Wi-Fi Direct device for the selected endpoint"
                )
            self._track_connection(device, information.name, attempt_id)
        except Exception as exc:
            if publisher_stopped and self.wifi_publisher is not None:
                try:
                    logger.info("Restarting Wi-Fi Direct publisher after connection attempt failure")
                    self.wifi_publisher.start()
                except Exception as pub_exc:
                    logger.warning("Could not restart Wi-Fi Direct publisher: %s", pub_exc)
            logger.exception("Outgoing Wi-Fi Direct connection failed")
            event = _exception_event("wifi_direct_error", exc, attempt_id)
            event["phase"] = "wifi_direct_connect"
            self.on_event(event)
        finally:
            self._wifi_direct_in_progress = False

    def reset_wifi_direct(self) -> None:
        """Close active Wi-Fi Direct connections and restore the autonomous GO publisher."""
        if not self.started:
            return
        if self.connect_task and not self.connect_task.done():
            self.connect_task.cancel()
        self._schedule(self._reset_wifi_direct())

    async def _reset_wifi_direct(self) -> None:
        from winrt.windows.devices.wifidirect import WiFiDirectAdvertisementPublisherStatus

        logger.info("Resetting Wi-Fi Direct state after transfer")
        for device_id, device in list(self.connections.items()):
            try:
                logger.info("Closing Wi-Fi Direct connection %s", device_id)
                device.close()
            except Exception as exc:
                logger.warning("Error closing Wi-Fi Direct device %s: %s", device_id, exc)
        self.connections.clear()

        if self.wifi_publisher is not None:
            try:
                if self.wifi_publisher.status != WiFiDirectAdvertisementPublisherStatus.STARTED:
                    logger.info("Restarting Wi-Fi Direct publisher")
                    self.wifi_publisher.start()
            except Exception as exc:
                logger.warning("Error restarting Wi-Fi Direct publisher: %s", exc)

    def _track_connection(self, device, name: str, attempt_id: str | None = None,
                          request_id: str | None = None) -> None:
        logger.info("Wi-Fi Direct connected to %s (%s)", name, device.device_id)
        previous = self.connections.get(device.device_id)
        if previous is not None and previous is not device:
            previous.close()
        self.connections[device.device_id] = device

        def on_status_changed(sender, _args):
            status_name = _enum_name(sender.connection_status)
            logger.info("Wi-Fi Direct connection status changed: %s for %s", status_name, sender.device_id)
            self.on_event(
                {"event": "wifi_direct_connection_status", "id": sender.device_id, "status": status_name,
                 "attempt_id": attempt_id, "request_id": request_id}
            )
            if status_name == "DISCONNECTED":
                try:
                    sender.close()
                except Exception:
                    pass
                if self.connections.get(sender.device_id) is device:
                    self.connections.pop(sender.device_id, None)
                if self.wifi_publisher is not None:
                    try:
                        logger.info("Restarting Wi-Fi Direct publisher after disconnect")
                        self.wifi_publisher.start()
                    except Exception as exc:
                        logger.warning("Could not restart Wi-Fi Direct publisher: %s", exc)

        token = device.add_connection_status_changed(on_status_changed)
        self._remember_event(device, "connection_status_changed", token)
        for endpoint in device.get_connection_endpoint_pairs():
            self.on_event(
                {"event": "wifi_direct_connected", "id": device.device_id, "name": name, "attempt_id": attempt_id,
                 "request_id": request_id,
                 "local_address": endpoint.local_host_name.canonical_name,
                 "remote_address": endpoint.remote_host_name.canonical_name}
            )

    def _schedule(
        self, coroutine, error_event: str = "wifi_direct_error", attempt_id: str | None = None
    ):
        if not self.started or not self.loop:
            coroutine.close()
            raise RuntimeError(self.start_error or "Python WinRT radio is not running")
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if self.loop is running_loop:
            future = self.loop.create_task(coroutine)
        else:
            future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        self.command_tasks.add(future)
        future.add_done_callback(self.command_tasks.discard)
        future.add_done_callback(
            lambda completed: self._command_done(completed, error_event, attempt_id)
        )
        return future

    def _command_done(self, future, error_event: str, attempt_id: str | None = None) -> None:
        try:
            future.result()
        except asyncio.CancelledError:
            logger.info("Radio command was cancelled event=%s attempt=%s", error_event, attempt_id)
        except Exception as exc:
            logger.warning(
                "Radio command failed event=%s attempt=%s phase=%s status=%s type=%s hresult=%r",
                error_event, attempt_id, getattr(exc, "phase", "unknown"), getattr(exc, "status", None),
                type(exc).__name__, getattr(exc, "hresult", getattr(exc, "winerror", None)),
            )
            logger.debug("Radio command failure details", exc_info=True)
            event = _exception_event(error_event, exc, attempt_id)
            logger.debug("Structured radio failure: %s", event)
            self.on_event(event)

    def _stop_radios(self) -> None:
        if self.stopped:
            return
        self.stopped = True
        for decision in self._pending_decisions:
            decision.set()
        for task in list(self.command_tasks):
            task.cancel()
        for owner, event, token in reversed(self.event_tokens):
            try:
                getattr(owner, f"remove_{event}")(token)
            except Exception:
                pass
        self.event_tokens.clear()
        for radio in (self.wifi_watcher, self.wifi_publisher):
            try:
                radio.stop()
            except Exception:
                pass
        for device in self.connections.values():
            try:
                device.close()
            except Exception:
                pass
        self.connections.clear()

    def close(self) -> None:
        if not self.stopped:
            logger.info("Stopping Python WinRT radio backend")
        if self.loop and self.stop_event:
            self.stop_event.set()
        self._stop_radios()
        self.started = False
