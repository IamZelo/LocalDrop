from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import logging
import os
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from PySide6.QtCore import QEvent, QMimeData, QObject, QSize, QStandardPaths, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import (
    QColor, QCloseEvent, QDesktopServices, QDragEnterEvent, QDropEvent, QIcon,
    QKeySequence, QPalette, QShortcut, QTransform,
)
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QMenu,
    QCheckBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)
from qasync import QEventLoop
from qt_material_icons import MaterialIcon

from .discovery import DiscoveredPeer
try:  # lightweight test boundaries may expose only the peer record
    from .discovery import Discovery
except ImportError:  # pragma: no cover - used by isolated UI tests
    Discovery = None  # type: ignore[misc,assignment]
from .connectivity import TransferActivity, TransferPhase, Transport
from .ethernet import adapter_states
from .firewall import FirewallPlan, plan_for_adapter, run_with_consent
from .identity import load_or_create_identity, unb64, update_display_name
from .logging_utils import TransientNetworkFilter
from .readiness import EthernetState, PeerState, assess
from .route_readiness import rank_lan_routes
from .transport_method import TransportMethod
if sys.platform == "win32":
    from .native_radio import NativeRadio
from .network import InteractionCallbacks, NetworkManager, TransferApproval
from .protocol import FOLDER_CAPABILITY
from .storage import LocalStore
from .transfer_paths import Selection, scan_sources, validate_receive_destination

logger = logging.getLogger("secure_share.app")
DEVICE_DATA_ROLE = Qt.UserRole
DEVICE_TRUSTED_ROLE = Qt.UserRole + 1
DEVICE_ONLINE_ROLE = Qt.UserRole + 2
DEVICE_ID_ROLE = Qt.UserRole + 3


def configured_log_level() -> int:
    return logging.DEBUG if os.environ.get("LOCALDROP_LOG_LEVEL", "INFO").upper() == "DEBUG" else logging.INFO


@dataclass
class Request:
    payload: object
    event: threading.Event = field(default_factory=threading.Event)
    result: object = None


class UiBridge(QObject):
    status_changed = Signal(str)
    progress_changed = Signal(object)
    transfer_activity = Signal(object)
    selection_ready = Signal(object)
    transfer_offer = Signal(object)
    transfer_result = Signal(object)
    receive_finished = Signal(object)
    receive_started = Signal(object)
    radio_event = Signal(object)
    discovery_changed = Signal(object)
    discovery_started = Signal()
    peer_verified = Signal(object)
    trust_changed = Signal()
    radio_loaded = Signal(object)
    network_setup_result = Signal(object)
    unauthorized_route = Signal(str)

    def __init__(self):
        super().__init__()
        self._pending_lock = threading.Lock()
        self._pending: list[Request] = []
        self._closing = False

    def _wait(self, signal: Signal, payload: object, timeout: int = 300):
        request = Request(payload)
        with self._pending_lock:
            if self._closing:
                return None
            self._pending.append(request)
        try:
            signal.emit(request)
            if not request.event.wait(timeout):
                request.event.set()
                return None
            return request.result
        finally:
            with self._pending_lock:
                self._pending.remove(request)

    def cancel_pending(self) -> None:
        with self._pending_lock:
            self._closing = True
            for request in self._pending:
                request.event.set()



    def accept_transfer(self, peer: dict, files: list[dict]) -> TransferApproval | None:
        result = self._wait(self.transfer_offer, (peer, files))
        return result if isinstance(result, TransferApproval) else None


def _local_paths(data: QMimeData | None) -> list[Path]:
    if data is None:
        return []
    return [Path(url.toLocalFile()) for url in data.urls() if url.isLocalFile()]


def _downloads_directory() -> Path:
    downloads = QStandardPaths.writableLocation(QStandardPaths.DownloadLocation)
    return Path(downloads) if downloads else Path.home() / "Downloads"


class DropList(QListWidget):
    files_dropped = Signal(object)
    browse_requested = Signal()

    def __init__(self):
        super().__init__()
        self.setAcceptDrops(True)
        self.setSelectionMode(QListWidget.NoSelection)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setMinimumHeight(100)
        self.setMaximumHeight(190)
        self.setObjectName("dropZone")
        self.setAccessibleName("Add files and folders by dropping, pasting, or choosing them")
        self.setToolTip("Click to choose files. Drop files and folders here or paste with Ctrl+V.")
        self.setCursor(Qt.PointingHandCursor)
        self.setStyleSheet(
            "QListWidget#dropZone { background-color: palette(base); border: 2px dashed #8a8f98; border-radius: 10px; }"
            "QListWidget#dropZone:enabled:hover, QListWidget#dropZone:focus "
            "{ border-color: #3b82f6; }"
        )
        self.placeholder = QWidget(self)
        placeholder_layout = QVBoxLayout(self.placeholder)
        placeholder_layout.setContentsMargins(0, 0, 0, 0)
        placeholder_layout.setSpacing(6)
        placeholder_layout.setAlignment(Qt.AlignCenter)
        icon_label = QLabel()
        drop_icon = MaterialIcon("upload_file", size=40)
        icon_label.setPixmap(drop_icon.pixmap(QSize(40, 40), color=QColor("#8a8f98")))
        placeholder_layout.addWidget(icon_label, 0, Qt.AlignHCenter)
        prompt = QLabel("Drop files or folders here")
        prompt.setStyleSheet("color: palette(placeholder-text);")
        placeholder_layout.addWidget(prompt, 0, Qt.AlignHCenter)
        self.placeholder.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.placeholder.setStyleSheet("background: transparent;")
        self.sync_empty_state()

    def sync_empty_state(self) -> None:
        self.placeholder.setVisible(self.count() == 0)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self.placeholder.setGeometry(self.rect().adjusted(4, 4, -4, -4))

    def event(self, event: QEvent) -> bool:
        # The list frame is outside the viewport and receives these events directly.
        if self.isEnabled() and event.type() in (
            QEvent.MouseButtonRelease, QEvent.DragEnter, QEvent.DragMove, QEvent.DragLeave, QEvent.Drop,
        ):
            return self.viewportEvent(event)
        return super().event(event)

    def mouseReleaseEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            self.setFocus(Qt.MouseFocusReason)
            self.browse_requested.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.browse_requested.emit()
            return
        super().keyPressEvent(event)

    def clear(self) -> None:
        super().clear()
        self.sync_empty_state()

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls() and any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()

    def dragMoveEvent(self, event) -> None:
        event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        paths = _local_paths(event.mimeData())
        if paths:
            self.files_dropped.emit(paths)
            event.acceptProposedAction()


def _readable_size(size: int | float) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size:,.0f} B"


def _readable_duration(seconds: float | None) -> str:
    if seconds is None or seconds < 0:
        return "Estimating…"
    rounded = int(seconds + 0.5)
    if rounded < 60:
        return f"{rounded}s remaining"
    minutes, remainder = divmod(rounded, 60)
    if minutes < 60:
        return f"{minutes}m {remainder:02d}s remaining"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m remaining"


def _readable_elapsed(seconds: float) -> str:
    if seconds < 1:
        return f"{max(0.0, seconds):.2f} s"
    if seconds < 60:
        return f"{seconds:.1f} s"
    rounded = max(0, int(seconds + 0.5))
    minutes, remainder = divmod(rounded, 60)
    if minutes < 60:
        unit = "minute" if minutes == 1 else "minutes"
        return f"{minutes} {unit} {remainder:02d} seconds"
    hours, minutes = divmod(minutes, 60)
    hour_unit = "hour" if hours == 1 else "hours"
    minute_unit = "minute" if minutes == 1 else "minutes"
    return f"{hours} {hour_unit} {minutes:02d} {minute_unit}"


class DeviceRow(QWidget):
    """Friendly two-column device row with transport detail and a status badge."""

    def __init__(self, name: str, detail: str, status: str, *, muted: bool = False):
        super().__init__()
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        icon = QLabel()
        device_icon = MaterialIcon("computer")
        device_icon.set_color(self.palette().color(QPalette.PlaceholderText if muted else QPalette.Text))
        icon.setPixmap(device_icon.pixmap(20, 20))
        layout.addWidget(icon)
        text = QVBoxLayout()
        text.setSpacing(2)
        name_label = ElidedLabel(show_tooltip=False)
        name_label.setText(name)
        name_label.setMinimumWidth(0)
        name_label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        muted_color = "#5f6368"
        secondary_color = self.palette().color(QPalette.PlaceholderText).name()
        if muted:
            name_label.setStyleSheet(
                f"font-size: 13px; font-weight: 650; color: {muted_color};"
            )
        else:
            name_color = self.palette().color(QPalette.Active, QPalette.Text).name()
            name_label.setStyleSheet(f"font-size: 13px; font-weight: 650; color: {name_color};")
        # Visibility is set before the nested layout is attached. Parent this
        # label now so Qt cannot briefly show it as a standalone window.
        detail_label = QLabel(detail, self)
        detail_label.setStyleSheet(
            f"font-size: 11px; color: {muted_color if muted else secondary_color};"
        )
        detail_label.setVisible(bool(detail))
        text.addWidget(name_label)
        text.addWidget(detail_label)
        layout.addLayout(text, 1)
        badge = QLabel(status)
        dark_theme = self.palette().color(QPalette.Base).lightness() < 128
        if status == "Online":
            foreground = "#86efac" if dark_theme else "#15803d"
            badge.setStyleSheet(
                f"color: {foreground}; background: transparent; "
                "font-size: 11px; font-weight: 650;"
            )
        else:
            badge.setStyleSheet(
                f"color: {muted_color}; background: transparent; "
                "font-size: 11px; font-weight: 650;"
            )
        layout.addWidget(badge)
        layout.activate()
        row_height = layout.contentsMargins().top() + layout.contentsMargins().bottom()
        row_height += max(icon.sizeHint().height(), text.sizeHint().height(), badge.sizeHint().height())
        self.setMinimumHeight(row_height)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)


class FileRow(QWidget):
    remove_requested = Signal(str)

    def __init__(self, selection: Selection):
        super().__init__()
        path = selection.path
        self.path_key = str(path)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(8, 4, 4, 4)
        count = selection.file_count
        detail = f"{count} {'file' if count == 1 else 'files'}  ·  " if selection.is_directory else ""
        label = QLabel(f"{path.name}  ·  {detail}{_readable_size(selection.size)}")
        label.setToolTip(str(path))
        layout.addWidget(label, 1)
        remove = QToolButton()
        remove_icon = MaterialIcon("delete")
        remove_icon.set_color(self.palette().color(QPalette.ButtonText))
        remove.setIcon(remove_icon)
        remove.setIconSize(QSize(16, 16))
        remove.setAutoRaise(True)
        remove.setToolTip(f"Remove {path.name} from this transfer")
        remove.setAccessibleName(f"Remove {path.name}")
        remove.clicked.connect(lambda: self.remove_requested.emit(self.path_key))
        layout.addWidget(remove)


class DeviceSectionHeader(QWidget):
    def __init__(self, title: str):
        super().__init__()
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 4)
        title_label = QLabel(title)
        title_label.setStyleSheet("font-size: 12px; font-weight: 700;")
        layout.addWidget(title_label)


class ElidedLabel(QLabel):
    """Keep long transfer names readable without increasing the panel width."""

    def __init__(self, *, show_tooltip: bool = True):
        super().__init__()
        self._full_text = ""
        self._show_tooltip = show_tooltip

    def setText(self, text: str) -> None:
        self._full_text = text
        if self._show_tooltip:
            self.setToolTip(text)
        self.setAccessibleName(text)
        self._render_text()

    def clear(self) -> None:
        self._full_text = ""
        super().clear()

    def resizeEvent(self, event) -> None:
        self._render_text()
        super().resizeEvent(event)

    def _render_text(self) -> None:
        super().setText(self.fontMetrics().elidedText(
            self._full_text, Qt.ElideMiddle, max(0, self.contentsRect().width())))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Local Secure Share")
        self.resize(620, 680)

        self.identity = load_or_create_identity()
        self.store = LocalStore(self.identity.device_id)
        self.bridge = UiBridge()
        callbacks = InteractionCallbacks(
            self.bridge.accept_transfer,
            self.bridge.status_changed.emit,
            self.bridge.progress_changed.emit,
            lambda _succeeded: None,
            receive_finished=self.bridge.receive_finished.emit,
            result_finished=self.bridge.transfer_result.emit,
            activity=self.bridge.transfer_activity.emit,
            trust_changed=self.bridge.trust_changed.emit,
            receive_started=self.bridge.receive_started.emit,
            unauthorized_route=self.bridge.unauthorized_route.emit,
        )
        self.network = NetworkManager(self.identity, self.store, callbacks)
        self.radio_peers: dict[str, dict] = {}
        self.lan_peers: dict[str, DiscoveredPeer] = {}
        self.candidate_peers: dict[str, DiscoveredPeer] = {}
        self._availability_generation = 0
        self._verified_routes: dict[str, dict[tuple[str, int], tuple[DiscoveredPeer, float]]] = {}
        self._verification_pending: set[tuple[int, str]] = set()
        self._verification_retry_at: dict[str, float] = {}
        self._verification_failures: dict[str, int] = {}
        self._endpoint_probe_failures: dict[tuple[str, str, int], int] = {}
        self._endpoint_probe_retry_at: dict[tuple[str, str, int], float] = {}
        self._last_ranked_routes: dict[str, tuple] = {}
        self._availability_grace_until = 0.0
        self._verification_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="peer-readiness")
        self.radio_ready = False
        self.receiving = False
        self.incoming_radio_id = None
        self._incoming_request_id: str | None = None
        self.receive_offer_active = False
        self.attempt_id = None
        self.selected_endpoint = None
        self.send_started = False
        self.send_started_at: float | None = None
        self.paths: list[Path] = []
        self._selections: list[Selection] = []
        self._selection_queue: list[Path] = []
        self._selection_pending = False
        self._selection_stop = threading.Event()
        self._selection_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="file-selection")
        self._send_transfer_id: str | None = None
        self._receive_transfer_id: str | None = None
        self._cancel_requested = False
        self._retired_receives: set[str] = set()
        self._last_progress = None
        self._session_bytes = {"send": 0, "receive": 0}
        self._counted_transfers: set[tuple[str, str]] = set()
        self._panel_mode = "idle"
        self._discovery_start_failed = False
        self._active_warnings: dict[str, str] = {}
        self._dismissed_warnings: set[str] = set()
        self._radio_scan_failed = False
        self._receive_info: dict = {}
        self._receive_started_at: float | None = None
        self._final_folder: str | None = None
        self.workflow_active = False
        self._waiting_lan = False
        self._waiting_lan_deadline = 0.0
        self._preflight_pending = False
        self._active_lan_route: DiscoveredPeer | None = None
        self._network_retry_pending = False
        self.pending_radio_id: str | None = None
        self.pending_peer: DiscoveredPeer | None = None
        self.scan_pending = False
        self.discovery: Discovery | None = None
        self._closing = False
        self._discovery_refresh_pending = False
        self._ethernet_wait_started: float | None = None
        self._waiting_warned = False
        self._network_problem = False
        self._managed_rules_known = False
        self._ethernet_connected_once = False
        self._last_ethernet_state: EthernetState | None = None
        self._setup_pending = False
        self.refresh_animation_index = 0
        self.refresh_in_progress = False
        self.refresh_animation_timer = QTimer(self)
        self.refresh_animation_timer.setInterval(120)

        self._build_ui()
        self._connect_signals()
        self.refresh_nearby_devices()

        # Zeroconf registration probes the network and must not delay the first paint.
        self._discovery_start_thread = threading.Thread(
            target=self._start_discovery, name="lan-discovery-start")
        self._discovery_start_thread.start()

        self.radio = None
        self._pending_radio = None
        self.scan_timer = None
        if sys.platform == "win32":
            self.scan_timer = QTimer(self)
            self.scan_timer.setInterval(12000)
            self.scan_timer.timeout.connect(self.scan_radios)
        self.expiry_timer = QTimer(self)
        self.expiry_timer.setInterval(5000)
        self.expiry_timer.timeout.connect(self.prune_nearby_devices)
        self.expiry_timer.start()
        if sys.platform == "win32":
            self.network_setup_timer = QTimer(self)
            self.network_setup_timer.setInterval(5000)
            self.network_setup_timer.timeout.connect(self.check_network_readiness)
            self.network_setup_timer.start()
            self._radio_load_thread = threading.Thread(
                target=self._load_radio, name="wifi-direct-load")
            self._radio_load_thread.start()

    def _start_discovery(self) -> None:
        try:
            discovery = Discovery(
                self.identity.device_id, self.identity.display_name,
                self.network.port, self.identity.public_b64,
                self._emit_discovery_change,
                frozenset({"lan", "wifi_direct", "readiness_probe_v1", FOLDER_CAPABILITY}) if sys.platform == "win32"
                else frozenset({"lan", "readiness_probe_v1", FOLDER_CAPABILITY}),
            )
            if self._closing:
                discovery.close()
            else:
                self.discovery = discovery
                self.bridge.discovery_started.emit()
        except Exception as exc:
            logger.exception("LAN discovery failed to start")
            if not self._closing:
                self.bridge.status_changed.emit(f"LAN discovery unavailable: {exc}")

    def _emit_discovery_change(self, peers: list[DiscoveredPeer]) -> None:
        if not self._closing:
            discovery = self.discovery
            self.bridge.discovery_changed.emit({"peers": peers,
                                                "generation": discovery.generation if discovery else 0,
                                                "transitioning": discovery.transitioning if discovery else False,
                                                "reason": discovery.change_reason if discovery else "updated",
                                                "changed_interfaces": set(discovery.changed_interfaces)
                                                if discovery else set()})

    def _load_radio(self) -> None:
        try:
            radio = NativeRadio(self.identity.device_id, self.network.port,
                                self.bridge.radio_event.emit, public_key=self.identity.public_b64,
                                display_name=self.identity.display_name)
        except Exception as exc:
            logger.warning("Wi-Fi Direct unavailable. LAN and Ethernet remain available: %s", exc)
            logger.debug("Wi-Fi Direct load failure", exc_info=True)
            self.bridge.radio_event.emit({"event": "fatal", "phase": "radio_startup", "message": str(exc)})
            return
        if self._closing:
            radio.close()
            radio.join(10)
        else:
            self._pending_radio = radio
            self.bridge.radio_loaded.emit(radio)

    @Slot(object)
    def _finish_radio_load(self, radio) -> None:
        if self._closing:
            radio.close()
            return
        self.radio = radio
        self._pending_radio = None
        try:
            started = radio.start()
        except Exception as exc:
            logger.warning("Wi-Fi Direct unavailable. LAN and Ethernet remain available: %s", exc)
            logger.debug("Wi-Fi Direct startup failure", exc_info=True)
            self.radio_ready = False
            self.radio_status.setText("Wi-Fi Direct unavailable")
            self.status.setText("Wi-Fi Direct unavailable. LAN and Ethernet remain available.")
            radio.close()
            self._refresh_application_status()
            return
        if started:
            self.status.setText("Starting Wi-Fi Direct...")
            self.scan_timer.start()
        else:
            self.radio_status.setText("Wi-Fi Direct unavailable")
            self.status.setText("Wi-Fi Direct unavailable. LAN and Ethernet remain available.")
        self._refresh_application_status()

    def _build_ui(self) -> None:
        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(7)

        header = QHBoxLayout()
        heading = QVBoxLayout()
        heading.setSpacing(2)
        title = QLabel("Local Secure Share")
        title.setStyleSheet("font-size: 19px; font-weight: 700")
        title.setMinimumWidth(0)
        title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        heading.addWidget(title)
        profile_row = QHBoxLayout()
        profile_row.setSpacing(4)
        self.profile_name = ElidedLabel(show_tooltip=False)
        self.profile_name.setText(self.identity.display_name)
        self.profile_name.setStyleSheet("color: #b8c4d2; font-size: 12px;")
        self.profile_name.setMinimumWidth(0)
        self.profile_name.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        profile_row.addWidget(self.profile_name)
        self.edit_profile_button = QToolButton()
        edit_icon = MaterialIcon("edit")
        edit_icon.set_color(self.palette().color(QPalette.ButtonText))
        self.edit_profile_button.setIcon(edit_icon)
        self.edit_profile_button.setIconSize(QSize(16, 16))
        self.edit_profile_button.setAutoRaise(True)
        self.edit_profile_button.setAccessibleName("Edit this device's name")
        self.edit_profile_button.setFixedSize(22, 22)
        profile_row.addWidget(self.edit_profile_button)
        profile_row.addStretch()
        heading.addLayout(profile_row)
        header.addLayout(heading)
        header.addStretch()
        self.application_status = QLabel()
        self.application_status.setTextFormat(Qt.RichText)
        header.addWidget(self.application_status, 0, Qt.AlignRight | Qt.AlignVCenter)
        root.addLayout(header)

        selection_header = QHBoxLayout()
        selection_header.addWidget(QLabel("Selected items"))
        selection_header.addStretch()
        self.add_files_button = QToolButton()
        self.add_folder_button = QToolButton()
        for button, label, icon_name in (
            (self.add_files_button, "Add files", "upload_file"),
            (self.add_folder_button, "Add folder", "create_new_folder"),
        ):
            icon = MaterialIcon(icon_name)
            icon.set_color(self.palette().color(QPalette.ButtonText))
            button.setIcon(icon)
            button.setIconSize(QSize(18, 18))
            button.setFixedSize(26, 26)
            button.setAutoRaise(True)
            button.setToolTip(label)
            button.setAccessibleName(label)
            selection_header.addWidget(button)
        root.addLayout(selection_header)

        self.file_list = DropList()
        root.addWidget(self.file_list, 1)
        selection_footer = QHBoxLayout()
        self.selection_summary = QLabel("0 items · 0 B")
        self.selection_summary.setStyleSheet("color: palette(placeholder-text); font-size: 11px;")
        selection_footer.addWidget(self.selection_summary)
        selection_footer.addStretch()
        self.clear_selection_button = QToolButton()
        self.clear_selection_button.setText("Clear all")
        self.clear_selection_button.setAutoRaise(True)
        self.clear_selection_button.setEnabled(False)
        selection_footer.addWidget(self.clear_selection_button)
        root.addLayout(selection_footer)
        paste = QShortcut(QKeySequence(QKeySequence.StandardKey.Paste), self)
        paste.activated.connect(self.paste_paths)
        device_header = QHBoxLayout()
        self.device_instruction = QLabel("Nearby devices")
        self.device_instruction.setMinimumWidth(0)
        self.device_instruction.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        device_header.addWidget(self.device_instruction)
        device_header.addStretch()
        self.radio_status = QLabel("Wi-Fi Direct starting..." if sys.platform == "win32" else "", central)
        self.radio_status.hide()
        self.refresh_button = QToolButton()
        self.refresh_base_icon = MaterialIcon("refresh")
        self.refresh_base_icon.set_color(self.palette().color(QPalette.ButtonText))
        self.refresh_button.setIcon(self.refresh_base_icon)
        self.refresh_button.setIconSize(QSize(18, 18))
        self.refresh_button.setFixedSize(26, 26)
        self.refresh_button.setToolTip("Refresh nearby devices")
        self.refresh_button.setAccessibleName("Refresh nearby devices")
        device_header.addWidget(self.refresh_button)
        if sys.platform == "win32":
            self.network_setup_button = QToolButton()
            help_icon = MaterialIcon("help")
            help_icon.set_color(self.palette().color(QPalette.ButtonText))
            self.network_setup_button.setIcon(help_icon)
            self.network_setup_button.setIconSize(QSize(18, 18))
            self.network_setup_button.setFixedSize(26, 26)
            self.network_setup_button.setAutoRaise(True)
            self.network_setup_button.setToolTip("Network help")
            self.network_setup_button.setAccessibleName("Network help")
            device_header.addWidget(self.network_setup_button)
        root.addLayout(device_header)

        self.devices = QListWidget()
        self.devices.setMinimumHeight(120)
        self.devices.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self._apply_device_list_theme()
        self.devices.setContextMenuPolicy(Qt.CustomContextMenu)
        root.addWidget(self.devices, 1)

        self.receive_details = QWidget()
        self.receive_details.setObjectName("transferPanel")
        details_layout = QVBoxLayout(self.receive_details)
        details_layout.setContentsMargins(12, 12, 12, 12)
        details_layout.setSpacing(6)
        self.receive_details.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        title_row = QHBoxLayout()
        title_row.setSpacing(6)
        self.idle_transfer_icon = QLabel()
        self.idle_transfer_icon.setPixmap(MaterialIcon("swap_vert").pixmap(
            QSize(18, 18), color=self.palette().color(QPalette.WindowText)))
        title_row.addWidget(self.idle_transfer_icon)
        self.receive_file_label = ElidedLabel()
        self.receive_file_label.setStyleSheet("font-weight: 650;")
        self.receive_file_label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.receive_file_label.setMinimumWidth(0)
        title_row.addWidget(self.receive_file_label, 1)
        self.transport_badge = QLabel()
        self.transport_badge.hide()
        self.transport_badge.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Preferred)
        title_row.addWidget(self.transport_badge, 0, Qt.AlignVCenter)
        self.downloads_button = QToolButton()
        downloads_icon = MaterialIcon("folder")
        downloads_icon.set_color(self.palette().color(QPalette.ButtonText))
        self.downloads_button.setIcon(downloads_icon)
        self.downloads_button.setIconSize(QSize(18, 18))
        self.downloads_button.setAutoRaise(True)
        self.downloads_button.setToolTip("Open the default receive folder")
        self.downloads_button.setAccessibleName("Open downloads folder")
        self.downloads_button.setFixedSize(26, 26)
        title_row.addWidget(self.downloads_button)
        self.dismiss_button = QToolButton()
        self.dismiss_button.setText("×")
        self.dismiss_button.setToolTip("Dismiss transfer result")
        self.dismiss_button.setAccessibleName("Dismiss transfer result")
        self.dismiss_button.setFixedSize(22, 22)
        self.dismiss_button.setAutoRaise(True)
        self.dismiss_button.hide()
        title_row.addWidget(self.dismiss_button)
        details_layout.addLayout(title_row)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFormat("%p%")
        self.progress.setAccessibleName("Transfer progress")
        details_layout.addWidget(self.progress)
        self.idle_transfer_separator = QWidget()
        self.transfer_separator = QWidget()
        for separator in (self.idle_transfer_separator, self.transfer_separator):
            separator.setFixedHeight(1)
            separator.setStyleSheet("background-color: rgba(128, 128, 128, 70);")
        details_layout.addWidget(self.idle_transfer_separator)
        self.final_state_label = QLabel()
        self.final_state_label.setStyleSheet("font-weight: 650;")
        self.final_state_label.setMinimumWidth(0)
        self.final_state_label.setWordWrap(True)
        self.final_state_label.setTextFormat(Qt.PlainText)
        self.final_state_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.final_state_label.hide()
        stats_row = QHBoxLayout()
        stats_row.setSpacing(6)
        self.receive_summary_label = ElidedLabel()
        self.receive_summary_label.setStyleSheet("font-size: 12px;")
        self.receive_rate_label = ElidedLabel()
        self.receive_rate_label.setStyleSheet("font-size: 12px;")
        self.transfer_duration_label = ElidedLabel()
        self.transfer_duration_label.setStyleSheet("font-size: 12px;")
        for label in (self.receive_summary_label, self.receive_rate_label, self.transfer_duration_label):
            label.setMinimumWidth(0)
            label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            stats_row.addWidget(label, 1)
        details_layout.addLayout(stats_row)
        details_layout.addWidget(self.transfer_separator)
        actions = QHBoxLayout()
        actions.setSpacing(6)
        actions.addWidget(self.final_state_label, 1)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setToolTip("Cancel this transfer")
        self.cancel_button.setAccessibleName("Cancel transfer")
        self.cancel_button.hide()
        actions.addWidget(self.cancel_button)
        self.open_folder_button = QToolButton()
        self.open_folder_button.setIcon(downloads_icon)
        self.open_folder_button.setIconSize(QSize(18, 18))
        self.open_folder_button.setAutoRaise(True)
        self.open_folder_button.setToolTip("Open the folder containing received files")
        self.open_folder_button.setAccessibleName("Open received files folder")
        self.open_folder_button.setFixedSize(26, 26)
        self.open_folder_button.hide()
        actions.addWidget(self.open_folder_button)
        details_layout.addLayout(actions)
        self.receive_details.setStyleSheet(
            "#transferPanel { border: 1px solid rgba(128, 128, 128, 70); "
            "border-radius: 8px; background: rgba(128, 128, 128, 18); }"
            "QLabel { border: none; background: transparent; }"
        )
        root.addWidget(self.receive_details)
        self.status = QLabel("Finding nearby devices...")
        self.status.setWordWrap(True)
        self.status.hide()
        self.notification_area = QWidget()
        self.notification_area.setObjectName("applicationWarnings")
        self.notification_layout = QVBoxLayout(self.notification_area)
        self.notification_layout.setContentsMargins(0, 2, 0, 0)
        self.notification_layout.setSpacing(3)
        self.notification_area.hide()
        root.addWidget(self.notification_area)
        self.selection_error = QLabel()
        self.selection_error.setWordWrap(True)
        self.selection_error.setTextFormat(Qt.PlainText)
        self.selection_error.hide()
        root.addWidget(self.selection_error)
        self.setCentralWidget(central)
        self._show_idle_panel()
        self._refresh_application_status()

    def _connect_signals(self) -> None:
        self.bridge.status_changed.connect(self.show_transfer_message)
        self.bridge.progress_changed.connect(self.update_progress)
        self.bridge.transfer_activity.connect(self.update_transfer_activity)
        self.bridge.selection_ready.connect(self.finish_selection)
        self.bridge.transfer_offer.connect(self.confirm_transfer)
        self.bridge.transfer_result.connect(self.finish_transfer_result)
        self.bridge.receive_finished.connect(self.finish_receive)
        self.bridge.receive_started.connect(self.begin_receive)
        self.bridge.radio_event.connect(self.handle_radio_event)
        self.bridge.discovery_changed.connect(self.handle_discovery)
        self.bridge.discovery_started.connect(self._refresh_application_status)
        self.bridge.unauthorized_route.connect(self.refresh_after_rejected_route)
        self.bridge.peer_verified.connect(self.handle_peer_verification)
        self.dismiss_button.clicked.connect(self.clear_completed_transfer)
        self.downloads_button.clicked.connect(self.open_downloads)
        self.open_folder_button.clicked.connect(self.open_final_folder)
        self.bridge.network_setup_result.connect(self.finish_network_setup)
        if sys.platform == "win32":
            self.network_setup_button.clicked.connect(self.show_network_setup)
        self.bridge.trust_changed.connect(self.refresh_nearby_devices)
        self.bridge.radio_loaded.connect(self._finish_radio_load)
        self.file_list.files_dropped.connect(self.add_paths)
        self.file_list.browse_requested.connect(self.pick_files)
        self.add_files_button.clicked.connect(self.pick_files)
        self.add_folder_button.clicked.connect(self.pick_folder)
        self.clear_selection_button.clicked.connect(self.clear_selection)
        self.edit_profile_button.clicked.connect(self.edit_profile)
        self.refresh_button.clicked.connect(self.refresh_devices)
        self.refresh_animation_timer.timeout.connect(self.advance_refresh_animation)
        self.cancel_button.clicked.connect(self.cancel_transfer)
        self.devices.customContextMenuRequested.connect(self.show_device_menu)
        self.devices.itemClicked.connect(self.device_clicked)

    def _apply_device_list_theme(self) -> None:
        palette = self.palette()
        border = palette.color(QPalette.Mid).name()
        dark_theme = palette.color(QPalette.Base).lightness() < 128
        selected, selected_border, hover = (
            ("#25313e", "#4878ac", "#353535") if dark_theme
            else ("#e8f1fa", "#729bc4", "#e9e9e9")
        )
        self.devices.setStyleSheet(
            f"QListWidget {{ border: 1px solid {border}; border-radius: 9px; padding: 5px; }}"
            "QListWidget::item { border: 1px solid transparent; border-radius: 7px; }"
            f"QListWidget::item:enabled:hover:!selected {{ background-color: {hover}; }}"
            f"QListWidget::item:selected, QListWidget::item:selected:!active, "
            f"QListWidget::item:selected:disabled, QListWidget::item:selected:hover "
            f"{{ background-color: {selected}; border: 1px solid {selected_border}; }}"
        )

    @Slot(object)
    def set_transfer_transport(self, transport) -> None:
        if transport is None:
            self.transport_badge.clear()
            self.transport_badge.hide()
            return
        value = getattr(transport, "value", str(transport))
        label = value if value in {item.value for item in TransportMethod} else TransportMethod.LAN.value
        wifi_direct = label == TransportMethod.WIFI_DIRECT.value
        if label == TransportMethod.ETHERNET.value:
            self._ethernet_connected_once = True
            self._network_problem = False
        dark_theme = self.palette().color(QPalette.Base).lightness() < 128
        if wifi_direct:
            foreground, background = (("#e9d5ff", "#581c87") if dark_theme
                                      else ("#6b21a8", "#f3e8ff"))
        else:
            foreground, background = (("#bfdbfe", "#1e3a8a") if dark_theme
                                      else ("#1e40af", "#dbeafe"))
        self.transport_badge.setText(label)
        self.transport_badge.setStyleSheet(
            f"color: {foreground}; background: {background}; border-radius: 9px; "
            "padding: 2px 7px; font-size: 11px; font-weight: 700;"
        )
        self.transport_badge.show()

    @Slot(object)
    def add_paths(self, paths: list[Path]) -> None:
        if self._closing or self.workflow_active or self.receiving or not paths:
            return
        self._selection_queue.extend(paths)
        self._scan_selection()

    def _scan_selection(self) -> None:
        if self._selection_pending or not self._selection_queue or self._closing:
            return
        paths = self.paths + self._selection_queue
        self._selection_queue.clear()
        self._selection_pending = True
        self.clear_selection_button.setEnabled(False)
        self.refresh_nearby_devices()

        def check_cancelled() -> None:
            if self._selection_stop.is_set():
                raise InterruptedError("Selection cancelled")

        def scan() -> None:
            try:
                selections, _, _ = scan_sources(paths, check_cancelled)
                result = (selections, "")
            except (OSError, ValueError) as exc:
                result = (None, str(exc))
            if not self._selection_stop.is_set():
                self.bridge.selection_ready.emit(result)

        self._selection_pool.submit(scan)

    @Slot(object)
    def finish_selection(self, result: tuple[list[Selection] | None, str]) -> None:
        if self._closing:
            return
        self._selection_pending = False
        selections, error = result
        if selections is None:
            self.selection_error.setText(f"Could not add the selection. {error}")
            self.selection_error.show()
        else:
            self.selection_error.hide()
            self._selections = selections
            self.paths = [selection.path for selection in selections]
            self.file_list.clear()
            for selection in selections:
                item = QListWidgetItem()
                item.setData(Qt.UserRole, str(selection.path))
                row = FileRow(selection)
                row.remove_requested.connect(self.remove_path)
                item.setSizeHint(row.sizeHint())
                self.file_list.addItem(item)
                self.file_list.setItemWidget(item, row)
            self.file_list.sync_empty_state()
        self._scan_selection()
        self._update_selection_summary()
        self.refresh_nearby_devices()

    def _update_selection_summary(self) -> None:
        count = len(self._selections)
        size = sum(selection.size for selection in self._selections)
        self.selection_summary.setText(f"{count} {'item' if count == 1 else 'items'} · {_readable_size(size)}")
        self.clear_selection_button.setEnabled(
            bool(count) and not self._selection_pending and not self.workflow_active and not self.receiving
        )

    @Slot()
    def clear_selection(self) -> None:
        if self._closing or self.workflow_active or self.receiving or self._selection_pending:
            return
        self.paths.clear()
        self._selections.clear()
        self.file_list.clear()
        self.selection_error.hide()
        self._update_selection_summary()
        self.refresh_nearby_devices()

    @Slot()
    def pick_files(self) -> None:
        if self._closing or self.workflow_active or self.receiving:
            return
        files, _ = QFileDialog.getOpenFileNames(self, "Add files", str(Path.home()))
        if files:
            self.add_paths([Path(file) for file in files])

    @Slot()
    def pick_folder(self) -> None:
        if self._closing or self.workflow_active or self.receiving:
            return
        folder = QFileDialog.getExistingDirectory(self, "Add folder", str(Path.home()))
        if folder:
            self.add_paths([Path(folder)])

    @Slot()
    def paste_paths(self) -> None:
        self.add_paths(_local_paths(QApplication.clipboard().mimeData()))

    @Slot()
    def edit_profile(self) -> None:
        if self.workflow_active or self.receiving:
            return
        name, accepted = QInputDialog.getText(
            self, "Edit your profile", "Device name:", text=self.identity.display_name
        )
        if not accepted:
            return
        try:
            identity = update_display_name(self.identity, name)
        except (OSError, ValueError) as exc:
            self.status.setText(str(exc))
            return
        self.identity = identity
        self.network.identity = identity
        self.profile_name.setText(identity.display_name)
        if self.discovery:
            try:
                self.discovery.update_display_name(identity.display_name)
            except Exception as exc:
                logger.exception("Could not update LAN profile advertisement")
                self.status.setText(f"Name saved, but LAN advertisement could not update: {exc}")
                return
        if self.radio and hasattr(self.radio, "update_display_name"):
            try:
                self.radio.update_display_name(identity.display_name)
            except Exception as exc:
                logger.exception("Could not update Wi-Fi Direct profile advertisement")
                self.status.setText(f"Name saved, but Wi-Fi Direct advertisement could not update: {exc}")
                return
        self.status.setText("Your device name has been updated.")

    @Slot(str)
    def remove_path(self, path_key: str) -> None:
        if self.workflow_active or self.receiving or self._selection_pending:
            return
        row = next((index for index in range(self.file_list.count())
                    if self.file_list.item(index).data(Qt.UserRole) == path_key), -1)
        if row < 0:
            return
        self.file_list.takeItem(row)
        self.paths.pop(row)
        self._selections.pop(row)
        self.file_list.sync_empty_state()
        self._update_selection_summary()
        self.refresh_nearby_devices()

    def show_device_menu(self, position) -> None:
        item = self.devices.itemAt(position)
        if not item or not item.data(DEVICE_TRUSTED_ROLE):
            return
        device_id = item.data(DEVICE_ID_ROLE)
        # Discovery can rebuild the list while a menu or dialog is open.
        del item
        if not device_id:
            return
        device_id = str(device_id)
        menu = QMenu(self)
        rename = menu.addAction("Rename device")
        revoke = menu.addAction("Revoke trust")
        selected = menu.exec(self.devices.viewport().mapToGlobal(position))
        if self._closing or selected not in (rename, revoke):
            return
        peer = self.store.peer(device_id)
        if not peer or peer.get("blocked"):
            return
        if selected is rename:
            alias, accepted = QInputDialog.getText(
                self, "Rename trusted device", "Device name:", text=peer["name"]
            )
            if not accepted:
                return
            if len(alias.strip()) > 80:
                self.status.setText("Device names must be 80 characters or fewer.")
                return
        else:
            answer = QMessageBox.question(
                self, "Revoke trust",
                "Revoke trust for this device? Future transfers will require approval and establish trust again.",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if answer != QMessageBox.Yes:
                return

        if self._closing:
            return
        current_peer = self.store.peer(device_id)
        if (
            not current_peer
            or current_peer.get("blocked")
            or current_peer.get("public_key") != peer.get("public_key")
        ):
            return
        if selected is rename:
            self.store.rename_peer(device_id, alias)
            self.status.setText("Trusted device name updated.")
        else:
            self.store.revoke_trust(device_id)
            self.status.setText("Device trust revoked. Transfer history was kept.")
        self.refresh_nearby_devices()

    def refresh_devices(self) -> None:
        if self.workflow_active or self.receiving:
            return
        self.start_refresh_animation()
        self.status.setText("Refreshing nearby devices...")
        if self.discovery:
            self.discovery.refresh()
        self.refresh_nearby_devices()
        if self.radio and self.radio_ready and not self.scan_pending:
            self.scan_radios()
        else:
            QTimer.singleShot(800, self.finish_refresh_animation)

    @Slot(str)
    def refresh_after_rejected_route(self, source: str) -> None:
        if self._closing or self.discovery is None or self._discovery_refresh_pending:
            return
        self._discovery_refresh_pending = True
        logger.info("Refreshing LAN discovery after an unrecognized local connection from %s", source)

        async def refresh() -> None:
            try:
                await asyncio.to_thread(self.discovery.refresh)
            except Exception:
                logger.debug("LAN refresh after rejected route failed", exc_info=True)
            finally:
                self._discovery_refresh_pending = False

        self._discovery_refresh_task = asyncio.get_running_loop().create_task(refresh())

    def check_network_readiness(self) -> None:
        if sys.platform != "win32" or self._closing:
            return
        report = assess(adapter_states(), discovery_available=self.discovery is not None,
                        peer_discovered=bool(self.lan_peers), tcp_failed=self._network_problem,
                        firewall_rule_missing=not self._managed_rules_known,
                        connection_succeeded=self._ethernet_connected_once and not self._network_problem)
        if report.ethernet != self._last_ethernet_state:
            logger.info("Ethernet state: %s%s", report.ethernet.value,
                        f" ({report.address})" if report.address else "")
            self._last_ethernet_state = report.ethernet
        if report.ethernet == EthernetState.WAITING_FOR_ADDRESS:
            self._ethernet_wait_started = self._ethernet_wait_started or time.monotonic()
            if time.monotonic() - self._ethernet_wait_started >= 20:
                self.network_setup_button.setToolTip("Network setup needed")
                if not self._waiting_warned:
                    logger.warning("Ethernet is still waiting for a Windows IPv4 address")
                    self._waiting_warned = True
        else:
            self._ethernet_wait_started = None
            self._waiting_warned = False
            needs_help = self._network_problem or report.peer == PeerState.DISCOVERY_UNAVAILABLE
            self.network_setup_button.setToolTip("Network setup needed" if needs_help else "Network help")
        self._update_network_status(bool(self.discovery and self.discovery.transitioning))

    def show_network_setup(self) -> None:
        if self._setup_pending:
            return
        if self.workflow_active or self.receiving:
            self.status.setText("Finish the current transfer before changing network setup.")
            return
        report = assess(adapter_states(), discovery_available=self.discovery is not None,
                        peer_discovered=bool(self.lan_peers), tcp_failed=self._network_problem,
                        firewall_rule_missing=not self._managed_rules_known,
                        connection_succeeded=self._ethernet_connected_once and not self._network_problem)
        dialog = QMessageBox(self)
        dialog.setWindowTitle("LocalDrop network setup")
        dialog.setText(report.message)
        dialog.setInformativeText(
            "Windows normally assigns an Ethernet address automatically. "
            "LocalDrop does not change IP addresses. If both computers still lack an address, "
            "ask your network administrator for compatible manual settings."
        )
        retry = dialog.addButton("Retry", QMessageBox.ActionRole)
        configure = None
        if report.address and report.ethernet in (EthernetState.APIPA, EthernetState.IPV4):
            configure = dialog.addButton("Allow LocalDrop through firewall…", QMessageBox.ActionRole)
        diagnostics = dialog.addButton("View diagnostics", QMessageBox.ActionRole)
        remove = dialog.addButton("Remove LocalDrop rules…", QMessageBox.ActionRole)
        dialog.addButton("Close", QMessageBox.RejectRole)
        dialog.exec()
        chosen = dialog.clickedButton()
        if chosen is retry:
            if self.discovery:
                self.discovery.refresh()
            self.check_network_readiness()
        elif chosen is diagnostics:
            lines = [f"{state.name} (index {state.interface_index}): "
                     f"{'physical' if state.physical else 'virtual'}, "
                     f"{'connected' if state.connected else 'disconnected'}, IPv4 {state.addresses}"
                     for state in adapter_states() if state.physical or state.addresses]
            QMessageBox.information(self, "Network diagnostics",
                                    f"File listener: TCP {self.network.port}\n" + "\n".join(lines))
        elif chosen is remove or (configure is not None and chosen is configure):
            action = "install" if chosen is configure else "remove"
            if action == "install":
                state = next((item for item in adapter_states()
                              if item.interface_index == report.interface_index), None)
                try:
                    plan = plan_for_adapter(sys.executable, self.network.port, state)
                except (ValueError, TypeError) as exc:
                    self.status.setText(f"Network changed: {exc}. Retry setup.")
                    return
                detail = (f"Allow this LocalDrop executable:\n{plan.program}\n\n"
                          f"On {plan.interface_alias}, allow inbound UDP 5353 and TCP {plan.port} "
                          "from the local subnet on Public and Private networks. "
                          "Windows will ask for administrator approval. No other rules or IP settings will change.")
            else:
                plan = FirewallPlan(str(Path(sys.executable).resolve()), 0, "", self.network.port)
                detail = ("Remove only LocalDrop-managed firewall rules for this Python executable. "
                          "Other applications' rules and network settings will remain unchanged. "
                          "Windows will ask for administrator approval.")
            if QMessageBox.question(self, "Approve LocalDrop firewall change", detail,
                                    QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
                self.status.setText("Network setup cancelled.")
                return
            self.status.setText("Waiting for Windows administrator approval…")
            self._setup_pending = True
            self.network_setup_button.setEnabled(False)
            def setup_worker() -> None:
                try:
                    result = run_with_consent(plan, action)
                except Exception as exc:
                    logger.exception("Firewall setup worker failed")
                    result = (False, f"Firewall setup failed: {exc}")
                if not self._closing:
                    self.bridge.network_setup_result.emit(result)
            threading.Thread(target=setup_worker, daemon=True, name="firewall-setup").start()

    @Slot(object)
    def finish_network_setup(self, result) -> None:
        self._setup_pending = False
        self.network_setup_button.setEnabled(True)
        succeeded, message = result
        self.status.setText(message)
        if succeeded:
            self._network_problem = False
            self._managed_rules_known = "removed" not in message.lower()
            if self.discovery:
                self.discovery.refresh()
            logger.info("LocalDrop firewall setup: %s", message)
        else:
            logger.warning("LocalDrop firewall setup: %s", message)
        self._refresh_application_status()

    def start_refresh_animation(self) -> None:
        if self.refresh_in_progress:
            return
        self.refresh_in_progress = True
        self.refresh_animation_index = 0
        self.refresh_button.setEnabled(False)
        self.advance_refresh_animation()
        self.refresh_animation_timer.start()
        QTimer.singleShot(30000, self.finish_refresh_animation)

    @Slot()
    def advance_refresh_animation(self) -> None:
        self.refresh_animation_index = (self.refresh_animation_index + 1) % 12
        pixmap = self.refresh_base_icon.pixmap(18, 18)
        transform = QTransform().rotate(self.refresh_animation_index * 30)
        self.refresh_button.setIcon(QIcon(pixmap.transformed(transform, Qt.SmoothTransformation)))

    @Slot()
    def finish_refresh_animation(self) -> None:
        if not self.refresh_in_progress:
            return
        self.refresh_in_progress = False
        self.refresh_animation_timer.stop()
        self.refresh_button.setIcon(self.refresh_base_icon)
        self.refresh_button.setEnabled(not self.workflow_active and not self.receiving)
        if not self.workflow_active and not self.receiving:
            self.status.setText("Nearby device list refreshed.")

    def set_busy(self, busy: bool) -> None:
        self.devices.setEnabled(not busy)
        self.file_list.setEnabled(not busy)
        self.add_files_button.setEnabled(not busy)
        self.add_folder_button.setEnabled(not busy)
        self.clear_selection_button.setEnabled(not busy and bool(self._selections) and not self._selection_pending)
        self.edit_profile_button.setEnabled(not busy)
        self.refresh_button.setEnabled(not busy and not self.refresh_in_progress)
        self.cancel_button.setVisible(busy)
        self.cancel_button.setEnabled(busy)
        self.status.setVisible(not busy and not self.receive_details.isVisible())
        if busy:
            self._cancel_requested = False
            self._panel_mode = "active"
            self.idle_transfer_icon.hide()
            self.idle_transfer_separator.hide()
            self.transfer_separator.show()
            self.downloads_button.hide()
            self.receive_details.show()
            self.progress.hide()
            self.final_state_label.setText("Connecting…")
            self.final_state_label.show()
            self.dismiss_button.hide()
            self.open_folder_button.hide()
            names = (self._receive_info.get("files", ()) if self.receiving else
                     [path.name for path in self.paths if isinstance(path, Path)])
            self.receive_file_label.setText(names[0] if len(names) == 1 else
                                            f"{len(names)} items" if names else "Transfer")
            self.receive_file_label.setToolTip(", ".join(names))
            self.final_state_label.setToolTip(self._transfer_context())
            self.receive_summary_label.hide()
            self.receive_rate_label.hide()
            self.transfer_duration_label.hide()
        self._refresh_application_status()

    def _transfer_context(self) -> str:
        direction = "Receiving from" if self.receiving else "Sending to"
        peer = ((self._receive_info or {}).get("sender_name") if self.receiving else
                (self.selected_endpoint or {}).get("name")) or "nearby device"
        return f"{direction} {peer}"

    @Slot(str)
    def show_transfer_message(self, message: str) -> None:
        self.status.setText(message)
        if message.startswith("LAN discovery unavailable:"):
            self._discovery_start_failed = True
        self._refresh_application_status()

    def _matches_transfer(self, direction: str, transfer_id: str) -> bool:
        if self._closing:
            return False
        if direction == "send":
            return self.workflow_active and transfer_id == self._send_transfer_id
        return self.receiving and transfer_id == self._receive_transfer_id

    @Slot(object)
    def update_transfer_activity(self, activity: TransferActivity) -> None:
        if self._cancel_requested or not self._matches_transfer(activity.direction, activity.transfer_id):
            return
        if activity.method:
            self.set_transfer_transport(activity.method)
        message = {
            TransferPhase.MANIFEST: "Preparing files and checksums…",
            TransferPhase.CONNECT: "Connecting…",
            TransferPhase.APPROVAL: ("Waiting for receiver approval…" if activity.direction == "send"
                                     else "Waiting for your approval…"),
            TransferPhase.STREAM: "Transferring…",
            TransferPhase.VERIFY: "Verifying…",
        }[activity.phase]
        self.final_state_label.setText(message)

    @Slot()
    def cancel_transfer(self) -> None:
        if not self.workflow_active and not self.receiving:
            return
        self.cancel_button.setEnabled(False)
        self._cancel_requested = True
        self.final_state_label.setText("Cancelling…")
        if getattr(self, "_waiting_lan", False) or getattr(self, "_preflight_pending", False):
            self._preflight_pending = False
            self._finish_waiting_transfer("Cancelled", "Network wait cancelled")
            return
        network_active = self.network.cancel_active_transfer()
        if not network_active:
            if self.workflow_active:
                self._finish_waiting_transfer("Cancelled", "")
            else:
                self._finish_receive_connection("Cancelled")

    @Slot()
    def _refresh_application_status(self) -> None:
        radio_status = self.radio_status.text()
        discovering = self.discovery is None and not self._discovery_start_failed
        transitioning = self.discovery is not None and self.discovery.transitioning
        waiting_for_ethernet = self._last_ethernet_state == EthernetState.WAITING_FOR_ADDRESS
        lan_address_available = self.discovery is not None and bool(self.discovery.info.addresses)
        ethernet_address_available = self._last_ethernet_state in (EthernetState.IPV4, EthernetState.APIPA)
        local_network_available = lan_address_available or ethernet_address_available
        radio_starting = radio_status.startswith("Wi-Fi Direct starting")
        conditions = []
        warnings = {}
        if self._network_problem:
            if self._last_ethernet_state in (EthernetState.IPV4, EthernetState.APIPA) and not self._managed_rules_known:
                conditions.append("Connection failed. A Windows Firewall rule may be needed.")
            elif not transitioning:
                conditions.append("Connection failed. Check your network settings.")
        if self.discovery is None and self._discovery_start_failed:
            if self.radio_ready or ethernet_address_available:
                warnings["discovery"] = "Nearby discovery is unavailable."
            else:
                conditions.append("Nearby discovery is unavailable.")
        if radio_status == "Wi-Fi Direct unavailable":
            warnings["radio"] = "Wi-Fi Direct is unavailable."
        elif self._radio_scan_failed:
            warnings["radio_scan"] = "Wi-Fi Direct scan failed. The app will retry."
        if waiting_for_ethernet and self._waiting_warned:
            warnings["ethernet"] = "Windows has not assigned an Ethernet IPv4 address."
        if (self.discovery is not None and not transitioning and not local_network_available
                and not self.radio_ready and not radio_starting and not waiting_for_ethernet):
            conditions.append("No network address is available.")
        if self.identity.fallback_storage:
            warnings["keychain"] = "System keychain unavailable. Identity keys use local file permissions."

        if warnings != self._active_warnings:
            self._dismissed_warnings.intersection_update(warnings)
            self._active_warnings = warnings
            self._render_application_warnings()

        if conditions:
            color, text = "#d97706", "Attention"
        elif discovering or transitioning or (not local_network_available and (waiting_for_ethernet or radio_starting)):
            color, text = "#3b82f6", "Connecting"
        else:
            color, text = "#22c55e", "Ready"
        self.application_status.setText(f'<span style="color: {color};">●</span>&nbsp; {text}')
        self.application_status.setAccessibleName(text)
        if transitioning:
            conditions.append("Waiting for the network connection to recover.")
        self.application_status.setToolTip("<br>".join(conditions))

    def _render_application_warnings(self) -> None:
        while self.notification_layout.count():
            child = self.notification_layout.takeAt(0)
            widget = child.widget()
            if widget is not None:
                widget.hide()
                widget.deleteLater()
        for key, message in self._active_warnings.items():
            if key in self._dismissed_warnings:
                continue
            row = QWidget(self.notification_area)
            layout = QHBoxLayout(row)
            layout.setContentsMargins(6, 2, 6, 2)
            layout.setSpacing(6)
            icon = QLabel()
            icon.setPixmap(MaterialIcon("warning").pixmap(QSize(16, 16), color=QColor("#d97706")))
            layout.addWidget(icon)
            label = QLabel(message)
            label.setWordWrap(True)
            layout.addWidget(label, 1)
            if sys.platform == "win32" and key in {"ethernet", "discovery", "radio", "radio_scan"}:
                action = QToolButton()
                action.setText("Network help")
                action.setAutoRaise(True)
                action.clicked.connect(self.show_network_setup)
                layout.addWidget(action)
            dismiss = QToolButton()
            dismiss.setText("×")
            dismiss.setAutoRaise(True)
            dismiss.setAccessibleName("Dismiss warning")
            dismiss.setToolTip("Dismiss warning")
            dismiss.clicked.connect(lambda _checked=False, warning_key=key: self.dismiss_warning(warning_key))
            layout.addWidget(dismiss)
            self.notification_layout.addWidget(row)
        self.notification_area.setVisible(bool(self.notification_layout.count()))

    def dismiss_warning(self, key: str) -> None:
        if key in self._active_warnings:
            self._dismissed_warnings.add(key)
            self._render_application_warnings()

    @Slot(QListWidgetItem)
    def device_clicked(self, item: QListWidgetItem) -> None:
        radio_id = item.data(Qt.UserRole)
        if not radio_id or self.workflow_active or self.receiving or self._selection_pending:
            return
        if not self.paths:
            self.status.setText("Drop or add files before selecting a device.")
            return
        if str(radio_id).startswith("lan:"):
            peer = getattr(self, "lan_peers", {}).get(str(radio_id)[4:])
            if not peer:
                self.status.setText("Device no longer available. Waiting for a fresh LAN announcement.")
                return
            self.reset_transfer_details()
            self.send_started_at = time.monotonic()
            self.workflow_active, self.send_started = True, True
            self.set_transfer_transport(None)
            self.attempt_id = uuid.uuid4().hex
            routes = self._current_lan_routes(peer.device_id)
            self.selected_endpoint = {"device_id": peer.device_id, "name": peer.display_name,
                                      "public_key": peer.public_key, "route": "lan",
                                      "supports_wifi_direct": peer.supports_wifi_direct,
                                      "lan_routes": routes, "lan_route_index": 0,
                                      "lan_attempted": set()}
            self.set_busy(True)
            self.progress.setRange(0, 0)
            if routes:
                self._start_transfer_preflight(routes[0])
            elif not self._try_wifi_direct_fallback():
                self._wait_for_lan_route()
            return
        peer = self.radio_peers.get(radio_id)
        if not peer:
            self.status.setText("Device no longer available. Waiting for a fresh scan.")
            return
        self.reset_transfer_details()
        self.send_started_at = time.monotonic()
        self.attempt_id = uuid.uuid4().hex
        self.set_transfer_transport(None)
        self.selected_endpoint = dict(peer)
        self.pending_radio_id = radio_id
        self.pending_peer = None
        self.send_started = False
        self.workflow_active = True
        self.set_busy(True)
        self.progress.setRange(0, 0)
        if self.scan_timer:
            self.scan_timer.stop()
        self.status.setText(f"Connecting to {peer['name']} over Wi-Fi Direct...")
        try:
            self.radio.connect_wifi_direct(radio_id, self.attempt_id)
        except RuntimeError as exc:
            self._finish_waiting_transfer("Failed", str(exc))

    def _send_lan_route(self, peer: DiscoveredPeer) -> None:
        self._active_lan_route = peer
        if self.selected_endpoint is not None:
            self.selected_endpoint.setdefault("lan_attempted", set()).add((peer.host, peer.port))
        self._start_send(peer, peer.local_interface)

    def _start_send(self, peer: DiscoveredPeer, local_address: str | None) -> None:
        self._send_transfer_id = uuid.uuid4().hex
        self.network.send_files(peer, list(self.paths), expected_public_key=peer.public_key,
                                local_address=local_address, transfer_id=self._send_transfer_id)

    def _start_transfer_preflight(self, route: DiscoveredPeer) -> None:
        self.final_state_label.setText("Connecting…")
        self._preflight_pending = True
        self._active_lan_route = route
        self.status.setText("Checking device availability...")
        generation = self._availability_generation
        attempt_id = self.attempt_id
        self._verification_pool.submit(self._verify_transfer_route, generation, attempt_id, route)

    def _verify_transfer_route(self, generation: int, attempt_id: str,
                               route: DiscoveredPeer) -> None:
        try:
            success = self.network.verify_route(route)
        except Exception as exc:
            logger.warning("Transfer readiness check failed unexpectedly: %s", exc)
            logger.debug("Transfer readiness details", exc_info=True)
            success = False
        if not self._closing:
            self.bridge.peer_verified.emit({"preflight": True, "generation": generation,
                                            "attempt_id": attempt_id, "route": route,
                                            "verified": success})

    def _try_wifi_direct_fallback(self) -> bool:
        if not (self.selected_endpoint and self.radio and self.radio_ready
                and self.selected_endpoint.get("supports_wifi_direct", False)):
            return False
        match = next(((radio_id, peer) for radio_id, peer in self.radio_peers.items()
                      if peer.get("device_id") == self.selected_endpoint["device_id"]), None)
        if not match:
            return False
        radio_id, peer = match
        try:
            self.radio.connect_wifi_direct(radio_id, self.attempt_id)
        except RuntimeError as exc:
            self.status.setText(f"Wi-Fi Direct fallback failed: {exc}")
            return False
        self.pending_radio_id = radio_id
        self.selected_endpoint = dict(peer)
        self.send_started = False
        self._send_transfer_id = None
        self.set_transfer_transport(None)
        self.final_state_label.setText("Connecting…")
        self.status.setText("LAN unavailable; trying Wi-Fi Direct...")
        return True

    def _candidate_lan_routes(self, device_id: str) -> list[DiscoveredPeer]:
        observed = self.discovery.routes_for(device_id) if self.discovery else []
        if not observed and time.monotonic() < getattr(self, "_availability_grace_until", 0):
            observed = [route for route, _checked in
                        getattr(self, "_verified_routes", {}).get(device_id, {}).values()]
        if not observed and not self.discovery:
            peer = self.lan_peers.get(device_id)
            observed = [peer] if peer else []
        by_endpoint = {f"{route.host}:{route.port}": route for route in observed}
        ranked = self.store.rank_endpoints(device_id, list(by_endpoint))
        routes = rank_lan_routes([by_endpoint[endpoint] for endpoint in ranked])
        signature = tuple((route.host, route.port, route.local_interface, route.interface_index)
                          for route in routes)
        if self._last_ranked_routes.get(device_id) != signature:
            self._last_ranked_routes[device_id] = signature
            logger.debug("Current LAN routes device=%s endpoints=%s", device_id, signature)
        return routes[:4]

    def _current_lan_routes(self, device_id: str) -> list[DiscoveredPeer]:
        if (self.discovery and isinstance(getattr(self.discovery, "generation", None), int)
                and self._availability_generation != self.discovery.generation):
            return []
        routes = self._candidate_lan_routes(device_id)
        verified = getattr(self, "_verified_routes", None)
        if verified is None:  # isolated workflow tests initialize only the transfer path
            return routes
        now = time.monotonic()
        approved = verified.get(device_id, {})
        return [route for route in routes if (route.host, route.port) in approved
                and now - approved[(route.host, route.port)][1] <= 60
                and route.public_key == approved[(route.host, route.port)][0].public_key
                and route.local_interface == approved[(route.host, route.port)][0].local_interface
                and route.interface_index == approved[(route.host, route.port)][0].interface_index]

    def _wait_for_lan_route(self) -> None:
        self._send_transfer_id = None
        self._waiting_lan = True
        self._waiting_lan_deadline = time.monotonic() + 35
        cables = [state for state in adapter_states() if state.physical and state.interface_type == 6]
        if cables and not any(state.connected for state in cables):
            message = "Waiting for Ethernet connection..."
        elif any(state.connected and not state.addresses for state in cables):
            message = "Obtaining network address..."
        else:
            message = "Finding device..."
        self.status.setText(message)
        self.final_state_label.setText(f"Connecting · {message.rstrip('.')}")
        if hasattr(self, "_verification_pool"):
            self._schedule_peer_verifications()

    def retry_waiting_transfer(self) -> None:
        if not getattr(self, "_waiting_lan", False) or not self.workflow_active or not self.selected_endpoint:
            return
        if time.monotonic() >= self._waiting_lan_deadline:
            self._finish_waiting_transfer("Failed", "Network did not become ready; check the cable and IPv4 address")
            return
        if len(self.selected_endpoint.get("lan_attempted", set())) >= 4:
            self._finish_waiting_transfer("Failed", "No available LAN route after four attempts")
            return
        routes = self._current_lan_routes(self.selected_endpoint["device_id"])
        attempted = self.selected_endpoint.get("lan_attempted", set())
        routes = [route for route in routes if (route.host, route.port) not in attempted]
        if not routes:
            return
        self._waiting_lan = False
        self.selected_endpoint["lan_routes"] = routes
        self.selected_endpoint["lan_route_index"] = 0
        self.status.setText("Connecting...")
        self._start_transfer_preflight(routes[0])

    def _finish_waiting_transfer(self, state: str, reason: str) -> None:
        files = tuple(path.name for path in self.paths if isinstance(path, Path))
        total = sum(selection.size for selection in self._selections)
        elapsed = (time.monotonic() - self.send_started_at
                   if self.send_started_at is not None else None)
        self._show_final_transfer(direction="send", state=state,
                                  peer_name=(self.selected_endpoint or {}).get("name", "nearby device"),
                                  files=files, total_bytes=total, transferred_bytes=0,
                                  elapsed_seconds=elapsed, stream_seconds=None,
                                  method=None, reason=reason)
        self.finish_transfer(False)

    def scan_radios(self) -> None:
        if (self._closing or not self.radio or not self.radio_ready or self.scan_pending
                or self.workflow_active or self.receiving):
            return
        self.scan_pending = True
        self.radio_status.setText("Scanning Wi-Fi Direct...")
        try:
            self.radio.scan_wifi_direct()
        except RuntimeError as exc:
            self.scan_pending = False
            self._radio_scan_failed = True
            self.radio_status.setText(f"Scan unavailable: {exc}")
            self._refresh_application_status()

    @Slot(object)
    def handle_radio_event(self, event: dict) -> None:
        if self._closing:
            return
        kind = event.get("event", "")
        if "error" in kind or kind == "fatal":
            logger.debug("Radio event: %s", event)
        else:
            logger.info("Radio event: %s", event)
        if kind == "ready":
            self.radio_ready = True
            self.radio_status.setText("Wi-Fi Direct ready")
            self.status.setText("Searching for nearby computers. Keep the app open on both devices.")
            self.scan_timer.start()
            self.scan_radios()
        elif kind == "wifi_direct_peer":
            try:
                if not event.get("device_id") or not 0 < int(event["port"]) < 65536 or len(unb64(event["public_key"])) != 32:
                    raise ValueError("Incomplete discovery metadata")
            except (KeyError, ValueError, TypeError):
                logger.warning("Ignoring incomplete Wi-Fi Direct endpoint %s", event.get("id"))
                return
            if event["device_id"] == self.identity.device_id:
                return
            # Deduplicate by app identity, never by hostname.
            for key, existing in list(self.radio_peers.items()):
                if existing["device_id"] == event["device_id"] and key != event["id"]:
                    del self.radio_peers[key]
            self.radio_peers[event["id"]] = {**event, "seen_at": time.monotonic()}
            self.refresh_nearby_devices()
        elif kind == "wifi_direct_scan_complete":
            self.scan_pending = False
            self._radio_scan_failed = False
            self.radio_status.setText(f"{len(self.radio_peers)} nearby")
            self.refresh_nearby_devices()
            self.finish_refresh_animation()
        elif kind == "wifi_direct_scan_error":
            self.scan_pending = False
            self._radio_scan_failed = True
            self.radio_status.setText("Scan failed; retrying")
            self.finish_refresh_animation()
            if not self.workflow_active and not self.receiving:
                self.status.setText(f"Discovery failed: {event.get('message')}. Retrying automatically.")
        elif kind == "wifi_direct_connection_request":
            event["accepted"] = not self.workflow_active and not self.receiving
            if event["accepted"]:
                self.reset_transfer_details()
                self.receiving = True
                self._receive_info = {"sender_name": event.get("name")}
                self.incoming_radio_id = event.get("id")
                self._incoming_request_id = event.get("request_id")
                if self.scan_timer:
                    self.scan_timer.stop()
                self.set_busy(True)
                self.set_transfer_transport(TransportMethod.WIFI_DIRECT)
                self.progress.setRange(0, 0)
                self.status.setText(f"Connecting incoming sender {event.get('name')}...")
                logger.info("Accepted incoming Wi-Fi Direct request from %s; waiting for Windows endpoint", event.get("name"))
            event["_decision"].set()
        elif kind == "wifi_direct_connected":
            self.handle_wifi_connected(event)
        elif kind == "wifi_direct_pairing_ceremony":
            if self.workflow_active or self.receiving:
                self.status.setText("Negotiating the Wi-Fi Direct connection with Windows...")
        elif kind == "wifi_direct_status":
            state = str(event.get("status", ""))
            if state == "ABORTED":
                self.radio_ready = False
                self.radio_peers.clear()
                self.radio_status.setText("Wi-Fi Direct unavailable")
                self.refresh_nearby_devices()
                if not self.workflow_active and not self.receiving:
                    self.status.setText("Wi-Fi Direct unavailable. LAN and Ethernet remain available.")
            elif state == "STARTED":
                self.radio_ready = True
                self.radio_status.setText("Wi-Fi Direct ready")
            elif not self.workflow_active and not self.receiving:
                self.radio_status.setText(f"Wi-Fi Direct: {state.lower()}")
        elif kind in ("wifi_direct_error", "error", "fatal"):
            if event.get("attempt_id") and event["attempt_id"] != self.attempt_id:
                return
            if event.get("request_id") and event["request_id"] != self._incoming_request_id:
                return
            if kind == "fatal":
                self.radio_ready = False
                self.radio_peers.clear()
                self.radio_status.setText("Wi-Fi Direct unavailable")
                self.refresh_nearby_devices()
            if not self.workflow_active or (self.selected_endpoint or {}).get("route") != "lan":
                self.status.setText("Wi-Fi Direct unavailable. LAN and Ethernet remain available."
                                    if kind == "fatal" else
                                    f"{event.get('phase', 'Radio')}: {event.get('message', 'Connection failed')}")
                if self.workflow_active and not self.send_started:
                    self._finish_waiting_transfer("Failed", str(event.get("message") or "Wi-Fi Direct connection failed"))
                elif (self.receiving and not self.receive_offer_active
                      and (event.get("request_id") or kind == "fatal")):
                    self._finish_receive_connection("Failed", str(event.get("message") or "Wi-Fi Direct connection failed"))
        elif kind == "wifi_direct_connection_status" and event.get("status") == "DISCONNECTED":
            if ((event.get("request_id") and event["request_id"] != self._incoming_request_id)
                    or (event.get("attempt_id") and event["attempt_id"] != self.attempt_id)):
                return
            self.network.clear_links()
            # Active socket operations report their own error with the transfer phase.
            if self.receiving and not self.receive_offer_active and (
                event.get("request_id") or event.get("id") == self.incoming_radio_id
            ):
                self._finish_receive_connection("Failed", "Sender disconnected before offering files")
        self._refresh_application_status()

    def refresh_nearby_devices(self, *_args) -> None:
        self.devices.clear()
        files_ready = bool(self.paths) and not self._selection_pending
        self.device_instruction.setText("Nearby devices")
        self.device_instruction.setStyleSheet("font-weight: 650;")
        trusted_by_id = {peer["device_id"]: peer for peer in self.store.peers()}
        online: dict[str, dict] = {}
        lan_ids = set()
        for device_id, peer in getattr(self, "lan_peers", {}).items():
            online[device_id] = {
                "device_id": device_id, "name": peer.display_name,
                "detail": TransportMethod.LAN.value,
                "target": f"lan:{device_id}",
            }
            lan_ids.add(device_id)
        radio_candidates = [
            {"device_id": peer["device_id"],
             "name": (trusted_by_id.get(peer["device_id"], {}).get("alias")
                      or peer.get("name") or "Nearby computer"),
             "detail": "Wi-Fi Direct", "target": radio_id,
             "online": False, "candidate": True,
             "trusted": peer["device_id"] in trusted_by_id}
            for radio_id, peer in sorted(self.radio_peers.items(), key=lambda entry: entry[1].get("name", ""))
            if peer.get("device_id") and peer["device_id"] not in lan_ids
        ]

        trusted_rows = []
        new_rows = []
        for device_id, peer in online.items():
            trusted = trusted_by_id.get(device_id)
            preferred_name = (trusted.get("alias") if trusted else None) or peer["name"]
            row = {**peer, "name": preferred_name,
                   "online": True, "trusted": trusted is not None}
            (trusted_rows if row["trusted"] else new_rows).append(row)
        for device_id, peer in trusted_by_id.items():
            if device_id not in online and not any(
                    row["device_id"] == device_id for row in radio_candidates):
                trusted_rows.append({
                    "device_id": device_id, "name": peer.get("alias") or peer["name"], "detail": "",
                    "target": None, "online": False, "trusted": True,
                })

        online_rows = [row for row in trusted_rows + new_rows if row["online"]]
        offline_rows = [row for row in trusted_rows if not row["online"]]
        for row in sorted(online_rows, key=lambda value: value["name"].casefold()):
            self._add_device_row(row, files_ready)
        for row in radio_candidates:
            self._add_device_row(row, files_ready)
        if offline_rows and (online_rows or radio_candidates):
            self._add_device_section("Offline")
        for row in sorted(offline_rows, key=lambda value: value["name"].casefold()):
            self._add_device_row(row, files_ready)
        if self.workflow_active and self.selected_endpoint:
            device_id = self.selected_endpoint.get("device_id")
            for index in range(self.devices.count()):
                item = self.devices.item(index)
                if item.data(DEVICE_ID_ROLE) == device_id:
                    item.setSelected(True)
                    break

    def _add_device_section(self, title: str) -> None:
        item = QListWidgetItem()
        item.setFlags(item.flags() & ~Qt.ItemIsEnabled)
        widget = DeviceSectionHeader(title)
        item.setSizeHint(widget.sizeHint())
        self.devices.addItem(item)
        self.devices.setItemWidget(item, widget)

    def _add_empty_device_row(self, message: str) -> None:
        item = QListWidgetItem(message)
        item.setFlags(item.flags() & ~Qt.ItemIsEnabled)
        item.setForeground(QColor("#9ca3af"))
        self.devices.addItem(item)

    def _add_device_row(self, row: dict, files_ready: bool) -> None:
        online = bool(row["online"])
        item = QListWidgetItem()
        item.setData(DEVICE_DATA_ROLE, row["target"])
        item.setData(DEVICE_TRUSTED_ROLE, row["trusted"])
        item.setData(DEVICE_ONLINE_ROLE, online)
        item.setData(DEVICE_ID_ROLE, row["device_id"])
        if not online and not row.get("candidate"):
            item.setFlags(item.flags() & ~Qt.ItemIsEnabled)
            item.setToolTip("This device is currently offline")
        elif not files_ready:
            item.setFlags(item.flags() & ~Qt.ItemIsSelectable)
            item.setToolTip("Add one or more files before selecting a device")
        widget = DeviceRow(row["name"], row["detail"],
                           "Connect" if row.get("candidate") else "Online" if online else "Offline",
                           muted=not online and not row.get("candidate"))
        item.setSizeHint(widget.sizeHint().expandedTo(widget.minimumSize()))
        self.devices.addItem(item)
        self.devices.setItemWidget(item, widget)

    def prune_nearby_devices(self) -> None:
        if self._closing:
            return
        if self.discovery:
            self.discovery.prune()
            routes = [route for peer in self.candidate_peers.values()
                      for route in self._candidate_lan_routes(peer.device_id)]
            self.network.sync_lan_routes(routes)
        self._expire_verified_peers()
        self._schedule_peer_verifications()
        self.retry_waiting_transfer()
        if self.workflow_active or self.receiving:
            return
        cutoff = time.monotonic() - 60
        self.radio_peers = {key: peer for key, peer in self.radio_peers.items() if peer["seen_at"] >= cutoff}
        self.refresh_nearby_devices()

    @Slot(object)
    def handle_discovery(self, event) -> None:
        if self._closing:
            return
        if isinstance(event, dict):
            peers = event["peers"]
            generation = event["generation"]
            transitioning = event["transitioning"]
            reason = event.get("reason", "updated")
            changed_interfaces = event.get("changed_interfaces", set())
            current = getattr(self.discovery, "generation", generation)
            if isinstance(current, int) and generation != current:
                logger.debug("Discarded stale discovery callback generation=%s current=%s",
                             generation, current)
                return
        else:
            peers = event
            generation = self._availability_generation
            transitioning = self.discovery is not None and getattr(self.discovery, "transitioning", False) is True
            reason = "transition" if transitioning else "updated"
            changed_interfaces = set()
        if generation != self._availability_generation:
            self._availability_generation = generation
            self._availability_grace_until = time.monotonic() + 30
            self._verification_pending.clear()
            self._endpoint_probe_failures.clear()
            self._endpoint_probe_retry_at.clear()
            self._verification_retry_at.clear()
            self._verification_failures.clear()
            self._last_ranked_routes.clear()
            active_route = getattr(self, "_active_lan_route", None)
            route_affected = (active_route is not None and
                              (active_route.interface_index in changed_interfaces or
                               not rank_lan_routes([active_route])))
            if (route_affected and self.workflow_active and self.selected_endpoint
                    and self.selected_endpoint.get("route") == "lan"):
                if getattr(self, "_preflight_pending", False):
                    self._preflight_pending = False
                    self._wait_for_lan_route()
                elif self.network.interrupt_unaccepted_send():
                    self._network_retry_pending = True
                    self.selected_endpoint["lan_attempted"] = set()
                    self.status.setText("Waiting for network recovery...")
            for device_id, verified in list(self._verified_routes.items()):
                for endpoint, (route, _checked) in list(verified.items()):
                    if route.interface_index in changed_interfaces or not rank_lan_routes([route]):
                        del verified[endpoint]
                        logger.debug("Peer verification invalidated device=%s endpoint=%s generation=%s",
                                     device_id, endpoint, generation)
                if not verified:
                    del self._verified_routes[device_id]
        if peers or reason not in ("transition", "restart"):
            self.candidate_peers = {peer.device_id: peer for peer in peers}
        logger.debug("Discovery snapshot generation=%s reason=%s candidates=%d transitioning=%s",
                     generation, reason, len(self.candidate_peers), transitioning)
        routes = []
        for peer in peers:
            self.store.observe_peer(peer.device_id, ",".join(sorted(peer.capabilities)))
            # Discovery metadata is necessary but transfer authentication still
            # occurs through signed offers and pinned TLS.
            routes.extend(self.discovery.routes_for(peer.device_id) if self.discovery else [peer])
        routes = rank_lan_routes(routes)
        if transitioning:
            current_addresses = {address for state in adapter_states() if state.connected
                                 for address, _prefix in state.addresses}
            self.network.invalidate_changed_lan_routes(current_addresses)
        self.network.sync_lan_routes(routes)
        self._expire_verified_peers()
        self._schedule_peer_verifications()
        self._update_network_status(transitioning)
        self.retry_waiting_transfer()

    def _expire_verified_peers(self) -> None:
        now = time.monotonic()
        for device_id, verified in list(self._verified_routes.items()):
            for endpoint, (route, checked) in list(verified.items()):
                if (now - checked > 60 or device_id not in self.candidate_peers
                        or self.candidate_peers[device_id].public_key != route.public_key):
                    del verified[endpoint]
            if not verified:
                del self._verified_routes[device_id]
        visible = {device_id: peer for device_id, peer in self.candidate_peers.items()
                   if self._verified_routes.get(device_id)}
        for device_id in set(self.lan_peers) - set(visible):
            logger.info("Peer %s unavailable", self.lan_peers[device_id].display_name)
        for device_id in set(visible) - set(self.lan_peers):
            logger.info("Peer %s available", visible[device_id].display_name)
        if visible != self.lan_peers:
            self.lan_peers = visible
            self.refresh_nearby_devices()

    def _schedule_peer_verifications(self) -> None:
        if (self._closing or self.receiving or not self.discovery
                or (self.workflow_active and not self._waiting_lan)):
            return
        if getattr(self.discovery, "transitioning", False):
            return
        if (isinstance(getattr(self.discovery, "generation", None), int)
                and self.discovery.generation != self._availability_generation):
            return
        now = time.monotonic()
        for device_id, peer in self.candidate_peers.items():
            if len(self._verification_pending) >= 4:
                break
            if "readiness_probe_v1" not in peer.capabilities:
                logger.debug("Peer lacks readiness probe capability device=%s", device_id)
                continue
            key = (self._availability_generation, device_id)
            if key in self._verification_pending or now < self._verification_retry_at.get(device_id, 0):
                continue
            if any(now - checked < 45 for _route, checked in self._verified_routes.get(device_id, {}).values()):
                continue
            routes = [route for route in self._candidate_lan_routes(device_id)
                      if now >= self._endpoint_probe_retry_at.get(
                          (device_id, route.host, route.port), 0)][:2]
            if not routes:
                continue
            self._verification_pending.add(key)
            try:
                self._verification_pool.submit(self._verify_peer_routes,
                                               self._availability_generation, device_id, routes)
            except RuntimeError:
                self._verification_pending.discard(key)

    def _verify_peer_routes(self, generation: int, device_id: str,
                            routes: list[DiscoveredPeer]) -> None:
        try:
            for route in routes:
                if self._closing or generation != self._availability_generation:
                    break
                logger.debug("Readiness probe device=%s remote=%s generation=%d",
                             device_id, route.host, generation)
                try:
                    verified = self.network.verify_route(route)
                except Exception as exc:
                    logger.warning("Readiness worker failed device=%s: %s", device_id, exc)
                    logger.debug("Readiness worker failure details", exc_info=True)
                    verified = False
                if not self._closing:
                    self.bridge.peer_verified.emit({"generation": generation, "device_id": device_id,
                                                    "route": route, "verified": verified})
                if verified:
                    break
        finally:
            if not self._closing:
                self.bridge.peer_verified.emit({"generation": generation, "device_id": device_id,
                                                "done": True})

    @Slot(object)
    def handle_peer_verification(self, event: dict) -> None:
        if self._closing:
            return
        if event.get("preflight"):
            self._finish_transfer_preflight(event)
            return
        generation, device_id = event["generation"], event["device_id"]
        if generation != self._availability_generation:
            logger.debug("Discarded stale readiness result device=%s generation=%s", device_id, generation)
            return
        if (self.discovery and isinstance(getattr(self.discovery, "generation", None), int)
                and generation != self.discovery.generation):
            logger.debug("Discarded readiness result after network changed device=%s generation=%s",
                         device_id, generation)
            return
        if event.get("done"):
            self._verification_pending.discard((generation, device_id))
            if not self._verified_routes.get(device_id):
                failures = self._verification_failures.get(device_id, 0) + 1
                self._verification_failures[device_id] = failures
                delay = min(10, 5 * 2 ** (failures - 1))
                self._verification_retry_at[device_id] = time.monotonic() + delay
                logger.debug("Readiness retry device=%s failures=%d delay=%ds", device_id, failures, delay)
            return
        route = event["route"]
        if not event["verified"]:
            endpoint = (device_id, route.host, route.port)
            failures = self._endpoint_probe_failures.get(endpoint, 0) + 1
            self._endpoint_probe_failures[endpoint] = failures
            delay = min(10, 5 * 2 ** (failures - 1))
            self._endpoint_probe_retry_at[endpoint] = time.monotonic() + delay
            logger.debug("Endpoint readiness retry device=%s remote=%s failures=%d delay=%ds",
                         device_id, route.host, failures, delay)
            return
        if device_id not in self.candidate_peers:
            return
        if getattr(self.discovery, "transitioning", False):
            return
        current = self._candidate_lan_routes(device_id)
        if not any(candidate.host == route.host and candidate.port == route.port
                   and candidate.public_key == route.public_key
                   and candidate.local_interface == route.local_interface
                   and candidate.interface_index == route.interface_index for candidate in current):
            logger.debug("Discarded stale route verification device=%s remote=%s", device_id, route.host)
            return
        self._verified_routes.setdefault(device_id, {})[(route.host, route.port)] = (route, time.monotonic())
        self._endpoint_probe_failures.pop((device_id, route.host, route.port), None)
        self._endpoint_probe_retry_at.pop((device_id, route.host, route.port), None)
        self._verification_failures.pop(device_id, None)
        self._verification_retry_at.pop(device_id, None)
        self._expire_verified_peers()
        self._update_network_status(False)
        self.retry_waiting_transfer()

    def _finish_transfer_preflight(self, event: dict) -> None:
        if not self._preflight_pending or event["attempt_id"] != self.attempt_id:
            return
        self._preflight_pending = False
        route = event["route"]
        current_generation = getattr(self.discovery, "generation", self._availability_generation)
        fresh_generation = (event["generation"] == self._availability_generation
                            and event["generation"] == current_generation)
        current_routes = self._candidate_lan_routes(route.device_id) if fresh_generation else []
        fresh_route = any(candidate.host == route.host and candidate.port == route.port
                          and candidate.public_key == route.public_key
                          and candidate.local_interface == route.local_interface
                          and candidate.interface_index == route.interface_index
                          for candidate in current_routes)
        if event["verified"] and fresh_route:
            self._verified_routes.setdefault(route.device_id, {})[(route.host, route.port)] = (
                route, time.monotonic())
            self._waiting_lan = False
            self.status.setText("Connecting...")
            self._send_lan_route(route)
            return
        self._verified_routes.get(route.device_id, {}).pop((route.host, route.port), None)
        self._expire_verified_peers()
        routes = self._current_lan_routes(route.device_id) if fresh_generation else []
        if routes:
            self._start_transfer_preflight(routes[0])
        elif not self._try_wifi_direct_fallback():
            self._wait_for_lan_route()

    def _update_network_status(self, transitioning: bool) -> None:
        self._refresh_application_status()
        if self.workflow_active or self.receiving:
            return
        network_problem = (getattr(self, "_network_problem", False)
                           and getattr(self, "_panel_mode", "idle") != "result")
        if network_problem:
            self.status.setText("Network connection failed. Open Network help for troubleshooting.")
        elif transitioning:
            self.status.setText("Waiting for network address..." if any(
                state.physical and state.connected and state.interface_type == 6 and not state.addresses
                for state in adapter_states()) else "Connecting to network...")
        elif self.discovery is None:
            self.status.setText("Nearby discovery is unavailable or starting.")
        elif self.radio_status.text() == "Wi-Fi Direct unavailable":
            self.status.setText("Wi-Fi Direct unavailable. LAN sharing may still be available.")
        elif self.lan_peers:
            self.status.setText("Network ready. Devices are available.")
        elif self.candidate_peers:
            self.status.setText("Finding nearby devices...")
        elif not self.radio_ready and not any(
                state.physical and state.connected and state.addresses for state in adapter_states()):
            self.status.setText("No network address available. Check your connection.")
        else:
            self.status.setText("Discovery active. No devices found.")

    def handle_wifi_connected(self, event: dict) -> None:
        if ":" in event.get("remote_address", ""):
            return
        if not event.get("attempt_id"):
            if self.receiving and not self.receive_offer_active and (
                event.get("request_id") == self._incoming_request_id
                and (self._incoming_request_id or self.incoming_radio_id == event.get("id"))
            ):
                self.network.register_link(event["local_address"], event["remote_address"])
                QTimer.singleShot(330000, lambda info=self._receive_info: self.incoming_offer_timeout(info))
            return
        if (not self.workflow_active or event.get("attempt_id") != self.attempt_id
                or self.send_started or event.get("id", "").casefold() != self.pending_radio_id.casefold()):
            logger.info("Ignoring duplicate or expired connection event: %s", event)
            return
        self.network.register_link(event["local_address"], event["remote_address"])
        peer = self.selected_endpoint
        trusted = self.store.peer(peer["device_id"])
        if trusted and (trusted["blocked"] or trusted["public_key"] != peer["public_key"]):
            self._finish_waiting_transfer("Failed", "Device blocked or its identity changed")
            return
        self.pending_peer = DiscoveredPeer(
            f"radio:{self.pending_radio_id}", event["remote_address"], int(peer["port"]),
            peer["device_id"], peer.get("name") or "Nearby computer", peer["public_key"],
            transport=Transport.WIFI_DIRECT, capabilities=frozenset({"lan", "wifi_direct"}),
        )
        self.send_started = True
        self._start_send(self.pending_peer, event["local_address"])



    def incoming_offer_timeout(self, info: dict) -> None:
        if not self._closing and self.receiving and not self.receive_offer_active and self._receive_info is info:
            self._finish_receive_connection("Failed", "No file offer arrived. Ask the sender to retry")

    def _finish_receive_connection(self, state: str, reason: str = "") -> None:
        self._show_final_transfer(
            direction="receive", state=state, peer_name=self._receive_info.get("sender_name") or "nearby device",
            files=(), total_bytes=0, transferred_bytes=0, elapsed_seconds=None,
            stream_seconds=None, method=TransportMethod.WIFI_DIRECT.value, reason=reason,
        )
        self.reset_workflow()

    @Slot(object)
    def confirm_transfer(self, request: Request) -> None:
        if self._closing or self.workflow_active or request.event.is_set():
            request.event.set()
            return
        peer, files = request.payload
        if not self._matches_transfer("receive", peer["transfer_id"]):
            request.event.set()
            return
        roots = self._receive_info["files"]
        descriptions = "\n".join(f"• {name}" for name in roots[:12])
        if len(roots) > 12:
            descriptions += f"\n…and {len(roots) - 12} more"
        count = len(files)
        required_bytes = sum(int(item["size"]) for item in files)
        total = _readable_size(required_bytes)
        dialog = QDialog(self)
        dialog.setWindowTitle("Incoming files")
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)
        summary = QLabel(
            f"{peer['name']} wants to send:\n\n{descriptions}\n\n"
            f"{count} {'file' if count == 1 else 'files'} · {total}"
        )
        summary.setTextFormat(Qt.PlainText)
        summary.setWordWrap(True)
        layout.addWidget(summary)

        destination = _downloads_directory()
        create_destination = True  # Preserve creation of the default Downloads folder if needed.
        destination_field = QLineEdit(str(destination))
        destination_field.setReadOnly(True)
        destination_field.setToolTip(str(destination))
        destination_label = QLabel("Save to")
        destination_label.setBuddy(destination_field)
        browse = QPushButton("Browse…")
        destination_row = QHBoxLayout()
        destination_row.addWidget(destination_label)
        destination_row.addWidget(destination_field, 1)
        destination_row.addWidget(browse)
        layout.addLayout(destination_row)

        validation_message = QLabel()
        validation_message.setTextFormat(Qt.PlainText)
        validation_message.setWordWrap(True)
        validation_message.hide()
        layout.addWidget(validation_message)
        always_accept = QCheckBox("Always accept files from this device")
        layout.addWidget(always_accept)
        actions = QHBoxLayout()
        actions.addStretch()
        deny = QPushButton("Deny")
        accept = QPushButton("Accept")
        deny.setDefault(True)
        actions.addWidget(deny)
        actions.addWidget(accept)
        layout.addLayout(actions)

        validation = None

        def request_active() -> bool:
            return (not self._closing and not request.event.is_set()
                    and self._matches_transfer("receive", peer["transfer_id"]))

        def choose_destination() -> None:
            nonlocal destination, create_destination
            folder = QFileDialog.getExistingDirectory(dialog, "Save incoming files to", str(destination))
            if folder and request_active() and dialog.isVisible():
                destination = Path(folder)
                create_destination = False
                destination_field.setText(str(destination))
                destination_field.setToolTip(str(destination))
                validation_message.hide()

        def check_destination() -> None:
            nonlocal validation
            if validation is not None or not request_active():
                return
            browse.setEnabled(False)
            accept.setEnabled(False)
            validation_message.setText("Checking destination…")
            validation_message.show()
            validation = self._selection_pool.submit(
                validate_receive_destination, destination, required_bytes, create=create_destination
            )

        def update_validation() -> None:
            nonlocal validation
            if not request_active():
                dialog.reject()
                return
            if validation is None or not validation.done():
                return
            try:
                validation.result()
            except (OSError, ValueError) as exc:
                validation_message.setText(f"Cannot save here. {exc}")
                browse.setEnabled(True)
                accept.setEnabled(True)
                validation = None
            else:
                dialog.accept()

        browse.clicked.connect(choose_destination)
        accept.clicked.connect(check_destination)
        deny.clicked.connect(dialog.reject)
        timer = QTimer(dialog)
        timer.setInterval(100)
        timer.timeout.connect(update_validation)
        timer.start()
        QTimer.singleShot(300000, dialog.reject)
        dialog.resize(460, dialog.sizeHint().height())
        dialog.exec()
        timer.stop()
        if validation is not None:
            validation.cancel()
        if dialog.result() == QDialog.Accepted and request_active():
            request.result = TransferApproval(str(destination), always_accept.isChecked())
        request.event.set()
        dialog.deleteLater()

    @Slot(object)
    def update_progress(self, progress) -> None:
        if not self._matches_transfer(progress.direction, progress.transfer_id):
            return
        self._last_progress = progress
        displayed_percent = min(progress.percent, 99)
        self.progress.setRange(0, 100)
        self.progress.setValue(displayed_percent)
        self.receive_summary_label.setText(
            f"{_readable_size(progress.bytes_transferred)} / {_readable_size(progress.total_bytes)}"
            + (f"  ·  {progress.files_completed}/{progress.total_files} files" if progress.total_files > 1 else "")
        )
        speed = (_readable_size(progress.bytes_per_second) + "/s" if progress.bytes_per_second > 0 else "")
        self.receive_rate_label.setText(speed)
        self.transfer_duration_label.setText(_readable_duration(progress.eta_seconds))
        self.receive_summary_label.show()
        self.receive_rate_label.show()
        self.transfer_duration_label.show()
        self.progress.show()
        self.receive_details.show()

    def reset_transfer_details(self) -> None:
        self._last_progress = None
        self._final_folder = None
        self.receive_file_label.clear()
        self.receive_summary_label.clear()
        self.receive_rate_label.clear()
        self.transfer_duration_label.clear()
        self.final_state_label.clear()
        self.final_state_label.setStyleSheet("font-weight: 650;")
        self.final_state_label.hide()
        self.dismiss_button.hide()
        self.open_folder_button.hide()
        self._show_idle_panel()

    def _show_idle_panel(self) -> None:
        self._panel_mode = "idle"
        self.idle_transfer_icon.show()
        self.idle_transfer_separator.show()
        self.transfer_separator.hide()
        self.receive_file_label.setText("No active transfers")
        self.receive_file_label.setToolTip("")
        self.receive_summary_label.setText(f"↑ Sent {_readable_size(self._session_bytes['send'])}")
        self.receive_rate_label.setText(f"↓ Received {_readable_size(self._session_bytes['receive'])}")
        self.transfer_duration_label.clear()
        self.receive_summary_label.show()
        self.receive_rate_label.show()
        self.transfer_duration_label.hide()
        self.progress.hide()
        self.cancel_button.hide()
        self.final_state_label.hide()
        self.dismiss_button.hide()
        self.open_folder_button.hide()
        self.transport_badge.hide()
        self.downloads_button.show()
        self.receive_details.show()

    def open_downloads(self) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(_downloads_directory())))

    def _record_session_transfer(self, direction: str, transfer_id: str, count: int) -> bool:
        if not transfer_id:
            return False
        key = (direction, transfer_id)
        if key in self._counted_transfers:
            return False
        self._counted_transfers.add(key)
        self._session_bytes[direction] += max(0, count)
        return True

    def clear_completed_transfer(self) -> None:
        if self.workflow_active or self.receiving:
            return
        self.reset_transfer_details()
        self.set_transfer_transport(None)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self._update_network_status(bool(self.discovery and self.discovery.transitioning))

    def open_final_folder(self) -> None:
        if self._final_folder:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self._final_folder))

    def _show_final_transfer(self, *, direction: str, state: str, peer_name: str,
                             files: tuple[str, ...], total_bytes: int, transferred_bytes: int,
                             elapsed_seconds: float | None, stream_seconds: float | None,
                             method: str | None, reason: str = "", destination: str = "",
                             file_count: int | None = None) -> None:
        self._panel_mode = "result"
        self.idle_transfer_icon.hide()
        self.idle_transfer_separator.hide()
        self.transfer_separator.show()
        self.downloads_button.hide()
        reason = " ".join(reason.split())[:360]
        if method in {item.value for item in TransportMethod}:
            self.set_transfer_transport(method)
        if total_bytes:
            percent = min(100, int(transferred_bytes * 100 / total_bytes))
        else:
            percent = 100 if state == "Completed" else 0
        if state != "Completed":
            percent = min(percent, 99)
        self.progress.setRange(0, 100)
        self.progress.setValue(percent)
        self.progress.hide()
        name = files[0] if len(files) == 1 else f"{len(files)} items" if files else "Transfer"
        verb = "Sent" if direction == "send" else "Received"
        relation = "to" if direction == "send" else "from"
        self.receive_file_label.setText(name)
        self.receive_file_label.setToolTip(", ".join(files))
        summary = (_readable_size(total_bytes) if state == "Completed" else
                   f"{_readable_size(transferred_bytes)} / {_readable_size(total_bytes)}")
        if file_count is not None and file_count != len(files):
            summary += f"  ·  {file_count} {'file' if file_count == 1 else 'files'}"
        self.receive_summary_label.setText(summary)
        speed = (_readable_size(transferred_bytes / stream_seconds) + "/s"
                 if stream_seconds and stream_seconds > 0 else "")
        duration = _readable_elapsed(stream_seconds) if stream_seconds is not None else ""
        self.receive_rate_label.setText(f"Avg {speed}" if speed else "")
        self.transfer_duration_label.setText(duration)
        self.receive_summary_label.setVisible(bool(files or total_bytes))
        self.receive_rate_label.setVisible(bool(speed))
        self.transfer_duration_label.setVisible(bool(duration))
        redundant = reason.casefold().replace("canceled", "cancelled").rstrip(".") == f"transfer {state.lower()}"
        title = f"{state}: {reason}" if reason and not redundant else state
        self.final_state_label.setText(title)
        dark_theme = self.palette().color(QPalette.Base).lightness() < 128
        color = (("#86efac" if dark_theme else "#15803d") if state == "Completed" else
                 ("#fca5a5" if dark_theme else "#b91c1c") if state == "Failed" else
                 ("#d1d5db" if dark_theme else "#4b5563"))
        self.final_state_label.setStyleSheet(f"font-weight: 650; color: {color};")
        self.final_state_label.show()
        self.final_state_label.setToolTip("\n".join(filter(None, (f"{verb} {relation} {peer_name}", reason))))
        self._final_folder = destination or None
        self.open_folder_button.setVisible(bool(destination and direction == "receive"))
        self.dismiss_button.show()
        self.cancel_button.hide()
        self.receive_details.show()
        self.status.hide()

    @Slot(object)
    def begin_receive(self, offer_info: dict) -> None:
        transfer_id = offer_info["transfer_id"]
        if self._closing or self.workflow_active or self._receive_transfer_id or transfer_id in self._retired_receives:
            return
        self.reset_transfer_details()
        self.set_transfer_transport(offer_info.get("method"))
        self._receive_info = offer_info
        self._receive_transfer_id = transfer_id
        self._receive_started_at = time.monotonic()
        self.receiving = True
        self.receive_offer_active = True
        self.set_busy(True)

    @Slot(object)
    def finish_receive(self, completion=None) -> None:
        if self._closing or completion is None:
            return
        transfer_id = completion.transfer_id
        if completion.status == "completed":
            counted = self._record_session_transfer("receive", transfer_id, completion.received_bytes)
            if counted and self._panel_mode == "idle":
                self.receive_rate_label.setText(f"Received {_readable_size(self._session_bytes['receive'])}")
        if not self._matches_transfer("receive", transfer_id):
            return
        if self.receiving:
            self.reset_workflow(reset_link=False)
        if completion is not None:
            snapshot = self._last_progress if getattr(self._last_progress, "direction", None) == "receive" else None
            state = getattr(completion, "status", "completed").title()
            files = tuple(getattr(completion, "files", ()) or self._receive_info.get("files", ()))
            total = getattr(completion, "total_bytes", self._receive_info.get("total_bytes", 0))
            transferred = (getattr(completion, "received_bytes", 0) or
                           getattr(snapshot, "bytes_transferred", 0))
            elapsed = getattr(completion, "elapsed_seconds", None)
            if elapsed is None and self._receive_started_at is not None:
                elapsed = time.monotonic() - self._receive_started_at
            self._show_final_transfer(
                direction="receive", state=state, peer_name=completion.sender_name,
                files=files, total_bytes=total, transferred_bytes=transferred,
                elapsed_seconds=elapsed, stream_seconds=getattr(completion, "stream_seconds", None),
                method=getattr(completion, "method", None), reason=getattr(completion, "reason", ""),
                destination=getattr(completion, "destination", ""),
                file_count=getattr(completion, "file_count", None),
            )

    @Slot(bool)
    def finish_transfer(self, succeeded: bool) -> None:
        if succeeded:
            self.paths.clear()
            self._selections.clear()
            self.file_list.clear()
            self._update_selection_summary()
        self.reset_workflow()

    @Slot(object)
    def finish_transfer_result(self, result) -> None:
        if not self._matches_transfer("send", result.transfer_id):
            return
        self._send_transfer_id = None
        if (self._network_retry_pending and getattr(result, "cancelled", False)
                and not self._cancel_requested):
            self._network_retry_pending = False
            self._wait_for_lan_route()
            return
        if result.succeeded:
            if getattr(result, "transfer_id", "") and not self._record_session_transfer(
                    "send", result.transfer_id, result.transferred_bytes):
                return
            self._network_problem = False
            recipient = (self.selected_endpoint or {}).get("name", "nearby device")
            total = getattr(result, "total_bytes", None)
            if total is None:
                total = sum(selection.size for selection in self._selections)
            files = tuple(getattr(result, "files", ()) or (path.name for path in self.paths))
            elapsed = getattr(result, "elapsed_seconds", None)
            if elapsed is None and getattr(self, "send_started_at", None) is not None:
                elapsed = time.monotonic() - self.send_started_at
            self._show_final_transfer(
                direction="send", state="Completed", peer_name=recipient,
                files=files, total_bytes=total,
                transferred_bytes=getattr(result, "transferred_bytes", total),
                elapsed_seconds=elapsed, stream_seconds=getattr(result, "stream_seconds", None),
                method=getattr(result, "method", None),
                file_count=getattr(result, "file_count", None),
            )
            self.finish_transfer(True)
            return
        if getattr(result, "cancelled", False):
            self._show_sender_failure(result, "Cancelled")
            self.finish_transfer(False)
            return
        if (getattr(result, "may_fallback", False) and self.selected_endpoint
                and self.selected_endpoint.get("route") == "lan"):
            routes = self.selected_endpoint.get("lan_routes", [])
            next_index = int(self.selected_endpoint.get("lan_route_index", 0)) + 1
            device_id = self.selected_endpoint.get("device_id")
            if device_id and getattr(self, "discovery", None):
                routes = self._current_lan_routes(device_id)
                attempted = self.selected_endpoint.setdefault("lan_attempted", set())
                routes = [route for route in routes if (route.host, route.port) not in attempted]
                next_index = 0
                self.selected_endpoint["lan_routes"] = routes
            if len(self.selected_endpoint.get("lan_attempted", set())) >= 4:
                routes = []
            if next_index < len(routes):
                self.selected_endpoint["lan_route_index"] = next_index
                logger.debug("LAN endpoint failed before offer; next=%s", routes[next_index].host)
                self.status.setText("LAN endpoint unavailable; trying another address...")
                self._start_transfer_preflight(routes[next_index])
                return
        if getattr(result, "may_fallback", False) and self._try_wifi_direct_fallback():
            return
        if (getattr(result, "may_fallback", False) and self.selected_endpoint
                and self.selected_endpoint.get("route") == "lan"
                and getattr(getattr(self, "discovery", None), "transitioning", False) is True
                and len(self.selected_endpoint.get("lan_attempted", set())) < 4):
            self._wait_for_lan_route()
            return
        if (getattr(result, "may_fallback", False) and self.selected_endpoint
                and self.selected_endpoint.get("route") == "lan"):
            logger.warning("LAN transfer failed after available routes device=%s: %s",
                           self.selected_endpoint.get("device_id"), getattr(result, "message", ""))
            self._network_problem = True
            if hasattr(self, "network_setup_button"):
                self.network_setup_button.setToolTip("Network setup needed")
            self.status.setText("Could not reach this device on the LAN. Check the cable, IPv4 address, and network route.")
        phase = getattr(getattr(result, "phase", None), "value", getattr(result, "phase", ""))
        declined = getattr(result, "declined", False) or (
            phase == "receiver_approval" and getattr(result, "message", "") == "Transfer declined")
        self._show_sender_failure(result, "Declined" if declined else "Failed")
        self.finish_transfer(False)

    def _show_sender_failure(self, result, state: str) -> None:
        files = tuple(getattr(result, "files", ()) or
                      (path.name for path in self.paths if isinstance(path, Path)))
        total = getattr(result, "total_bytes", 0)
        transferred = getattr(result, "transferred_bytes", 0)
        elapsed = getattr(result, "elapsed_seconds", None)
        if elapsed is None and getattr(self, "send_started_at", None) is not None:
            elapsed = time.monotonic() - self.send_started_at
        reason = str(getattr(result, "message", ""))
        self._show_final_transfer(
            direction="send", state=state,
            peer_name=(self.selected_endpoint or {}).get("name", "nearby device"),
            files=files, total_bytes=total, transferred_bytes=transferred,
            elapsed_seconds=elapsed, stream_seconds=getattr(result, "stream_seconds", None),
            method=getattr(result, "method", None), reason=reason,
            file_count=getattr(result, "file_count", None),
        )

    def reset_workflow(self, reset_link: bool = True) -> None:
        self._send_transfer_id = None
        if self._receive_transfer_id:
            self._retired_receives.add(self._receive_transfer_id)
        self._receive_transfer_id = None
        self._waiting_lan = False
        self._preflight_pending = False
        self._network_retry_pending = False
        self._active_lan_route = None
        if self.scan_timer:
            self.scan_timer.stop()
        self.scan_pending = False
        self.workflow_active = False
        self.pending_radio_id = None
        self.pending_peer = None
        self.receiving = False
        self.incoming_radio_id = None
        self._incoming_request_id = None
        self.receive_offer_active = False
        self.attempt_id = None
        self.selected_endpoint = None
        self.send_started = False
        self.send_started_at = None
        self.set_busy(False)
        if reset_link:
            self.network.clear_links()
        if reset_link and self.radio and hasattr(self.radio, "reset_wifi_direct"):
            try:
                self.radio.reset_wifi_direct()
            except Exception as exc:
                logger.warning("Error resetting Wi-Fi Direct on radio: %s", exc)
        self.refresh_nearby_devices()
        if self.scan_timer:
            QTimer.singleShot(2000, self.scan_timer.start)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._closing:
            event.ignore()
            return
        logger.info("Shutdown started")
        self._closing = True
        event.ignore()
        self.hide()
        self.bridge.cancel_pending()
        for dialog in self.findChildren(QDialog):
            if dialog.isVisible():
                dialog.reject()
        self.refresh_animation_timer.stop()
        if self.scan_timer:
            self.scan_timer.stop()
        self.expiry_timer.stop()
        if sys.platform == "win32":
            self.network_setup_timer.stop()
        self._verification_pool.shutdown(wait=False, cancel_futures=True)
        self._selection_stop.set()
        self._selection_pool.shutdown(wait=False, cancel_futures=True)
        if self.radio:
            try:
                self.radio.close()
            except Exception:
                logger.exception("Could not request WinRT radio stop")
        try:
            self.network.close()
        except Exception:
            logger.exception("Could not close TCP listener")
        asyncio.get_running_loop().create_task(self._shutdown(), name="application-shutdown")

    async def _shutdown(self) -> None:
        async def finish_worker(label: str, function, *args, **kwargs) -> None:
            try:
                await asyncio.to_thread(function, *args, **kwargs)
            except Exception:
                logger.exception("Shutdown cleanup failed for %s", label)

        try:
            refresh_task = getattr(self, "_discovery_refresh_task", None)
            if refresh_task:
                try:
                    await refresh_task
                except Exception:
                    logger.exception("LAN refresh failed during shutdown")
            logger.debug("Waiting for readiness workers")
            await finish_worker("readiness workers", self._verification_pool.shutdown,
                                wait=True, cancel_futures=True)
            await finish_worker("file selection worker", self._selection_pool.shutdown,
                                wait=True, cancel_futures=True)
            logger.debug("Waiting for startup workers")
            await finish_worker("mDNS startup", self._discovery_start_thread.join, 10)
            if self._discovery_start_thread.is_alive():
                logger.error("mDNS startup worker did not stop within 10 seconds")
            if sys.platform == "win32":
                await finish_worker("Wi-Fi Direct load", self._radio_load_thread.join, 10)
                if self._radio_load_thread.is_alive():
                    logger.error("Wi-Fi Direct load worker did not stop within 10 seconds")
            discovery, self.discovery = self.discovery, None
            if discovery:
                logger.debug("Closing mDNS discovery")
                await finish_worker("mDNS discovery", discovery.close)
            radio = self.radio or self._pending_radio
            if radio:
                try:
                    radio.close()
                except Exception:
                    logger.exception("Could not request WinRT radio stop")
                logger.debug("Joining WinRT radio worker")
                try:
                    joined = await asyncio.to_thread(radio.join, 10)
                except Exception:
                    logger.exception("Could not join WinRT radio worker")
                    joined = False
                if not joined:
                    logger.error("WinRT radio worker did not stop within 10 seconds")
            logger.debug("Waiting for TCP workers")
            await finish_worker("TCP workers", self.network.join, 10)
            try:
                self.store.close()
            except Exception:
                logger.exception("Could not close local store")
            logger.info("Shutdown complete")
        except Exception:
            logger.exception("Shutdown cleanup failed")
        finally:
            QApplication.instance().quit()


def main() -> None:
    logging.basicConfig(
        level=configured_log_level(),
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )
    for handler in logging.getLogger().handlers:
        handler.addFilter(TransientNetworkFilter())
    if configured_log_level() != logging.DEBUG:
        logging.getLogger("zeroconf").setLevel(logging.WARNING)

    def report_uncaught(exception_type, exception, traceback):
        logger.critical("Uncaught application error", exc_info=(exception_type, exception, traceback))

    sys.excepthook = report_uncaught
    logger.info("Starting Local Secure Share with Python %s", sys.version.replace("\n", " "))
    app = QApplication(sys.argv)
    app.setApplicationName("Local Secure Share")
    loop = QEventLoop(app)
    asyncio.set_event_loop(loop)
    app.aboutToQuit.connect(loop.stop)
    window = MainWindow()
    window.show()
    with loop:
        loop.run_forever()
    logger.info("Application event loop stopped")
