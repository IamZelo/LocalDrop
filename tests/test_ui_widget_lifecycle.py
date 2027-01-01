"""Exercise real Qt widget ownership independently of the UI test stubs."""

import os
from pathlib import Path
import subprocess
import sys
import textwrap
import unittest


class WidgetLifecycleTests(unittest.TestCase):
    def test_drop_zone_folder_picker_and_transfer_panel_layout(self):
        script = textwrap.dedent("""
            import tempfile
            import threading
            import time
            from concurrent.futures import ThreadPoolExecutor
            from pathlib import Path
            from types import SimpleNamespace
            from unittest.mock import patch
            from PySide6.QtWidgets import QApplication, QFileDialog, QMainWindow
            from secure_share import app

            application = QApplication([])
            window = app.MainWindow.__new__(app.MainWindow)
            QMainWindow.__init__(window)
            window.identity = SimpleNamespace(display_name='Test', fallback_storage=False)
            window._session_bytes = {'send': 0, 'receive': 0}
            window.paths = []
            window._selections = []
            window._selection_queue = []
            window._selection_pending = False
            window._selection_stop = threading.Event()
            window._closing = window.workflow_active = window.receiving = False
            window._receive_info = {}
            window._notification_key = window._dismissed_notification = None
            window.refresh_in_progress = False
            window.refresh_nearby_devices = lambda: None
            window.bridge = app.UiBridge()
            window._build_ui()
            window.bridge.selection_ready.connect(window.finish_selection)
            window.select_folder_button.clicked.connect(window.pick_folder)
            window.resize(420, 580)
            window.show()
            application.processEvents()
            assert window.final_state_label.text() == 'Idle'
            assert window.downloads_button.isVisible()
            assert window.final_state_label.geometry().center().y() == window.downloads_button.geometry().center().y()
            with tempfile.TemporaryDirectory() as directory, ThreadPoolExecutor(1) as pool:
                window._selection_pool = pool
                tree = Path(directory) / 'Folder'
                tree.mkdir()
                (tree / 'example.txt').write_bytes(b'stuff')
                with patch.object(QFileDialog, 'getExistingDirectory', return_value=str(tree)) as choose:
                    window.select_folder_button.click()
                    choose.assert_called_once()
                deadline = time.monotonic() + 4
                while window._selection_pending and time.monotonic() < deadline:
                    application.processEvents()
                assert window.paths == [tree]
                assert window.file_list.count() == 1
                assert window._selections[0].file_count == 1
                window.workflow_active = True
                window._send_transfer_id = 'send'
                window.selected_endpoint = {'name': 'Nearby'}
                window.set_busy(True)
                window.update_transfer_activity(app.TransferActivity('send', 'send', app.TransferPhase.STREAM))
                window.update_progress(SimpleNamespace(
                    direction='send', transfer_id='send', percent=40, bytes_transferred=2, total_bytes=5,
                    bytes_per_second=5, eta_seconds=1, total_files=1))
                window._set_notification('network', 'Check your network.')
                application.processEvents()
                assert window.receive_file_label.text() == 'Folder'
                assert window.progress.isVisible() and window.final_state_label.text() == 'Transferring…'
                assert window.receive_file_label.y() < window.progress.y() < window.final_state_label.y()
                assert window.receive_summary_label.y() < window.final_state_label.y() < window.notification_area.y()
                assert window.cancel_button.isVisible() and not window.downloads_button.isVisible()
                window._show_final_transfer(
                    direction='receive', state='Completed', peer_name='Nearby', files=('Folder',),
                    total_bytes=5, transferred_bytes=5, elapsed_seconds=2, stream_seconds=1,
                    method='LAN', destination=directory, file_count=1)
                application.processEvents()
                assert window.open_folder_button.isVisible() and not window.cancel_button.isVisible()
                assert 'Completed' in window.final_state_label.text()
            window.hide()
        """)
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_device_row_refresh_never_shows_a_standalone_label(self):
        script = textwrap.dedent("""
            from PySide6.QtCore import QObject, QEvent
            from PySide6.QtWidgets import QApplication, QWidget
            from secure_share.app import DeviceRow

            application = QApplication([])
            shown_windows = []

            class Monitor(QObject):
                def eventFilter(self, obj, event):
                    if (event.type() == QEvent.Show
                            and isinstance(obj, QWidget) and obj.isWindow()):
                        shown_windows.append(type(obj).__name__)
                    return False

            monitor = Monitor()
            application.installEventFilter(monitor)
            for _ in range(3):
                for detail, status in [('LAN', 'Online'), ('Wi-Fi Direct', 'Connect'), ('', 'Offline')]:
                    row = DeviceRow('Office Laptop', detail, status)
                    application.processEvents()
                    row.deleteLater()
            assert not shown_windows, shown_windows
        """)
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
