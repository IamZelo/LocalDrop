"""Exercise real Qt widget ownership independently of the UI test stubs."""

import os
from pathlib import Path
import subprocess
import sys
import textwrap
import unittest


class WidgetLifecycleTests(unittest.TestCase):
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
