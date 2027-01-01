"""Exercise real Qt widget ownership independently of the UI test stubs."""

import os
from pathlib import Path
import subprocess
import sys
import textwrap
import unittest


class WidgetLifecycleTests(unittest.TestCase):
    def test_manual_receive_picker_retries_validation_and_preserves_selection(self):
        script = textwrap.dedent("""
            import tempfile
            from concurrent.futures import ThreadPoolExecutor
            from pathlib import Path
            from unittest.mock import patch
            from PySide6.QtCore import QTimer
            from PySide6.QtWidgets import QApplication, QCheckBox, QLabel, QLineEdit, QMainWindow, QPushButton
            from secure_share import app

            application = QApplication([])
            window = app.MainWindow.__new__(app.MainWindow)
            QMainWindow.__init__(window)
            window.workflow_active = window._closing = False
            window.receiving = True
            window._receive_transfer_id = 'incoming'
            window._receive_info = {'files': ('notes.txt',)}
            request = app.Request(({'name': 'Laptop', 'transfer_id': 'incoming'}, [{'size': 5}]))

            with tempfile.TemporaryDirectory(dir=Path.cwd()) as temporary, ThreadPoolExecutor(1) as pool:
                root = Path(temporary)
                default, missing, selected = (root / name for name in ('Downloads', 'Missing', 'Selected'))
                selected.mkdir()
                window._selection_pool = pool
                observed = []
                errors = []

                def button(dialog, prefix):
                    return next(b for b in dialog.findChildren(QPushButton) if b.text().startswith(prefix))

                def try_missing():
                    dialog = application.activeModalWidget()
                    observed.append(dialog.findChild(QLineEdit).text())
                    button(dialog, 'Browse').click()
                    button(dialog, 'Accept').click()

                def retry():
                    dialog = application.activeModalWidget()
                    if dialog is None or not button(dialog, 'Accept').isEnabled():
                        return
                    retry_timer.stop()
                    errors.extend(label.text() for label in dialog.findChildren(QLabel) if label.isVisible())
                    assert not request.event.is_set()
                    button(dialog, 'Browse').click()
                    button(dialog, 'Browse').click()
                    observed.append(dialog.findChild(QLineEdit).text())
                    dialog.findChild(QCheckBox).setChecked(True)
                    button(dialog, 'Accept').click()

                with (
                    patch.object(app, '_downloads_directory', return_value=default),
                    patch.object(app.QFileDialog, 'getExistingDirectory',
                                 side_effect=[str(missing), str(selected), '']) as picker,
                ):
                    retry_timer = QTimer()
                    retry_timer.timeout.connect(retry)
                    QTimer.singleShot(0, try_missing)
                    retry_timer.start(150)
                    window.confirm_transfer(request)
                    retry_timer.stop()
                    assert [call.args[-1] for call in picker.call_args_list] == [
                        str(default), str(missing), str(selected)]
                assert observed == [str(default), str(selected)]
                assert any(message.startswith('Cannot save here.') for message in errors), errors
                assert request.event.is_set()
                assert request.result == app.TransferApproval(str(selected), True)
                assert not default.exists() and not missing.exists()
                assert not list(selected.iterdir())
        """)
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_device_menu_survives_list_rebuild_during_selection_and_dismissal(self):
        script = textwrap.dedent("""
            from types import SimpleNamespace
            from unittest.mock import Mock, patch
            from PySide6.QtCore import QEventLoop, QTimer
            from PySide6.QtWidgets import QApplication, QLabel, QListWidget, QMainWindow
            from secure_share import app

            application = QApplication([])
            window = app.MainWindow.__new__(app.MainWindow)
            QMainWindow.__init__(window)
            window.devices = QListWidget()
            window.setCentralWidget(window.devices)
            window.device_instruction = QLabel()
            window.status = QLabel()
            window.paths = []
            window.workflow_active = False
            window.selected_endpoint = None
            window._selection_pending = window._closing = False
            window.radio_peers = {}
            window.store = Mock()
            saved = {'device_id': 'saved', 'name': 'Saved', 'public_key': 'saved-key'}
            other = {'device_id': 'other', 'name': 'Other', 'public_key': 'other-key'}
            peers = {}
            window.store.peers.side_effect = lambda: [p for p in peers.values() if not p.get('blocked')]
            window.store.peer.side_effect = lambda device_id: peers.get(device_id)
            window.show()

            def make_menu(parent):
                menu = Mock()
                rename_action, revoke_action = object(), object()
                menu.addAction.side_effect = [rename_action, revoke_action]

                def exec_menu(position):
                    loop = QEventLoop()

                    def refresh():
                        try:
                            window.lan_peers.clear()
                            if scenario == 'disappeared':
                                peers.pop('saved')
                            elif scenario == 'offline':
                                peers['saved'] = {**saved, 'name': 'Updated name'}
                            window.refresh_nearby_devices()
                        finally:
                            loop.quit()

                    QTimer.singleShot(0, refresh)
                    loop.exec()
                    return {'dismissed': None, 'disappeared': revoke_action}.get(scenario, rename_action)

                menu.exec.side_effect = exec_menu
                return menu

            def rename_dialog(*args, **kwargs):
                if scenario == 'blocked':
                    peers['saved'] = {**saved, 'blocked': True}
                    window.refresh_nearby_devices()
                return 'New alias', True

            with (
                patch.object(app, 'QMenu', side_effect=make_menu),
                patch.object(app.QInputDialog, 'getText', side_effect=rename_dialog) as rename,
                patch.object(app.QMessageBox, 'question') as revoke,
            ):
                for scenario in ('offline', 'dismissed', 'disappeared', 'blocked'):
                    window.store.reset_mock()
                    rename.reset_mock()
                    peers.update(saved=saved, other=other)
                    window.lan_peers = {'saved': SimpleNamespace(display_name='Saved')}
                    window.refresh_nearby_devices()
                    window.devices.doItemsLayout()
                    assert window.devices.item(0).data(app.DEVICE_ID_ROLE) == 'saved'
                    window.show_device_menu(window.devices.visualItemRect(window.devices.item(0)).center())
                    assert window.devices.item(0).data(app.DEVICE_ID_ROLE) == 'other', scenario
                    if scenario == 'offline':
                        assert rename.call_args.kwargs['text'] == 'Updated name'
                        window.store.rename_peer.assert_called_once_with('saved', 'New alias')
                    else:
                        window.store.rename_peer.assert_not_called()
                        if scenario != 'blocked':
                            rename.assert_not_called()
                    window.store.revoke_trust.assert_not_called()
                revoke.assert_not_called()
        """)
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_saved_devices_are_present_before_first_paint(self):
        script = textwrap.dedent("""
            from types import SimpleNamespace
            from unittest.mock import Mock, patch
            from PySide6.QtWidgets import QApplication
            from secure_share import app

            application = QApplication([])
            identity = SimpleNamespace(device_id='local', display_name='Local', fallback_storage=False)
            store = Mock()
            store.peers.return_value = [
                {'device_id': 'saved', 'name': 'Laptop', 'alias': None},
            ]
            with (
                patch.object(app, 'load_or_create_identity', return_value=identity),
                patch.object(app, 'LocalStore', return_value=store),
                patch.object(app, 'NetworkManager'),
                patch.object(app.MainWindow, '_start_discovery'),
                patch.object(app.MainWindow, '_load_radio'),
            ):
                window = app.MainWindow()
                assert window.devices.count() == 1
                item = window.devices.item(0)
                assert item.data(app.DEVICE_ID_ROLE) == 'saved'
                assert item.data(app.DEVICE_ONLINE_ROLE) is False
                window._discovery_start_thread.join()
                if hasattr(window, '_radio_load_thread'):
                    window._radio_load_thread.join()
                window._verification_pool.shutdown()
                window._selection_pool.shutdown()
        """)
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_pickers_and_mixed_inputs_share_the_transfer_selection(self):
        script = textwrap.dedent("""
            import tempfile
            import threading
            import time
            from concurrent.futures import ThreadPoolExecutor
            from pathlib import Path
            from types import SimpleNamespace
            from unittest.mock import patch
            from PySide6.QtCore import QMimeData, QPoint, QPointF, QTimer, QUrl, Qt
            from PySide6.QtGui import QDragEnterEvent, QDropEvent
            from PySide6.QtTest import QTest
            from PySide6.QtWidgets import QApplication, QMainWindow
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
            window.selected_endpoint = None
            window.discovery = SimpleNamespace(transitioning=False, info=SimpleNamespace(addresses=[b'local']))
            window._discovery_start_failed = window._network_problem = window._waiting_warned = False
            window._active_warnings = {}
            window._dismissed_warnings = set()
            window._radio_scan_failed = False
            window._last_ethernet_state = None
            window.radio_ready = True
            window.refresh_in_progress = False
            window.refresh_nearby_devices = lambda: None
            window.bridge = app.UiBridge()
            window.refresh_animation_timer = QTimer(window)
            window._build_ui()
            window._connect_signals()
            window.resize(420, 580)
            window.show()
            application.processEvents()
            assert window.receive_file_label.text() == 'No active transfers'
            assert window.downloads_button.isVisible()
            assert window.receive_file_label.geometry().center().y() == window.downloads_button.geometry().center().y()
            assert window.receive_summary_label.text() == '↑ Sent 0 B'
            assert window.receive_rate_label.text() == '↓ Received 0 B'
            with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory, ThreadPoolExecutor(1) as pool:
                window._selection_pool = pool
                parent = Path(directory)
                loose = parent / 'loose.txt'
                loose.write_bytes(b'extra')
                tree = parent / 'Folder'
                tree.mkdir()
                (tree / 'example.txt').write_bytes(b'stuff')
                extra = [parent / ('extra-%d.txt' % i) for i in range(5)]
                for file in extra:
                    file.write_bytes(b'extra')
                other_tree = parent / 'Other folder'
                other_tree.mkdir()
                (other_tree / 'example.txt').write_bytes(b'other')

                def check_selection(expected):
                    deadline = time.monotonic() + 4
                    while window._selection_pending and time.monotonic() < deadline:
                        application.processEvents()
                        time.sleep(0.005)
                    assert not window._selection_pending
                    assert set(window.paths) == set(expected), (window.paths, window.selection_error.text())
                    assert window.file_list.count() == len(expected)

                drop_area = window.file_list
                folder_button = window.add_folder_button
                files_button = window.add_files_button
                assert folder_button.toolTip() == folder_button.accessibleName() == 'Add folder'
                assert not folder_button.text() and not folder_button.icon().isNull()
                assert files_button.isVisible() and folder_button.isVisible()
                assert window.selection_summary.text() == '0 items · 0 B'
                assert not window.clear_selection_button.isEnabled()
                with (
                    patch.object(Path, 'home', return_value=parent),
                    patch.object(app.QFileDialog, 'getOpenFileNames', side_effect=[
                            ([str(file) for file in extra], ''), ([], ''), ([], ''), ([], ''), ([], ''), ([], ''),
                    ]) as open_files,
                    patch.object(app.QFileDialog, 'getExistingDirectory', side_effect=[
                        str(tree), str(other_tree), '',
                    ]) as open_folder,
                ):
                    QTest.mouseClick(drop_area.viewport(), Qt.LeftButton)
                    check_selection(extra)
                    open_files.assert_called_once_with(window, 'Add files', str(parent))
                    assert not open_folder.called
                    for key in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
                        QTest.keyClick(drop_area, key)
                    QTest.mouseClick(drop_area, Qt.LeftButton, pos=QPoint(15, 15))
                    QTest.mouseClick(files_button, Qt.LeftButton)
                    assert open_files.call_count == 6
                    check_selection(extra)
                    assert window.selection_summary.text() == '5 items · 25 B'
                    assert window.clear_selection_button.isEnabled()

                    files_button.setFocus()
                    QTest.keyClick(files_button, Qt.Key_Tab)
                    assert folder_button.hasFocus()
                    QTest.keyClick(folder_button, Qt.Key_Space)
                    open_folder.assert_called_once_with(window, 'Add folder', str(parent))
                    QTest.mouseClick(folder_button, Qt.LeftButton)
                    QTest.mouseClick(folder_button, Qt.LeftButton)
                    check_selection([*extra, tree, other_tree])
                    assert open_folder.call_count == 3 and open_files.call_count == 6
                    assert window.selection_summary.text() == '7 items · 35 B'
                    assert files_button.isVisible() and folder_button.isVisible()

                    scroll_bar = drop_area.verticalScrollBar()
                    assert not scroll_bar.isVisible()
                    assert scroll_bar.maximum() > 0
                    assert folder_button.parentWidget() is not drop_area

                    window.workflow_active = True
                    window.set_busy(True)
                    assert not drop_area.isEnabled() and not folder_button.isEnabled()
                    assert not files_button.isEnabled() and not window.clear_selection_button.isEnabled()
                    QTest.mouseClick(folder_button, Qt.LeftButton)
                    QTest.keyClick(drop_area, Qt.Key_Return)
                    window.pick_files()
                    window.pick_folder()
                    assert open_folder.call_count == 3 and open_files.call_count == 6
                    window.workflow_active = False
                    window.set_busy(False)
                clipboard = QMimeData()
                clipboard.setUrls([QUrl.fromLocalFile(str(path)) for path in (tree, loose)]
                                  + [QUrl('https://example.invalid/item')])
                application.clipboard().setMimeData(clipboard)
                drop_area.setFocus()
                QTest.keyClick(drop_area, Qt.Key_V, Qt.ControlModifier)
                application.clipboard().clear()
                check_selection([*extra, tree, other_tree, loose])
                dropped = parent / 'dropped.txt'
                dropped.write_bytes(b'dropped')
                dropped_tree = parent / 'Dropped folder'
                dropped_tree.mkdir()
                (dropped_tree / 'example.txt').write_bytes(b'stuff')
                mime = QMimeData()
                mime.setUrls([QUrl.fromLocalFile(str(path)) for path in (tree, dropped, dropped_tree)])
                for target in (drop_area.viewport(), drop_area):
                    pos = QPoint(15, 15)
                    enter = QDragEnterEvent(pos, Qt.CopyAction, mime, Qt.LeftButton, Qt.NoModifier)
                    drop = QDropEvent(QPointF(pos), Qt.CopyAction, mime, Qt.LeftButton, Qt.NoModifier)
                    application.sendEvent(target, enter)
                    application.sendEvent(target, drop)
                    assert enter.isAccepted() and drop.isAccepted()
                    check_selection([*extra, tree, other_tree, loose, dropped, dropped_tree])
                folder = next(selection for selection in window._selections if selection.path == dropped_tree)
                assert folder.file_count == 1 and folder.size == len(b'stuff')
                window.remove_path(str(dropped))
                check_selection([*extra, tree, other_tree, loose, dropped_tree])
                assert window.selection_summary.text() == '9 items · 45 B'
                QTest.mouseClick(window.clear_selection_button, Qt.LeftButton)
                check_selection([])
                assert window.selection_summary.text() == '0 items · 0 B'
                assert not window.clear_selection_button.isEnabled()
                window.add_paths([*extra, tree, other_tree, loose, dropped, dropped_tree])
                check_selection([*extra, tree, other_tree, loose, dropped, dropped_tree])
                window.workflow_active = True
                window._send_transfer_id = 'send'
                window.selected_endpoint = {'name': 'Nearby'}
                window.set_busy(True)
                window.update_transfer_activity(app.TransferActivity('send', 'send', app.TransferPhase.STREAM))
                window.update_progress(SimpleNamespace(
                    direction='send', transfer_id='send', percent=40, bytes_transferred=2, total_bytes=5,
                    bytes_per_second=5, eta_seconds=1, total_files=1))
                window.radio_status.setText('Wi-Fi Direct unavailable')
                window._refresh_application_status()
                application.processEvents()
                assert window.receive_file_label.text() == '10 items'
                assert window.progress.isVisible() and window.final_state_label.text() == 'Transferring…'
                assert window.receive_file_label.y() < window.progress.y() < window.final_state_label.y()
                assert window.receive_summary_label.y() < window.final_state_label.y()
                assert window.application_status.isVisible()
                assert window.application_status.accessibleName() == 'Ready'
                assert window.application_status.geometry().bottom() < window.receive_details.geometry().top()
                assert window.cancel_button.isVisible() and not window.downloads_button.isVisible()
                status_y = window.final_state_label.y()
                window.update_progress(SimpleNamespace(
                    direction='send', transfer_id='send', percent=80, bytes_transferred=4, total_bytes=5,
                    bytes_per_second=0, eta_seconds=None, total_files=1))
                application.processEvents()
                assert window.final_state_label.y() == status_y
                window._show_final_transfer(
                    direction='receive', state='Completed', peer_name='Nearby', files=('Folder',),
                    total_bytes=5, transferred_bytes=5, elapsed_seconds=2, stream_seconds=1,
                    method='LAN', destination=directory, file_count=1)
                application.processEvents()
                assert window.open_folder_button.isVisible() and not window.cancel_button.isVisible()
                assert not window.progress.isVisible()
                assert window.receive_file_label.geometry().center().y() == window.dismiss_button.geometry().center().y()
                assert window.final_state_label.geometry().center().y() == window.open_folder_button.geometry().center().y()
                assert 'Completed' in window.final_state_label.text()
                with patch.object(app.QDesktopServices, 'openUrl') as open_url:
                    QTest.mouseClick(window.open_folder_button, Qt.LeftButton)
                    open_url.assert_called_once_with(QUrl.fromLocalFile(directory))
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
