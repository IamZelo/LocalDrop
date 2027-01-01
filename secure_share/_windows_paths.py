"""Handle-relative Windows filesystem operations for transfer paths."""

from __future__ import annotations

import ctypes
import msvcrt
import os
import stat
from contextlib import contextmanager
from ctypes import wintypes as win
from pathlib import Path


class _UnicodeString(ctypes.Structure):
    _fields_ = [("length", win.USHORT), ("capacity", win.USHORT), ("buffer", win.LPVOID)]


class _ObjectAttributes(ctypes.Structure):
    _fields_ = [
        ("length", win.ULONG), ("root", win.HANDLE), ("name", ctypes.POINTER(_UnicodeString)),
        ("flags", win.ULONG), ("security", win.LPVOID), ("quality_of_service", win.LPVOID),
    ]


class _IoStatus(ctypes.Structure):
    _fields_ = [("status_or_pointer", win.LPVOID), ("information", ctypes.c_size_t)]


class _DirectoryInfo(ctypes.Structure):
    _fields_ = [
        ("next_offset", win.DWORD), ("file_index", win.DWORD),
        ("creation_time", ctypes.c_int64), ("access_time", ctypes.c_int64),
        ("write_time", ctypes.c_int64), ("change_time", ctypes.c_int64),
        ("size", ctypes.c_int64), ("allocation_size", ctypes.c_int64),
        ("attributes", win.DWORD), ("name_length", win.DWORD), ("ea_size", win.DWORD),
        ("short_name_length", ctypes.c_byte), ("short_name", win.WCHAR * 12),
        ("file_id", ctypes.c_int64), ("name", win.WCHAR * 1),
    ]


class _RenameInfo(ctypes.Structure):
    _fields_ = [("flags", win.DWORD), ("root", win.HANDLE), ("name_length", win.DWORD),
                ("name", win.WCHAR * 1)]


_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll")
_create_root = _kernel.CreateFileW
_create_root.argtypes = (win.LPCWSTR, win.DWORD, win.DWORD, win.LPVOID, win.DWORD, win.DWORD, win.HANDLE)
_create_root.restype = win.HANDLE
_create_entry = _ntdll.NtCreateFile
_create_entry.argtypes = (
    ctypes.POINTER(win.HANDLE), win.ULONG, ctypes.POINTER(_ObjectAttributes), ctypes.POINTER(_IoStatus),
    win.LPVOID, win.ULONG, win.ULONG, win.ULONG, win.ULONG, win.LPVOID, win.ULONG,
)
_create_entry.restype = win.LONG
_win_error = _ntdll.RtlNtStatusToDosError
_win_error.argtypes = (win.LONG,)
_win_error.restype = win.ULONG
_get_info = _kernel.GetFileInformationByHandleEx
_get_info.argtypes = (win.HANDLE, ctypes.c_int, win.LPVOID, win.DWORD)
_get_info.restype = win.BOOL
_set_info = _ntdll.NtSetInformationFile
_set_info.argtypes = (win.HANDLE, ctypes.POINTER(_IoStatus), win.LPVOID, win.ULONG, ctypes.c_int)
_set_info.restype = win.LONG
_close = _kernel.CloseHandle
_close.argtypes = (win.HANDLE,)
_duplicate = _kernel.DuplicateHandle
_duplicate.argtypes = (win.HANDLE, win.HANDLE, win.HANDLE, ctypes.POINTER(win.HANDLE),
                       win.DWORD, win.BOOL, win.DWORD)
_duplicate.restype = win.BOOL
_current_process = _kernel.GetCurrentProcess
_current_process.restype = win.HANDLE
_final_path = _kernel.GetFinalPathNameByHandleW
_final_path.argtypes = (win.HANDLE, win.LPWSTR, win.DWORD, win.DWORD)
_final_path.restype = win.DWORD

_READ_DATA = 0x0001  # FILE_LIST_DIRECTORY for directory handles
_WRITE_DATA = 0x0002
_READ_ATTRIBUTES = 0x0080
_DELETE = 0x00010000
_SYNCHRONIZE = 0x00100000
_OPEN_REPARSE_POINT = 0x00200000
_SYNCHRONOUS_IO_NONALERT = 0x20
_DIRECTORY_FILE = 0x01
_NON_DIRECTORY_FILE = 0x40
_SHARE_READ = 1
_SHARE_WRITE = 2
_OPEN = 1
_CREATE = 2
_CASE_INSENSITIVE = 0x40
_DONT_REPARSE = 0x1000
_ATTRIBUTE_TAG_INFO = 9
_DIRECTORY_INFO = 10
_DIRECTORY_RESTART_INFO = 11
_FILE_RENAME_INFO = 10
_FILE_DISPOSITION_INFO = 13
_NO_MORE_FILES = 18
_INVALID_HANDLE = win.HANDLE(-1).value


def _raise_windows(error: int, path: Path) -> None:
    exc = ctypes.WinError(error)
    raise OSError(exc.errno, exc.strerror, str(path), error)


def _attributes(handle: int, path: Path) -> int:
    info = (win.DWORD * 2)()
    if not _get_info(handle, _ATTRIBUTE_TAG_INFO, info, ctypes.sizeof(info)):
        _raise_windows(ctypes.get_last_error(), path)
    if info[0] & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"Symbolic links, junctions and reparse points are unsupported: {path}")
    return info[0]


@contextmanager
def root(path: Path):
    handle = _create_root(str(path), _READ_DATA | _READ_ATTRIBUTES, _SHARE_READ | _SHARE_WRITE,
                          None, 3, _OPEN_REPARSE_POINT | 0x02000000, None)
    if handle == _INVALID_HANDLE:
        _raise_windows(ctypes.get_last_error(), path)
    try:
        _attributes(handle, path)
        yield handle
    finally:
        _close(handle)


@contextmanager
def entry(parent: int, path: Path, *, directory: bool = False, create: bool = False,
          output: bool = False, delete: bool = False):
    # Exactly one component is resolved relative to an already-open directory.
    encoded_name = path.name.encode("utf-16-le")
    buffer = ctypes.create_string_buffer(encoded_name)
    name = _UnicodeString(len(encoded_name), len(encoded_name), ctypes.addressof(buffer))
    attributes = _ObjectAttributes(ctypes.sizeof(_ObjectAttributes), parent, ctypes.pointer(name),
                                   _CASE_INSENSITIVE | _DONT_REPARSE, None, None)
    options = _OPEN_REPARSE_POINT | _SYNCHRONOUS_IO_NONALERT
    access = _SYNCHRONIZE | _READ_ATTRIBUTES | (_WRITE_DATA if output else _READ_DATA)
    if output or delete:
        access |= _DELETE
    if directory:
        options |= _DIRECTORY_FILE
    if output:
        options |= _NON_DIRECTORY_FILE
    share = _SHARE_READ | (_SHARE_WRITE if directory and not delete else 0)
    handle = win.HANDLE()
    status = _create_entry(ctypes.byref(handle), access, ctypes.byref(attributes),
                           ctypes.byref(_IoStatus()), None, 0, share, _CREATE if create else _OPEN,
                           options, None, 0)
    if status < 0:
        _raise_windows(_win_error(status), path)
    try:
        yield handle.value, bool(_attributes(handle.value, path) & stat.FILE_ATTRIBUTE_DIRECTORY)
    finally:
        _close(handle.value)


def names(handle: int, path: Path):
    buffer = ctypes.create_string_buffer(65536)
    information_class = _DIRECTORY_RESTART_INFO
    while _get_info(handle, information_class, buffer, len(buffer)):
        offset = 0
        while True:
            info = _DirectoryInfo.from_buffer(buffer, offset)
            name = ctypes.wstring_at(ctypes.addressof(info) + _DirectoryInfo.name.offset, info.name_length // 2)
            if name not in (".", ".."):
                yield name
            if not info.next_offset:
                break
            offset += info.next_offset
        information_class = _DIRECTORY_INFO
    error = ctypes.get_last_error()
    if error != _NO_MORE_FILES:
        _raise_windows(error, path)


def canonical_path(handle: int, path: Path) -> Path:
    length = _final_path(handle, None, 0, 0)
    if not length:
        _raise_windows(ctypes.get_last_error(), path)
    buffer = ctypes.create_unicode_buffer(length)
    written = _final_path(handle, buffer, length, 0)
    if not written:
        _raise_windows(ctypes.get_last_error(), path)
    if written >= length:
        raise ValueError(f"Source path changed: {path}")
    value = buffer.value
    if value.startswith("\\\\?\\UNC\\"):
        return Path("\\\\" + value[8:])
    return Path(value.removeprefix("\\\\?\\"))


def stream(handle: int, *, write: bool = False):
    duplicate = win.HANDLE()
    process = _current_process()
    if not _duplicate(process, handle, process, ctypes.byref(duplicate), 0, False, 2):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(duplicate.value, os.O_BINARY | (os.O_WRONLY if write else os.O_RDONLY))
    except OSError:
        _close(duplicate.value)
        raise
    return os.fdopen(fd, "wb" if write else "rb")


def rename(handle: int, destination: Path) -> None:
    encoded_name = destination.name.encode("utf-16-le")
    size = ctypes.sizeof(_RenameInfo) + len(encoded_name)
    buffer = ctypes.create_string_buffer(size)
    info = _RenameInfo.from_buffer(buffer)
    # A simple name and a null root rename within the open file's own parent.
    info.name_length = len(encoded_name)
    ctypes.memmove(ctypes.addressof(info) + _RenameInfo.name.offset, encoded_name, len(encoded_name))
    status = _set_info(handle, ctypes.byref(_IoStatus()), buffer, size, _FILE_RENAME_INFO)
    if status < 0:
        _raise_windows(_win_error(status), destination)


def delete(handle: int, path: Path) -> None:
    delete_on_close = ctypes.c_ubyte(1)
    status = _set_info(handle, ctypes.byref(_IoStatus()), ctypes.byref(delete_on_close), 1, _FILE_DISPOSITION_INFO)
    if status < 0:
        _raise_windows(_win_error(status), path)
