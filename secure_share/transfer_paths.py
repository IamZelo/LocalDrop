from __future__ import annotations

import errno
import os
import shutil
import stat
import sys
import uuid
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

from .protocol import MAX_TRANSFER_BYTES, MAX_TREE_ENTRIES, validate_path

if sys.platform == "win32":
    from . import _windows_paths as windows
else:
    windows = None


@contextmanager
def _posix_entry(path: Path, parent: int | None):
    try:
        fd = os.open(path.name if parent is not None else path,
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Symbolic links are unsupported: {path}") from exc
        raise
    try:
        yield fd, stat.S_ISDIR(os.fstat(fd).st_mode)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class Directory:
    path: Path
    handle: int

    def names(self) -> Iterator[str]:
        if windows:
            yield from windows.names(self.handle, self.path)
        else:
            with os.scandir(self.handle) as entries:
                for entry in entries:
                    yield entry.name

    def open_entry(self, name: str):
        path = self.path / name
        return windows.entry(self.handle, path) if windows else _posix_entry(path, self.handle)

    @contextmanager
    def child(self, name: str, *, create: bool = False, exclusive: bool = False):
        path = self.path / name
        with ExitStack() as handles:
            if not exclusive:
                opener = windows.entry(self.handle, path, directory=True) if windows else self.open_entry(name)
                try:
                    handle, is_directory = handles.enter_context(opener)
                except FileNotFoundError:
                    if not create:
                        raise
                else:
                    if not is_directory:
                        raise ValueError(f"Expected a directory: {path}")
                    yield Directory(path, handle)
                    return
            if windows:
                handle, _ = handles.enter_context(windows.entry(self.handle, path, directory=True, create=True))
            else:
                os.mkdir(name, dir_fd=self.handle)
                handle, _ = handles.enter_context(self.open_entry(name))
            yield Directory(path, handle)

    @contextmanager
    def descendant(self, parts: tuple[str, ...]):
        with ExitStack() as handles:
            directory = self
            for part in parts:
                directory = handles.enter_context(directory.child(part))
            yield directory

    def remove_empty_directory(self, name: str) -> None:
        if windows:
            path = self.path / name
            with windows.entry(self.handle, path, directory=True, delete=True) as (handle, _):
                windows.delete(handle, path)
        else:
            os.rmdir(name, dir_fd=self.handle)

    @contextmanager
    def partial_file(self, destination: str) -> Iterator[tuple[BinaryIO, Callable[[], None]]]:
        name = f".lss-{uuid.uuid4().hex}.part"
        path = self.path / name
        if windows:
            with windows.entry(self.handle, path, create=True, output=True) as (handle, _):
                complete = False
                try:
                    with windows.stream(handle, write=True) as output:
                        def publish() -> None:
                            nonlocal complete
                            output.flush()
                            windows.rename(handle, self.path / destination)
                            complete = True

                        yield output, publish
                finally:
                    if not complete:
                        windows.delete(handle, path)
        else:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=self.handle)
            try:
                with os.fdopen(fd, "wb") as output:
                    def publish() -> None:
                        output.flush()
                        os.link(name, destination, src_dir_fd=self.handle, dst_dir_fd=self.handle,
                                follow_symlinks=False)

                    yield output, publish
            finally:
                os.unlink(name, dir_fd=self.handle)


@contextmanager
def guarded_directory(path: Path, *, create: bool = False) -> Iterator[Directory]:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Expected an absolute directory path: {path}")
    with ExitStack() as handles:
        root = Path(path.anchor)
        if windows:
            handle = handles.enter_context(windows.root(root))
        else:
            handle, _ = handles.enter_context(_posix_entry(root, None))
        directory = Directory(root, handle)
        for name in path.parts[1:]:
            directory = handles.enter_context(directory.child(name, create=create))
        yield directory


def validate_receive_destination(path: Path, required_bytes: int, *, create: bool = False) -> None:
    """Check the same guarded directory and temporary-file access used by the receiver."""
    with guarded_directory(path, create=create) as destination:
        if required_bytes > shutil.disk_usage(destination.path).free:
            raise ValueError("There is not enough free space in this folder.")
        # Leaving the context without publishing removes the probe file.
        with destination.partial_file(".lss-write-check"):
            pass


@contextmanager
def _input_stream(handle: int):
    if windows:
        with windows.stream(handle) as stream:
            yield stream
    else:
        with os.fdopen(os.dup(handle), "rb") as stream:
            yield stream


def _fingerprint(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


@dataclass(frozen=True)
class SourceFile:
    path: Path
    name: str
    size: int
    fingerprint: tuple[int, ...]

    @contextmanager
    def open(self):
        with ExitStack() as handles:
            try:
                parent = handles.enter_context(guarded_directory(self.path.parent))
                handle, is_directory = handles.enter_context(parent.open_entry(self.path.name))
                if is_directory:
                    raise ValueError(f"Source file changed: {self.path}")
                stream = handles.enter_context(_input_stream(handle))
                info = os.fstat(stream.fileno())
            except OSError as exc:
                raise ValueError(f"Cannot read source file {self.path}: {exc.strerror}") from exc
            if not stat.S_ISREG(info.st_mode) or _fingerprint(info) != self.fingerprint:
                raise ValueError(f"Source file changed: {self.path}")
            yield stream
            if _fingerprint(os.fstat(stream.fileno())) != self.fingerprint:
                raise ValueError(f"Source file changed: {self.path}")


@dataclass(frozen=True)
class Selection:
    path: Path
    is_directory: bool
    file_count: int
    size: int


def scan_sources(paths: list[Path], check_cancelled: Callable[[], None]) -> tuple[list[Selection], list[SourceFile], list[str]]:
    """Normalize overlapping roots and scan every entry without traversing links."""
    roots: dict[tuple[str, ...], Path] = {}
    for path in paths:
        check_cancelled()
        path = path.absolute()
        if not path.name or ".." in path.parts:
            raise ValueError(f"Select a file or folder below the drive root: {path}")
        if windows:
            # Normalize short names and case on the opened object, without resolving links.
            try:
                with guarded_directory(path.parent) as parent, parent.open_entry(path.name) as (handle, _):
                    path = windows.canonical_path(handle, path)
            except OSError as exc:
                raise ValueError(f"Cannot scan {exc.filename or path}: {exc.strerror}") from exc
        key = tuple(os.path.normcase(part) for part in path.parts)
        roots.setdefault(key, path)
    selections = []
    files: list[SourceFile] = []
    directories: list[str] = []
    entries = 0
    total_bytes = 0

    def visit(parent: Directory, leaf: str, name: str) -> bool:
        nonlocal entries, total_bytes
        check_cancelled()
        entries += 1
        if entries > MAX_TREE_ENTRIES:
            raise ValueError(f"A selection may contain at most {MAX_TREE_ENTRIES} files and folders")
        validate_path(name)
        path = parent.path / leaf
        with parent.open_entry(leaf) as (handle, is_directory):
            if is_directory:
                directories.append(name)
                directory = Directory(path, handle)
                for child in directory.names():
                    visit(directory, child, f"{name}/{child}")
                return True
            with _input_stream(handle) as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"Not a regular file: {path}")
                total_bytes += info.st_size
                if total_bytes > MAX_TRANSFER_BYTES:
                    raise ValueError("Selection exceeds the transfer byte limit")
                files.append(SourceFile(path, name, info.st_size, _fingerprint(info)))
            return False

    for key, path in roots.items():
        if any(key[:length] in roots for length in range(1, len(key))):
            continue
        start_count, start_bytes = len(files), total_bytes
        try:
            with guarded_directory(path.parent) as parent:
                directory = visit(parent, path.name, path.name)
        except OSError as exc:
            raise ValueError(f"Cannot scan {exc.filename or path}: {exc.strerror}") from exc
        selections.append(Selection(path, directory, len(files) - start_count, total_bytes - start_bytes))
    return selections, files, directories
