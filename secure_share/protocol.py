from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from pathlib import Path
from typing import Iterable

MAX_CONTROL = 1024 * 1024
CHUNK_SIZE = 64 * 1024
FOLDER_CAPABILITY = "folder_manifest_v2"
MAX_TREE_ENTRIES = 4096
MAX_TREE_DEPTH = 32
MAX_TRANSFER_BYTES = 2**63 - 1
_WINDOWS_DEVICES = re.compile(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³]")
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
# DNS-SD service labels are limited to 15 bytes (RFC 6335).
SERVICE_TYPE = "_lss-share._tcp.local."


def pairing_code() -> str:
    return "".join(CODE_ALPHABET[b % len(CODE_ALPHABET)] for b in os.urandom(8))


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def send_control(sock, value: dict) -> None:
    payload = canonical(value)
    if len(payload) > MAX_CONTROL:
        raise ValueError("control message is too large")
    sock.sendall(b"J" + struct.pack("!I", len(payload)) + payload)


def send_chunk(sock, payload: bytes) -> None:
    sock.sendall(b"B" + struct.pack("!I", len(payload)) + payload)


def _read_exact(sock, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise ConnectionError("peer disconnected")
        data.extend(part)
    return bytes(data)


def recv_frame(sock) -> tuple[str, object]:
    kind = _read_exact(sock, 1)
    length = struct.unpack("!I", _read_exact(sock, 4))[0]
    if kind not in (b"J", b"B"):
        raise ValueError("unknown frame type")
    if length > MAX_CONTROL and kind == b"J":
        raise ValueError("control message is too large")
    if length > CHUNK_SIZE and kind == b"B":
        raise ValueError("file chunk is too large")
    payload = _read_exact(sock, length)
    return ("json", json.loads(payload)) if kind == b"J" else ("chunk", payload)


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_filename(value: str) -> str:
    name = Path(value).name
    name = re.sub(r"[\x00-\x1f<>:\"/\\|?*]", "_", name).strip(" .")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    if not name or name.upper().split(".")[0] in reserved:
        name = "received_file"
    return name[:240]


def unique_destination(folder: Path, filename: str) -> Path:
    return folder / unique_filename(filename, os.listdir(folder))


def unique_filename(filename: str, existing: Iterable[str]) -> str:
    target = Path(safe_filename(filename))
    stem, suffix = target.stem, target.suffix
    number = 1
    occupied = {name.upper().casefold() for name in existing}
    while (target.name.upper().casefold() in occupied
           or (target.name + ".part").upper().casefold() in occupied):
        target = Path(f"{stem} ({number}){suffix}")
        number += 1
    return target.name


def validate_path(value: object, *, nested: bool = True) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("invalid manifest path")
    parts = value.split("/")
    if (len(parts) > (MAX_TREE_DEPTH if nested else 1)
            or len(value.encode("utf-16-le")) > 1536):
        raise ValueError(f"manifest path is too long or is not a filename: {value!r}")
    for part in parts:
        if (not part or part in (".", "..") or part.endswith((" ", "."))
                or len(part.encode("utf-16-le")) > 480
                or re.search(r'[\x00-\x1f<>:"\\|?*]', part)
                or _WINDOWS_DEVICES.fullmatch(part.split(".")[0].rstrip(" ").upper())):
            raise ValueError(f"unsafe Windows manifest path: {value!r}")
    return value


def validate_manifest(files: object, *, nested: bool = False) -> list[dict]:
    if (not isinstance(files, list) or len(files) > (MAX_TREE_ENTRIES if nested else 100)
            or (not nested and not files)):
        raise ValueError("invalid number of files in the manifest")
    validated = []
    for item in files:
        if not isinstance(item, dict):
            raise ValueError("invalid file manifest")
        name, size, digest = item.get("name"), item.get("size"), item.get("sha256")
        validate_path(name, nested=nested)
        if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_TRANSFER_BYTES:
            raise ValueError("invalid file size")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid file hash")
        validated.append({"name": name, "size": size, "sha256": digest})
    if sum(item["size"] for item in validated) > MAX_TRANSFER_BYTES:
        raise ValueError("transfer exceeds the byte limit")
    return validated


def validate_tree(files: object, directories: object) -> tuple[list[dict], list[str]]:
    files = validate_manifest(files, nested=True)
    if (not isinstance(directories, list) or not directories
            or len(files) + len(directories) > MAX_TREE_ENTRIES):
        raise ValueError("invalid number of entries in the folder manifest")
    directories = [validate_path(name) for name in directories]
    directory_names = set(directories)
    paths = directories + [item["name"] for item in files]
    if len({name.upper().casefold() for name in paths}) != len(paths):
        raise ValueError("folder manifest has conflicting names")
    for name in paths:
        parent, separator, _leaf = name.rpartition("/")
        if separator and parent not in directory_names:
            raise ValueError(f"missing directory entry for {name!r}")
    return files, sorted(directories, key=lambda name: name.count("/"))
