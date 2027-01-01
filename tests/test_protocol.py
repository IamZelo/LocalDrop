import io
import socket
import tempfile
import unittest
from pathlib import Path

from secure_share.protocol import CODE_ALPHABET, hash_file, pairing_code, recv_frame, safe_filename, send_chunk, send_control, unique_destination, validate_manifest
from secure_share.protocol import MAX_TREE_ENTRIES, validate_tree


class ProtocolTests(unittest.TestCase):
    def test_pairing_code_is_unambiguous(self):
        code = pairing_code()
        self.assertEqual(len(code), 8)
        self.assertTrue(set(code) <= set(CODE_ALPHABET))

    def test_safe_filename_blocks_traversal_and_reserved_names(self):
        self.assertEqual(safe_filename("../../hello.txt"), "hello.txt")
        self.assertEqual(safe_filename("CON"), "received_file")
        self.assertNotIn(":", safe_filename("bad:name.txt"))

    def test_framing_round_trip(self):
        left, right = socket.socketpair()
        try:
            send_control(left, {"type": "hello", "n": 1})
            self.assertEqual(recv_frame(right), ("json", {"n": 1, "type": "hello"}))
            send_chunk(left, b"abc")
            self.assertEqual(recv_frame(right), ("chunk", b"abc"))
        finally:
            left.close()
            right.close()

    def test_hash_and_unique_destination(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "source"
            source.write_bytes(b"abc")
            self.assertEqual(hash_file(source), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            self.assertEqual(unique_destination(root, "file.txt").name, "file.txt")
            (root / "file.txt").write_text("x")
            self.assertEqual(unique_destination(root, "file.txt").name, "file (1).txt")

    def test_manifest_validation(self):
        good = [{"name": "a.txt", "size": 3, "sha256": "a" * 64}]
        self.assertEqual(validate_manifest(good), good)
        for bad in ([], [{"name": "a", "size": -1, "sha256": "a" * 64}], [{"name": "a", "size": 1, "sha256": "no"}]):
            with self.assertRaises(ValueError):
                validate_manifest(bad)

    def test_folder_manifest_rejects_malicious_windows_and_relative_paths(self):
        for name in ("/absolute", "../escape", "tree/../escape", "tree/./file", "tree//file",
                     "C:/file", "C:file", "//server/share", r"\server\share", r"\?\C:\file",
                     "tree/evil:stream", "tree/AUX.txt", "tree/CON .txt", "tree/COM¹",
                     "tree/NUL", "tree/end.", "tree/end ", "tree/a\x00b", "tree/<html>",
                     "tree/" + "x" * 241, "tree/" * 33 + "file"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_tree([{"name": name, "size": 0, "sha256": "a" * 64}], ["tree"])
        with self.assertRaises(ValueError):
            validate_manifest([{"name": "../escape", "size": 0, "sha256": "a" * 64}])

    def test_folder_manifest_rejects_conflicts_missing_parents_and_resource_excess(self):
        def manifest(*names):
            return [{"name": name, "size": 0, "sha256": "a" * 64} for name in names]

        for files, directories in (
            (manifest("Tree/A.txt", "Tree/a.txt"), ["Tree"]),
            (manifest("Tree/folder"), ["Tree", "Tree/Folder"]),
            (manifest("Tree/missing/file"), ["Tree"]),
            (manifest("tree/file"), ["Tree"]),
            ([], ["Tree", "TREE"]),
            ([], ["Tree"] * (MAX_TREE_ENTRIES + 1)),
        ):
            with self.subTest(files=files, count=len(directories)), self.assertRaises(ValueError):
                validate_tree(files, directories)
        files = manifest("Tree/first", "Tree/second")
        for file in files:
            file["size"] = 2**62
        with self.assertRaisesRegex(ValueError, "byte limit"):
            validate_tree(files, ["Tree"])


if __name__ == "__main__":
    unittest.main()
