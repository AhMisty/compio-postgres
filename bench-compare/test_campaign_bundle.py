"""压测单元归档的重试、交接完整性和排他恢复契约。"""

from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import campaign_bundle as bundle


class BundleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.a = self.root / "results.tgz"
        self.data = self.root / "source.csv"
        self.data.write_bytes(b"n,name\n1,client\n")
        self.empty = self.root / "empty"
        self.empty.touch()
        self.long_name = "run/raw-copy_in/segments-" + "x" * 104 + "/000017.csv"
        self.files = [(self.long_name, self.data), ("resources/result.csv", self.data), ("run/empty", self.empty)]
        self.meta = {"slot": 5, "context": {"mode": "native", "phase": "copy_in"}}

    def test_roundtrip_retry_and_independent_compressed_identity(self):
        first = bundle.pack(self.a, self.meta, self.files)
        expected = hashlib.sha256(self.a.read_bytes()).hexdigest()
        self.assertEqual((first["sha256"], first["size"], first["file_count"]), (expected, self.a.stat().st_size, 3))
        self.assertEqual(first["uncompressed_size"], self.data.stat().st_size * 2)
        self.assertEqual(bundle.pack(self.a, self.meta, reversed(self.files)), first)
        self.assertEqual(bundle.verify(self.a, expected), first)
        self.assertEqual(bundle.pack(self.root / "replica", self.meta, self.files), first)
        with bundle.member(self.a, "resources/result.csv") as file, io.TextIOWrapper(file, encoding="utf-8", newline="") as source:
            self.assertEqual(list(csv.DictReader(source)), [{"n": "1", "name": "client"}])
        with self.assertRaises(KeyError), bundle.member(self.a, "run/absent"):
            pass
        with bundle.members(self.a, [self.long_name, "resources/result.csv", "run/empty"]) as items:
            name, first_file = next(items)
            self.assertEqual((name, first_file.read(1)), ("resources/result.csv", b"n"))
            self.assertEqual({k: part.read() for k, part in items}, {self.long_name: self.data.read_bytes(), "run/empty": b""})
        with self.assertRaises(KeyError), bundle.members(self.a, ["run/empty", "run/absent"]) as items:
            list(items)
        names = ("resources/result.csv", "resources/absent")
        with patch.object(bundle, "_header", wraps=bundle._header) as headers:
            with bundle.members(self.a, names, required=names[:1]) as items:
                self.assertEqual({k: f.read() for k, f in items}, {names[0]: self.data.read_bytes()})
            self.assertEqual(headers.call_count, 3)
        out = self.root / "restored"
        self.assertEqual(bundle.restore(self.a, out, expected), first)
        self.assertEqual((out / self.long_name).read_bytes(), self.data.read_bytes())
        self.assertEqual({p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()},
                         {n for n, _ in self.files})

    def test_conflicting_retry_or_existing_destination_preserves_original(self):
        first = bundle.pack(self.a, self.meta, self.files)
        original = self.a.read_bytes()
        with self.assertRaises(FileExistsError):
            bundle.pack(self.a, self.meta | {"slot": 6}, self.files)
        self.data.write_bytes(b"modified")
        with self.assertRaises(FileExistsError):
            bundle.pack(self.a, self.meta, self.files)
        self.assertEqual(self.a.read_bytes(), original)
        dest = self.root / "existing"
        dest.mkdir()
        with self.assertRaises(FileExistsError):
            bundle.restore(self.a, dest, first["sha256"])
        (dest / "keep").write_bytes(b"safe")
        with self.assertRaises(FileExistsError):
            bundle.restore(self.a, dest, first["sha256"])
        self.assertEqual((dest / "keep").read_bytes(), b"safe")

    def test_parallel_pack_and_restore_have_one_publication(self):
        with ThreadPoolExecutor(2) as pool:
            producers = [pool.submit(bundle.pack, self.a, self.meta, self.files) for _ in range(2)]
            receipts = [p.result(timeout=8) for p in producers]
            self.assertEqual(receipts[0], receipts[1])
            dest = self.root / "restore"
            jobs = [pool.submit(bundle.restore, self.a, dest, receipts[0]["sha256"]) for _ in range(2)]
            errors = [j.exception(timeout=8) for j in jobs]
            self.assertEqual(sum(e is None for e in errors), 1)
            self.assertIsInstance(next(e for e in errors if e is not None), FileExistsError)
        self.assertEqual((dest / "resources/result.csv").read_bytes(), self.data.read_bytes())

    def test_faults_require_a_complete_payload_manifest_and_gzip_footer(self):
        receipt = bundle.pack(self.a, self.meta, self.files)
        compressed = self.a.read_bytes()
        plain = gzip.decompress(compressed)
        with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
            content = tar.getmember("resources/result.csv").offset_data
            inventory = tar.getmember(bundle.INVENTORY).offset_data
            seal = tar.getmember(bundle.SEAL).offset
        for data in (compressed[:-1], gzip.compress(plain[:seal]), gzip.compress(plain[:-512]),
                     gzip.compress(plain[:content] + b"X" + plain[content+1:]),
                     gzip.compress(plain[:inventory] + b"X" + plain[inventory+1:]),
                     gzip.compress(plain+b"more")):
            with self.subTest(size=len(data)):
                bad = self.root / "bad"
                bad.write_bytes(data)
                with self.assertRaises(ValueError):
                    bundle.verify(bad)
                dest = self.root / "missing"
                with self.assertRaises(ValueError):
                    bundle.restore(bad, dest, hashlib.sha256(data).hexdigest())
                self.assertFalse(dest.exists())
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            bundle.restore(self.a, self.root / "wrong-receipt", "0"*64)
        self.assertEqual(bundle.verify(self.a), receipt)

    def test_names_and_special_members_are_refused(self):
        for names in (["run/../outside"], ["secrets/data"], ["resources/COn.txt"], ["run/alt:name"],
                      ["run/name."], ["run/case", "run/Case"], ["run/a", "run/a/data"],
                      ["run/sub/a", "run/Sub/b"], ["resources/a", "resources/a"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                bundle.pack(self.a, self.meta, [(name, self.data) for name in names])
        self.assertFalse(self.a.exists())
        bundle.pack(self.a, self.meta, self.files)
        plain = gzip.decompress(self.a.read_bytes())
        with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
            info = tar.getmember("resources/result.csv")
        for name, kind in (("../outside", tarfile.REGTYPE), ("resources/link", tarfile.SYMTYPE),
                           ("resources/hard", tarfile.LNKTYPE), ("resources/fifo", tarfile.FIFOTYPE)):
            fake = bundle._info(name, info.size)
            fake.type = kind
            replaced = fake.tobuf(tarfile.GNU_FORMAT)
            bad = self.root / "bad"
            bad.write_bytes(gzip.compress(plain[:info.offset] + replaced + plain[info.offset+len(replaced):]))
            out = self.root / "out"
            with self.subTest(name=name, kind=kind), self.assertRaises(ValueError):
                bundle.restore(bad, out, hashlib.sha256(bad.read_bytes()).hexdigest())
            self.assertFalse(out.exists())

    def test_source_hard_links_and_symbolic_links_are_refused(self):
        hard = self.root / "hard"
        os.link(self.data, hard)
        with self.assertRaises(ValueError):
            bundle.pack(self.a, self.meta, [("run/data", hard)])
        self.assertFalse(self.a.exists())
        sibling = self.root / "alias"
        try:
            sibling.symlink_to(self.empty)
        except OSError:
            self.skipTest("当前环境不支持无特权符号链接")
        with self.assertRaises(ValueError):
            bundle.pack(self.a, self.meta, [("resources/data", sibling)])
        self.assertFalse(self.a.exists())

    def test_source_change_after_its_read_prevents_publication(self):
        seal = bundle._seal

        def modify_source(*args):
            self.data.write_bytes(b"new generation of an already packed result")
            return seal(*args)

        with patch.object(bundle, "_seal", side_effect=modify_source), self.assertRaisesRegex(ValueError, "已改变"):
            bundle.pack(self.a, self.meta, self.files)
        self.assertFalse(self.a.exists())


if __name__ == "__main__":
    unittest.main()
