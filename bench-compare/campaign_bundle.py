"""正式压测单元的独立流式归档。数据只来自调用方显式列出的普通文件。"""

from contextlib import contextmanager
import ctypes
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile
import zlib


META = "campaign/metadata.json"
INVENTORY = "campaign/files.jsonl"
SEAL = "campaign/seal.json"
FORMAT = "compio-postgres-unit-v1"
BUFFER = 1024 * 1024
BLOCK = tarfile.BLOCKSIZE
MAX_META = 8 * 1024 * 1024
RESERVED = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", re.I)


def _json(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")


def _payload(name):
    if not isinstance(name, str) or len(name) > 4095:
        raise ValueError("归档成员名称无效")
    parts = name.split("/")
    if (len(parts) < 2 or parts[0] not in ("run", "resources")
            or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", part)
                   or part.endswith(".") or RESERVED.fullmatch(part) for part in parts)):
        raise ValueError("归档成员不在允许的路径范围内")
    return tuple(part.lower() for part in parts)


def _check_order(previous, name):
    key = _payload(name)
    if previous is not None:
        prev = _payload(previous)
        if prev >= key or key[:len(prev)] == prev:
            raise ValueError("归档含重复、顺序错误或文件与目录冲突的成员")
        for a, b in zip(previous.split("/"), name.split("/")):
            if a.lower() != b.lower():
                break
            if a != b:
                raise ValueError("归档目录名称存在大小写冲突")


def _link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _identity(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns


def _source_stamp(st):
    return _identity(st), st.st_ctime_ns, st.st_nlink


@contextmanager
def _ordinary(path, *, source=False):
    path = Path(path)
    if source:
        for parent in path.absolute().parents:
            if _link(parent.lstat()):
                raise ValueError("归档输入路径经过链接或重解析点")
    before = path.lstat()
    if _link(before) or not stat.S_ISREG(before.st_mode) or (source and before.st_nlink != 1):
        raise ValueError("归档输入须为普通文件，数据源不能是链接")
    with path.open("rb") as handle:
        if _identity(os.fstat(handle.fileno())) != _identity(before):
            raise ValueError("归档输入在打开时已改变")
        yield handle
        if (_identity(os.fstat(handle.fileno())) != _identity(before)
                or _identity(path.lstat()) != _identity(before)):
            raise ValueError("归档输入在读取期间已改变")


class _HashReader:
    def __init__(self, handle):
        self.handle = handle
        self.hash = hashlib.sha256()

    def read(self, size=-1):
        data = self.handle.read(size)
        self.hash.update(data)
        return data


def _info(name, size):
    entry = tarfile.TarInfo(name)
    entry.mode = 0o644
    entry.size = size
    return entry


def _exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("归档在成员边界前截断")
    return data


def _zeros(stream, count):
    if _exact(stream, count) != bytes(count):
        raise ValueError("归档填充损坏")


def _header(stream):
    raw = _exact(stream, BLOCK)
    if raw == bytes(BLOCK):
        return None
    entry = tarfile.TarInfo.frombuf(raw, "ascii", "strict")
    name = entry.name
    if entry.type == tarfile.GNUTYPE_LONGNAME:
        if not 0 < entry.size <= 4096:
            raise ValueError("归档长路径字段过大")
        block = _exact(stream, entry.size + (-entry.size) % BLOCK)
        name = block[:entry.size-1].decode("ascii")
        tail = _exact(stream, BLOCK)
        raw += block + tail
        entry = tarfile.TarInfo.frombuf(tail, "ascii", "strict")
    if entry.type != tarfile.REGTYPE or entry.size < 0:
        raise ValueError("归档禁止链接、设备或其他特殊成员")
    if raw != _info(name, entry.size).tobuf(tarfile.GNU_FORMAT, "ascii", "strict"):
        raise ValueError("归档头与声明的规范格式不符")
    return name, entry.size


def _stream_data(stream, size, sink=None):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        data = _exact(stream, min(BUFFER, remaining))
        digest.update(data)
        if sink is not None:
            sink.write(data)
        remaining -= len(data)
    _zeros(stream, (-size) % BLOCK)
    return digest.hexdigest()


def _small(stream, header, wanted, maximum):
    if header is None or header[0] != wanted or header[1] > maximum:
        raise ValueError("归档元数据缺失、顺序错误或长度过大")
    body = _exact(stream, header[1])
    _zeros(stream, (-len(body)) % BLOCK)
    value = json.loads(body)
    if not isinstance(value, dict) or body != _json(value):
        raise ValueError("归档元数据格式不符")
    return value


def _digest_record(name, size, digest):
    return _json([name, size, digest])


def _seal(meta, inventory, count, size):
    return dict(format=FORMAT, metadata_sha256=hashlib.sha256(_json(meta)).hexdigest(),
                inventory_sha256=inventory.hexdigest(), file_count=count, uncompressed_size=size)


def _receipt(meta, seal, digest, size):
    return dict(metadata=meta, sha256=digest, size=size, inventory_sha256=seal["inventory_sha256"],
                file_count=seal["file_count"], uncompressed_size=seal["uncompressed_size"])


def _read_bundle(path, expected, destination=None):
    with _ordinary(path) as source:
        size = os.fstat(source.fileno()).st_size
        if expected is not None:
            if not re.fullmatch(r"[a-f0-9]{64}", expected) or hashlib.file_digest(source, "sha256").hexdigest() != expected:
                raise ValueError("压缩归档与预期 SHA-256 不符")
            source.seek(0)
        raw = _HashReader(source)
        with gzip.GzipFile(fileobj=raw, mode="rb") as stream:
            meta = _small(stream, _header(stream), META, MAX_META)
            inventory, count, total = hashlib.sha256(), 0, 0
            previous = None
            header = _header(stream)
            while header is not None and header[0] != INVENTORY:
                name, length = header
                _check_order(previous, name)
                if destination is None:
                    content = _stream_data(stream, length)
                else:
                    target = destination.joinpath(*name.split("/"))
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as out:
                        content = _stream_data(stream, length, out)
                inventory.update(_digest_record(name, length, content))
                previous = name
                count += 1
                total += length
                header = _header(stream)
            if not count or header is None or _stream_data(stream, header[1]) != inventory.hexdigest():
                raise ValueError("归档内容与逐文件清单不一致")
            seal = _seal(meta, inventory, count, total)
            if _json(_small(stream, _header(stream), SEAL, 2048)) != _json(seal) or _header(stream) is not None:
                raise ValueError("归档封存记录不一致")
            _zeros(stream, BLOCK)
            _zeros(stream, (-stream.tell()) % tarfile.RECORDSIZE)
            if stream.read(1):
                raise ValueError("归档结束标记后存在未登记内容")
        digest = raw.hash.hexdigest()
        if expected is not None and expected != digest:
            raise ValueError("归档在校验与读取之间发生变化")
        return _receipt(meta, seal, digest, size)


def verify(path, expected_sha256=None):
    """复核压缩流、完整清单、文件内容和元数据，传入交接收据的摘要可同时核对包身份。"""
    try:
        return _read_bundle(path, expected_sha256)
    except (gzip.BadGzipFile, EOFError, tarfile.TarError, UnicodeError, zlib.error) as exc:
        raise ValueError("归档格式、压缩校验或长度无效") from exc


def sync_directory(directory):
    """在 POSIX 文件系统上同步目录项，使先前发布的状态或归档具备持久性。"""
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _existing(target, meta, key):
    receipt = verify(target)
    if _json(receipt["metadata"]) != _json(meta) or receipt["inventory_sha256"] != key:
        raise FileExistsError("目标归档已存在且元数据或内容不同")
    return receipt


def pack(target, metadata, files):
    """按显式文件表原子封存；相同目标的重试必须通过已有包与当前源数据的核对。"""
    target = Path(target)
    body = _json(metadata)
    if not isinstance(metadata, dict) or len(body) > MAX_META or json.loads(body) != metadata:
        raise ValueError("单元元数据须为可复核的 JSON 对象")
    metadata = json.loads(body)
    items = sorted(((name, Path(path)) for name, path in files), key=lambda pair: _payload(pair[0]))
    if not items:
        raise ValueError("单元没有可封存的数据文件")
    previous = None
    stamps = {}
    for name, path in items:
        _check_order(previous, name)
        previous = name
        stamps[path] = _source_stamp(path.lstat())
    inventory = hashlib.sha256()

    def check_sources():
        if any(_source_stamp(path.lstat()) != stamp for path, stamp in stamps.items()):
            raise ValueError("单元源文件在归档期间已改变")

    if os.path.lexists(target):
        for name, path in items:
            with _ordinary(path, source=True) as src:
                inventory.update(_digest_record(name, os.fstat(src.fileno()).st_size, hashlib.file_digest(src, "sha256").hexdigest()))
        result = _existing(target, metadata, inventory.hexdigest())
        check_sources()
        return result

    def add(tar, name, length, stream):
        tar.addfile(_info(name, length), stream)
        tar.members.clear()

    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        staged = Path(temp) / "bundle.gz"
        total = 0
        with staged.open("xb") as file:
            with (gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0, compresslevel=3) as compressed,
                  tarfile.open(mode="w|", fileobj=compressed, format=tarfile.GNU_FORMAT) as tar,
                  tempfile.SpooledTemporaryFile(max_size=BUFFER, dir=temp) as manifest):
                add(tar, META, len(body), io.BytesIO(body))
                for name, path in items:
                    with _ordinary(path, source=True) as src:
                        length = os.fstat(src.fileno()).st_size
                        hashed = _HashReader(src)
                        add(tar, name, length, hashed)
                        record = _digest_record(name, length, hashed.hash.hexdigest())
                    total += length
                    manifest.write(record)
                    inventory.update(record)
                length = manifest.tell()
                manifest.seek(0)
                add(tar, INVENTORY, length, manifest)
                seal = _seal(metadata, inventory, len(items), total)
                footer = _json(seal)
                add(tar, SEAL, len(footer), io.BytesIO(footer))
            file.flush()
            os.fsync(file.fileno())
        with staged.open("rb") as saved:
            digest = hashlib.file_digest(saved, "sha256").hexdigest()
        check_sources()
        try:
            os.link(staged, target)
        except FileExistsError:
            return _existing(target, metadata, inventory.hexdigest())
        sync_directory(target.parent)
        return _receipt(metadata, seal, digest, staged.stat().st_size)


def publish_directory(source, target):
    """将已准备好的同文件系统目录原子发布到尚不存在的路径。"""
    if os.name == "nt":
        os.rename(source, target)
        return
    # POSIX rename 可覆盖已有空目录。使用系统提供的排他重命名，保持恢复入口不可覆盖。
    libc = ctypes.CDLL(None, use_errno=True)
    if hasattr(libc, "renameat2"):
        renameat2 = libc.renameat2
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
        result = renameat2(-100, os.fsencode(source), -100, os.fsencode(target), 1)
    elif sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        renamex_np = libc.renamex_np
        renamex_np.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        renamex_np.restype = ctypes.c_int
        result = renamex_np(os.fsencode(source), os.fsencode(target), 4)
    else:
        raise OSError(errno.ENOTSUP, "系统不支持原子排他目录恢复")
    if result:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def restore(path, destination, expected_sha256):
    """核对交接摘要后在全新目录恢复 run 与 resources，失败时只回收本次暂存内容。"""
    destination = Path(destination)
    if not isinstance(expected_sha256, str):
        raise ValueError("恢复须提供归档收据中的 SHA-256")
    if os.path.lexists(destination):
        raise FileExistsError("恢复目标已存在")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staged = Path(temp) / "restored"
        staged.mkdir()
        try:
            receipt = _read_bundle(path, expected_sha256, staged)
        except (gzip.BadGzipFile, EOFError, tarfile.TarError, UnicodeError, zlib.error) as exc:
            raise ValueError("归档格式、压缩校验或长度无效") from exc
        publish_directory(staged, destination)
        sync_directory(destination.parent)
    return receipt


class _Member(io.RawIOBase):
    """限制二进制读取的成员边界，使 CSV 可直接包装为 TextIOWrapper。"""

    def __init__(self, source, size):
        self.source = source
        self.remaining = size

    def readable(self):
        return True

    def readinto(self, buffer):
        size = min(len(buffer), self.remaining)
        if not size:
            return 0
        count = self.source.readinto(memoryview(buffer)[:size])
        if not count:
            raise ValueError("归档在成员数据中截断")
        self.remaining -= count
        return count


@contextmanager
def members(path, names, *, required=None):
    """单遍交付已核验归档中的指定成员。required 指定必需子集，默认所有成员均须存在。"""
    wanted = set(names)
    last = max(map(_payload, wanted), default=())
    needed = wanted.copy() if required is None else set(required)
    if not needed <= wanted:
        raise ValueError("必需成员应属于所请求的成员集合")
    with _ordinary(path) as source, gzip.GzipFile(fileobj=source, mode="rb") as stream:
        def entries():
            while wanted and (header := _header(stream)) is not None:
                current, size = header
                if current == INVENTORY or (current != META and _payload(current) > last):
                    break
                end = stream.tell() + size + (-size) % BLOCK
                if current in wanted:
                    wanted.remove(current)
                    needed.discard(current)
                    with io.BufferedReader(_Member(stream, size)) as contents:
                        yield current, contents
                    if not wanted:
                        return
                if stream.seek(end) != end:
                    raise ValueError("归档在成员边界前截断")
            if needed:
                raise KeyError("归档中缺少指定成员")

        items = entries()
        try:
            yield items
        finally:
            items.close()


@contextmanager
def member(path, name):
    """从调用方已核验且保持不可变的归档顺序读取一个数据文件。"""
    with members(path, [name]) as items:
        _, contents = next(items)
        yield contents
