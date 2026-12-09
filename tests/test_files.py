"""File-object tests (Session.open) against a real server. See test_async.py for the SMB_* variables."""
import hashlib
import io
import os
import random
import shutil
import uuid

import pytest

import libsmb2
from libsmb2 import Session

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")
PASSWORD = os.environ.get("SMB_PASSWORD", "")


@pytest.fixture
def smb():
    if not SERVER:
        pytest.skip("set SMB_SERVER, SMB_SHARE, SMB_USER and SMB_PASSWORD to run the live tests")
    with Session() as s:
        try:
            s.connect(SERVER, SHARE, USER, PASSWORD, timeout=10)
        except OSError as e:
            pytest.skip(f"no SMB server available: {e}")
        yield s


@pytest.fixture
def name(smb):
    n = f"f_{uuid.uuid4().hex}.bin"
    yield n
    try:
        smb.unlink(n)
    except OSError:
        pass


def test_large_roundtrip_is_pipelined_and_exact(smb, name):
    rnd = random.Random(1)
    n = 5 * 1024 * 1024 + 4321
    blob = rnd.getrandbits(8 * n).to_bytes(n, "little")   # Random.randbytes needs Python 3.9
    with smb.open(name, "wb") as f:
        assert f.write(blob) == len(blob)
    with smb.open(name, "rb") as f:
        assert hashlib.sha256(f.read()).digest() == hashlib.sha256(blob).digest()
    assert smb.pending_count() == 0


def test_seek_read_readinto(smb, name):
    blob = bytes(range(256)) * 1000
    with smb.open(name, "wb") as f:
        f.write(blob)
    with smb.open(name, "rb") as f:
        assert f.seek(1000) == 1000 and f.read(10) == blob[1000:1010]
        assert f.seek(-5, io.SEEK_END) == len(blob) - 5 and f.read() == blob[-5:]
        assert f.read(1) == b"" and f.tell() == len(blob)
        f.seek(0)
        buf = bytearray(70000)
        assert f.readinto(buf) == 70000 and bytes(buf) == blob[:70000]
    with smb.open(name, "rb", buffering=0) as raw:
        assert raw.readall() == blob
        assert smb.query_info(raw.file_id, libsmb2.constants.FILE_STANDARD_INFORMATION)["end_of_file"] == len(blob)


def test_text_append_and_update_modes(smb, name):
    with smb.open(name, "w", encoding="utf-8") as f:
        f.write("héllo\nworld\n")
    with smb.open(name, "a", encoding="utf-8") as f:
        f.write("more\n")
    with smb.open(name, "r", encoding="utf-8") as f:
        assert f.readlines() == ["héllo\n", "world\n", "more\n"]
    with smb.open(name, "r+b") as f:
        f.write(b"J")
        f.flush()
        f.seek(0)
        assert f.read(2) == b"J\xc3"
    with smb.open(name, "r+b") as f:
        assert f.truncate(4) == 4
    with smb.open(name, "rb") as f:
        assert len(f.read()) == 4


def test_exclusive_create_and_missing_file(smb, name):
    with smb.open(name, "xb") as f:
        f.write(b"x")
    with pytest.raises(FileExistsError):
        smb.open(name, "xb")
    with pytest.raises(FileNotFoundError):
        smb.open("missing_" + uuid.uuid4().hex, "rb")


def test_copyfileobj_remote_to_remote(smb, name):
    other = name + ".copy"
    data = os.urandom(2 * 1024 * 1024 + 17)
    try:
        with smb.open(name, "wb") as f:
            f.write(data)
        with smb.open(name, "rb") as src, smb.open(other, "wb") as dst:
            shutil.copyfileobj(src, dst)
        with smb.open(other, "rb") as f:
            assert f.read() == data
    finally:
        try:
            smb.unlink(other)
        except OSError:
            pass


def test_mode_validation_and_permissions(smb, name):
    for bad in ("rw", "z", "rbt", "rr", ""):
        with pytest.raises(ValueError):
            smb.open(name, bad)
    with pytest.raises(ValueError):
        smb.open(name, "w", buffering=0)                      # unbuffered text
    with smb.open(name, "wb") as f:
        f.write(b"x")
    with smb.open(name, "rb") as f:
        with pytest.raises(io.UnsupportedOperation):
            f.write(b"y")
