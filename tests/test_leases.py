"""Oplock levels, lease states and the lease_state option of create().

The offline tests need no server. The live tests need a real Samba/Windows server:
    SMB_SERVER=<host> SMB_SHARE=<share> SMB_USER=<user> SMB_PASSWORD=<password> pytest tests/test_leases.py
and skip when the server grants no lease.
"""
import os
import uuid

import pytest

from libsmb2 import (CreateResult, LeaseState, OplockLevel, Session, SMBError, constants as C,
                     createctx as X, leases as L, new_lease_key)

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")
PASSWORD = os.environ.get("SMB_PASSWORD", "")
KEY = bytes(range(16))


# ----------------------------------------------------------------------------- offline
def test_enums_match_the_numeric_constants():
    assert OplockLevel.NONE == C.OPLOCK_NONE == 0 and OplockLevel.II == 1
    assert OplockLevel.EXCLUSIVE == 8 and OplockLevel.BATCH == 9 and OplockLevel.LEASE == 0xFF
    assert LeaseState.READ == C.LEASE_READ_CACHING and LeaseState.HANDLE == C.LEASE_HANDLE_CACHING
    assert LeaseState.WRITE == C.LEASE_WRITE_CACHING and LeaseState.NONE == 0


def test_lease_letters_roundtrip():
    assert (LeaseState.READ | LeaseState.WRITE | LeaseState.HANDLE).letters == "RWH"
    assert (LeaseState.READ | LeaseState.HANDLE).letters == "RH"
    assert LeaseState.NONE.letters == ""
    assert LeaseState.from_letters("rh") == LeaseState.READ | LeaseState.HANDLE
    for v in range(8):
        assert LeaseState.from_letters(LeaseState(v).letters) == v
    with pytest.raises(ValueError):
        LeaseState.from_letters("RX")


def test_new_lease_key_is_16_random_bytes():
    a, b = new_lease_key(), new_lease_key()
    assert len(a) == 16 and a != b


@pytest.mark.parametrize("version,size", [(1, 32), (2, 52)])
def test_add_lease_encodes_requested_version(version, size):
    buf, key = L.add_lease(None, KEY, LeaseState.READ | LeaseState.HANDLE, version)
    assert key == KEY
    (name, data), = X.parse_contexts(buf)
    assert name == X.LEASE and len(data) == size
    lease = X.decode_lease(data)
    assert lease.key == KEY and lease.state == 3 and lease.version == version


def test_add_lease_generates_a_key_when_none_given():
    buf, key = L.add_lease(None, None, 1, 2)
    assert len(key) == 16
    assert X.decode_lease(X.find_context(X.parse_contexts(buf), X.LEASE)).key == key


def test_add_lease_keeps_other_contexts_from_bytes_and_builder():
    other = X.ContextBuilder().maximal_access().query_on_disk_id()
    for src in (other, other.build()):
        buf, _ = L.add_lease(src, KEY, 1, 2)
        names = [n for n, _ in X.parse_contexts(buf)]
        assert names == [X.MAXIMAL_ACCESS, X.QUERY_ON_DISK_ID, X.LEASE]


def test_add_lease_does_not_modify_the_callers_builder():
    b = X.ContextBuilder().maximal_access()
    L.add_lease(b, KEY, 1, 2)
    assert [n for n, _ in X.parse_contexts(b.build())] == [X.MAXIMAL_ACCESS]


def test_add_lease_refuses_a_second_lease():
    with pytest.raises(ValueError, match="already hold a lease"):
        L.add_lease(X.ContextBuilder().lease(KEY, 1), KEY, 1, 2)


@pytest.mark.parametrize("bad", [-1, 8, True, 1.0, "R", None])
def test_add_lease_rejects_bad_state(bad):
    with pytest.raises(ValueError):
        L.add_lease(None, KEY, bad, 2)


def test_add_lease_rejects_bad_key_and_version():
    with pytest.raises(ValueError):
        L.add_lease(None, b"short", 1, 2)
    with pytest.raises(ValueError):
        L.add_lease(None, KEY, 1, 3)


def test_create_validates_lease_arguments_before_touching_the_network():
    s = Session()                                   # not connected: only ValueError proves validation came first
    with pytest.raises(ValueError, match="lease_key needs lease_state"):
        s.create_async("f", lease_key=KEY)
    with pytest.raises(ValueError, match="oplock level"):
        s.create_async("f", lease_state=1, oplock=C.OPLOCK_BATCH)
    with pytest.raises(ValueError):
        s.create_async("f", lease_state=9)
    with pytest.raises(OSError):                    # valid request gets as far as the missing connection
        s.create_async("f", lease_state=LeaseState.READ)
    with pytest.raises(OSError):
        s.create_async("f", lease_state=LeaseState.READ, oplock=C.OPLOCK_LEASE)


def _result(contexts=b"", oplock=C.OPLOCK_NONE):
    return CreateResult(b"\0" * 16, 1, oplock, 0, 0, 0, 0, 0, 0, 0, 0, contexts)


def test_create_result_lease_property():
    assert _result().lease is None                                         # no contexts
    assert _result(X.ContextBuilder().maximal_access().build()).lease is None
    reply = X.ContextBuilder().lease(KEY, 5, version=2).build()
    lease = _result(reply, C.OPLOCK_LEASE).lease
    assert lease.key == KEY and lease.state == LeaseState.READ | LeaseState.WRITE
    assert isinstance(lease.state, LeaseState) and lease.state.letters == "RW"


def test_create_result_lease_missing_but_oplock_lease_is_an_error():
    with pytest.raises(ValueError, match="no lease context"):
        _result(X.ContextBuilder().maximal_access().build(), C.OPLOCK_LEASE).lease


# ----------------------------------------------------------------------------- live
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
def new_name(smb):
    name = f"lease_{uuid.uuid4().hex}.txt"
    yield name
    try:
        smb.unlink(name)
    except OSError:
        pass


def _open(smb, name, **kw):
    kw.setdefault("desired_access", C.FILE_READ_DATA | C.FILE_WRITE_DATA | C.FILE_READ_ATTRIBUTES | C.DELETE)
    kw.setdefault("disposition", C.FILE_OPEN_IF)
    return smb.create(name, timeout=10, **kw)


@pytest.mark.parametrize("version", [1, 2])
def test_live_lease_request_and_grant(smb, new_name, version):
    want = LeaseState.READ | LeaseState.WRITE | LeaseState.HANDLE
    try:
        h = _open(smb, new_name, lease_state=want, lease_key=KEY, lease_version=version)
    except SMBError as e:
        pytest.skip(f"server refused a version {version} lease request: {e}")
    try:
        if h.oplock_level != OplockLevel.LEASE:
            pytest.skip(f"server granted no lease (oplock level {h.oplock_level:#x})")
        assert h.lease.key == KEY
        assert h.lease.state & ~want == 0, f"granted {h.lease.state!r}, more than the {want!r} asked"
        assert h.lease.state != LeaseState.NONE
    finally:
        smb.close(h.file_id, timeout=10)


def test_live_lease_with_other_contexts(smb, new_name):
    ctx = X.ContextBuilder().maximal_access()
    h = _open(smb, new_name, lease_state=LeaseState.READ, contexts=ctx)
    try:
        names = [n for n, _ in h.parse_contexts()]
        if not names:
            pytest.skip("server returned no create contexts")
        assert X.MAXIMAL_ACCESS in names                    # the other context was not lost
        if h.oplock_level == OplockLevel.LEASE:
            assert X.LEASE in names and h.lease.state & ~LeaseState.READ == 0
    finally:
        smb.close(h.file_id, timeout=10)


def test_live_without_lease_state_asks_for_no_lease(smb, new_name):
    h = _open(smb, new_name)
    try:
        assert h.oplock_level == OplockLevel.NONE and h.lease is None
    finally:
        smb.close(h.file_id, timeout=10)


@pytest.mark.parametrize("level", [OplockLevel.II, OplockLevel.BATCH])
def test_live_classic_oplock_levels_are_answered(smb, new_name, level):
    h = _open(smb, new_name, oplock=level)
    try:
        # The server may grant the level, a lower one, or none; it must never grant a lease here.
        assert h.oplock_level in (OplockLevel.NONE, OplockLevel.II, OplockLevel.EXCLUSIVE, OplockLevel.BATCH)
        assert h.lease is None
    finally:
        smb.close(h.file_id, timeout=10)
