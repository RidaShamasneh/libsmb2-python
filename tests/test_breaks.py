"""Oplock and lease break notifications. The first tests are offline; the live ones make two sessions fight over
one file so that the server sends a break, and skip when the server does not grant the oplock or lease.
(Samba: oplocks = yes, kernel oplocks = no; leases need smb2 leases = yes, which is the default.)"""
import os
import uuid

import pytest

import libsmb2
from server_features import skip_if_unsupported
from libsmb2 import LeaseBreak, OplockBreak, Session, constants as C, createctx as X

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")
PASSWORD = os.environ.get("SMB_PASSWORD", "")


def test_default_policy_is_release_and_can_be_changed():
    s = Session()
    assert s.break_policy == "release"
    for policy in ("accept", "manual", "release"):
        s.break_policy = policy
        assert s.break_policy == policy


@pytest.mark.parametrize("bad", ["", "keep", "RELEASE", None, 1])
def test_invalid_policy_rejected(bad):
    s = Session()
    with pytest.raises(ValueError):
        s.break_policy = bad
    assert s.break_policy == "release"


def test_no_breaks_before_connect():
    assert Session().take_breaks() == []


def test_ack_needs_a_connection():
    with pytest.raises(OSError):
        Session().ack_lease_break_async(bytes(16), C.LEASE_NONE)


def test_event_types_are_exported():
    assert libsmb2.OplockBreak is OplockBreak and libsmb2.LeaseBreak is LeaseBreak
    assert OplockBreak._fields == ("file_id", "level")
    assert "lease_key" in LeaseBreak._fields and "ack_required" in LeaseBreak._fields


live = pytest.mark.skipif(not SERVER, reason="SMB_SERVER not set")


def _session(share=None, **kwargs):
    s = Session()
    try:
        s.connect(SERVER, share or SHARE, USER, PASSWORD, timeout=30, **kwargs)
    except OSError as e:
        pytest.skip(f"no SMB server available: {e}")
    return s


def _quiet(fn, *args, **kwargs):
    """Cleanup that must not hide the real failure (or a skip) when the connection is already gone."""
    try:
        fn(*args, **kwargs)
    except OSError:
        pass


def _wait_for_break(session, kind, seconds=10.0):
    """Service `session` until a break of `kind` arrives; return it, or None."""
    import time
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        events = session.poll_breaks(0.25)
        for ev in events:
            if isinstance(ev, kind):
                return ev
    return None


@live
@pytest.mark.parametrize("policy", ["release", "accept", "manual"])
def test_live_lease_break(policy):
    name = f"lease_{uuid.uuid4().hex}.txt"
    key = os.urandom(16)
    holder, other = _session(), _session()
    holder.break_policy = policy
    h = other_req = None
    try:
        h = holder.create(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE, disposition=C.FILE_OPEN_IF,
                          oplock=C.OPLOCK_LEASE, timeout=10,
                          contexts=X.ContextBuilder().lease(key, C.LEASE_READ_CACHING | C.LEASE_WRITE_CACHING
                                                            | C.LEASE_HANDLE_CACHING))
        granted = X.find_context(X.parse_contexts(h.contexts), X.LEASE)
        if granted is None or X.decode_lease(granted).state == C.LEASE_NONE:
            pytest.skip("server did not grant a lease")

        # a second client opening the same file for writing makes the server break the lease
        other_req = other.create_async(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE,
                                       disposition=C.FILE_OPEN)
        other.poll(0)
        ev = _wait_for_break(holder, LeaseBreak)
        assert ev is not None, "no lease break arrived"
        assert ev.lease_key == key
        assert ev.new_state != ev.current_state
        if policy == "manual" and ev.ack_required:
            holder.ack_lease_break(ev.lease_key, ev.new_state, timeout=10)     # after flushing, in real code
        h2 = other_req.result(timeout=40)                                       # completes once the break is done
        other_req = None
        other.close(h2.file_id, timeout=10)
    finally:
        if other_req is not None:
            _quiet(other_req.cancel)
        if h is not None:
            _quiet(holder.close, h.file_id, timeout=10)
        _quiet(holder.unlink, name)
        _quiet(other.disconnect)
        _quiet(holder.disconnect)


@live
@pytest.mark.parametrize("policy", ["release", "accept"])
def test_live_oplock_break(policy):
    name = f"oplock_{uuid.uuid4().hex}.txt"
    holder, other = _session(), _session()
    holder.break_policy = policy
    h = other_req = None
    try:
        h = holder.create(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE, disposition=C.FILE_OPEN_IF,
                          oplock=C.OPLOCK_BATCH, timeout=10)
        if h.oplock_level in (C.OPLOCK_NONE, C.OPLOCK_LEASE):
            pytest.skip("server did not grant an oplock")
        other_req = other.create_async(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE,
                                       disposition=C.FILE_OPEN)
        other.poll(0)
        ev = _wait_for_break(holder, OplockBreak)
        assert ev is not None, "no oplock break arrived"
        assert ev.file_id == h.file_id
        assert ev.level in (C.OPLOCK_NONE, C.OPLOCK_II)
        h2 = other_req.result(timeout=40)
        other_req = None
        other.close(h2.file_id, timeout=10)
    finally:
        if other_req is not None:
            _quiet(other_req.cancel)
        if h is not None:
            _quiet(holder.close, h.file_id, timeout=10)
        _quiet(holder.unlink, name)
        _quiet(other.disconnect)
        _quiet(holder.disconnect)


@live
def test_live_lease_break_after_a_failed_connect_attempt():
    """A retried connect() runs on a fresh libsmb2 context; breaks must still reach the Session."""
    name = f"lease_{uuid.uuid4().hex}.txt"
    key = os.urandom(16)
    holder = Session()
    try:
        holder.connect(SERVER, SHARE, USER, PASSWORD + "-wrong", timeout=30)
    except OSError:
        pass
    else:
        pytest.skip("server accepted a wrong password")
    holder.connect(SERVER, SHARE, USER, PASSWORD, timeout=30)       # second attempt: new context
    other = _session()
    h = other_req = None
    try:
        h = holder.create(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE, disposition=C.FILE_OPEN_IF,
                          oplock=C.OPLOCK_LEASE, timeout=10,
                          contexts=X.ContextBuilder().lease(key, C.LEASE_READ_CACHING | C.LEASE_WRITE_CACHING
                                                            | C.LEASE_HANDLE_CACHING))
        granted = X.find_context(X.parse_contexts(h.contexts), X.LEASE)
        if granted is None or X.decode_lease(granted).state == C.LEASE_NONE:
            pytest.skip("server did not grant a lease")
        other_req = other.create_async(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE,
                                       disposition=C.FILE_OPEN)
        other.poll(0)
        ev = _wait_for_break(holder, LeaseBreak)
        assert ev is not None, "no lease break arrived after the retried connect"
        assert ev.lease_key == key
        h2 = other_req.result(timeout=40)
        other_req = None
        other.close(h2.file_id, timeout=10)
    finally:
        if other_req is not None:
            _quiet(other_req.cancel)
        if h is not None:
            _quiet(holder.close, h.file_id, timeout=10)
        _quiet(holder.unlink, name)
        _quiet(other.disconnect)
        _quiet(holder.disconnect)


ENCRYPTED_SHARE = os.environ.get("SMB_ENCRYPTED_SHARE")


@live
@pytest.mark.skipif(not ENCRYPTED_SHARE, reason="SMB_ENCRYPTED_SHARE (a share that requires encryption) not set")
def test_live_lease_break_on_encrypted_session():
    """Servers send break notifications unencrypted; libsmb2 must still accept them on an encrypted session."""
    name = f"lease_{uuid.uuid4().hex}.txt"
    key = os.urandom(16)
    holder = _session(ENCRYPTED_SHARE, encryption="required")
    other = _session(ENCRYPTED_SHARE, encryption="required")
    h = other_req = None
    try:
        h = holder.create(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE, disposition=C.FILE_OPEN_IF,
                          oplock=C.OPLOCK_LEASE, timeout=10,
                          contexts=X.ContextBuilder().lease(key, C.LEASE_READ_CACHING | C.LEASE_WRITE_CACHING
                                                            | C.LEASE_HANDLE_CACHING))
        granted = X.find_context(X.parse_contexts(h.contexts), X.LEASE)
        if granted is None or X.decode_lease(granted).state == C.LEASE_NONE:
            pytest.skip("server did not grant a lease")
        other_req = other.create_async(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE,
                                       disposition=C.FILE_OPEN)
        try:
            other.poll(0)                      # may already receive the server's interim reply
        except OSError as e:
            skip_if_unsupported("encrypted_interim_replies", e)
            raise
        ev = _wait_for_break(holder, LeaseBreak)
        assert ev is not None, "no lease break arrived on the encrypted session"
        assert ev.lease_key == key
        try:
            h2 = other_req.result(timeout=40)
        except OSError as e:
            # The break itself arrived (asserted above). Only this call may be skipped: a server that sends the
            # interim STATUS_PENDING reply unencrypted (ksmbd) is not our bug, but the break above must work.
            skip_if_unsupported("encrypted_interim_replies", e)
            raise
        other_req = None
        other.close(h2.file_id, timeout=10)
    finally:
        if other_req is not None:
            _quiet(other_req.cancel)
        if h is not None:
            _quiet(holder.close, h.file_id, timeout=10)
        _quiet(holder.unlink, name)
        _quiet(other.disconnect)
        _quiet(holder.disconnect)
