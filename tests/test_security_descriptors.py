"""Security descriptors: query_security / set_security.

The first group runs offline (SID strings, validation, conversion of the binding's tuples). The live tests
need the usual SMB_SERVER, SMB_SHARE, SMB_USER and SMB_PASSWORD and work on their own scratch files.
"""
import os
import uuid

import pytest

from libsmb2 import Ace, SecurityDescriptor, Session, SMBError, constants as C, security_descriptor as S

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")
PASSWORD = os.environ.get("SMB_PASSWORD", "")

EVERYONE = "S-1-1-0"
OWNER_SID = "S-1-5-21-1-2-3-1000"
# Statuses for a server that does not implement security descriptors at all: only these skip.
NOT_IMPLEMENTED = {0xC0000002, 0xC0000003, 0xC0000010, 0xC00000BB}


# ----------------------------------------------------------------------------- offline
@pytest.mark.parametrize("text, native", [
    ("S-1-1-0", (1, bytes([0, 0, 0, 0, 0, 1]), [0])),
    ("S-1-5-32-544", (1, bytes([0, 0, 0, 0, 0, 5]), [32, 544])),
    ("S-1-5-21-4294967295-2-3-1000", (1, bytes(5) + b"\x05", [21, 4294967295, 2, 3, 1000])),
    ("S-1-0x123456789ABC-7", (1, bytes.fromhex("123456789abc"), [7])),
    ("S-1-5", (1, bytes(5) + b"\x05", [])),
])
def test_sid_string_roundtrip(text, native):
    assert S.sid_from_string(text) == native
    assert S.sid_to_string(native) == text

@pytest.mark.parametrize("bad", ["", "S-1", "X-1-5-32", "S-2-5-32", "S-1--5", "S-1-5-x", "S-1-5-+3",
                                 "S-1-5-4294967296", "S-1-281474976710656", "S-1-5" + "-1" * 16, None])
def test_sid_parse_rejects(bad):
    with pytest.raises(ValueError):
        S.sid_from_string(bad)

def _dacl_sd(*aces, **kw):
    return SecurityDescriptor(owner=OWNER_SID, group="S-1-5-32-545", dacl=list(aces), **kw)

def test_to_native_sends_only_selected_parts_and_manages_dacl_present():
    sd = _dacl_sd(Ace(C.ACCESS_ALLOWED_ACE_TYPE, 0, C.FILE_ALL_ACCESS, OWNER_SID),
                  control=C.SE_DACL_PRESENT | C.SE_DACL_PROTECTED)
    control, owner, group, dacl = S.to_native(sd, C.DACL_SECURITY_INFORMATION)
    assert owner is None and group is None
    assert control == C.SE_DACL_PROTECTED | C.SE_DACL_PRESENT          # other control bits are kept
    assert dacl == (S.ACL_REVISION, [(0, 0, C.FILE_ALL_ACCESS, S.sid_from_string(OWNER_SID), 0, b"", b"", b"", b"")])

    control, owner, group, dacl = S.to_native(sd, C.OWNER_SECURITY_INFORMATION | C.GROUP_SECURITY_INFORMATION)
    assert owner == S.sid_from_string(OWNER_SID) and group is not None and dacl is None
    assert not control & C.SE_DACL_PRESENT                             # stale bit cleared: no DACL sent

def test_empty_dacl_is_allowed_but_null_dacl_is_refused():
    assert S.to_native(_dacl_sd(), C.DACL_SECURITY_INFORMATION)[3] == (S.ACL_REVISION, [])
    with pytest.raises(ValueError, match="NULL"):
        S.to_native(SecurityDescriptor(owner=OWNER_SID), C.DACL_SECURITY_INFORMATION)

@pytest.mark.parametrize("info", [0, -1, C.DACL_SECURITY_INFORMATION | 0x20, 0x10, "4"])
def test_security_information_mask_is_validated(info):
    with pytest.raises(ValueError):
        S.check_security_information(info)
    with pytest.raises(ValueError):
        S.to_native(_dacl_sd(), info)

def test_selected_part_must_be_present():
    with pytest.raises(ValueError, match="owner"):
        S.to_native(SecurityDescriptor(dacl=[]), C.OWNER_SECURITY_INFORMATION)
    with pytest.raises(ValueError, match="group"):
        S.to_native(SecurityDescriptor(dacl=[]), C.GROUP_SECURITY_INFORMATION)

@pytest.mark.parametrize("ace, match", [
    (Ace(0, 0, 1, None), "needs a SID"),
    (Ace(0, 0, 1, EVERYONE, raw=b"abcd"), "needs a SID"),
    (Ace(0, 0, 1, EVERYONE, application_data=b"abcd"), "needs a SID"),
    (Ace(0x05, 0, 1, EVERYONE), "cannot be set"),                 # object ACE
    (Ace(0x10, 0, 1, EVERYONE), "cannot be set"),                 # libsmb2 numbers this type differently
    (Ace(0, 0, 1 << 32, EVERYONE), "out of range"),
    (Ace(0x100, 0, 1, EVERYONE), "out of range"),
    (Ace(0, 0, 1, EVERYONE, object_flags=3), "object ACE"),
    (Ace(0x09, 0, 1, EVERYONE, application_data=b"abc"), "multiple of 4"),
    (Ace(0x0A, 0, 0, EVERYONE), "raw"),                           # kept raw by libsmb2: no SID field
    (Ace(0, 0, 1, "S-1-bad"), "SID"),
])
def test_ace_validation(ace, match):
    with pytest.raises(ValueError, match=match):
        S.to_native(_dacl_sd(ace), C.DACL_SECURITY_INFORMATION)

def test_raw_and_callback_aces_are_accepted():
    sd = _dacl_sd(Ace(0x0A, 0, 0, None, raw=b"\x01\x02\x03\x04"),
                  Ace(0x09, 0, 7, EVERYONE, application_data=b"ARTX"))
    dacl = S.to_native(sd, C.DACL_SECURITY_INFORMATION)[3]
    assert dacl[1][0] == (0x0A, 0, 0, None, 0, b"", b"", b"", b"\x01\x02\x03\x04")
    assert dacl[1][1][7] == b"ARTX"

def test_dacl_size_limit():
    big = Ace(0x0A, 0, 0, None, raw=bytes(0xFFF0))                # ACE 0xFFF4 bytes, DACL 0xFFFC: just fits
    S.to_native(_dacl_sd(big), C.DACL_SECURITY_INFORMATION)
    with pytest.raises(ValueError, match="DACL larger"):
        S.to_native(_dacl_sd(big, Ace(0, 0, 1, EVERYONE)), C.DACL_SECURITY_INFORMATION)
    with pytest.raises(ValueError, match="ACE larger"):
        S.to_native(_dacl_sd(Ace(0x0A, 0, 0, None, raw=bytes(0x10000))), C.DACL_SECURITY_INFORMATION)

def test_from_native_builds_dataclasses():
    everyone = S.sid_from_string(EVERYONE)
    native = (C.SE_DACL_PRESENT | C.SE_SELF_RELATIVE, S.sid_from_string(OWNER_SID), None,
              (2, [(0, C.INHERITED_ACE, C.FILE_GENERIC_READ, everyone, 0, bytes(16), bytes(16), b"", b""),
                   (0x05, 0, 1, everyone, 3, b"G" * 16, b"H" * 16, b"", b""),
                   (0x0A, 0, 0, None, 0, bytes(16), bytes(16), b"", b"rawx")]))
    sd = S.from_native(native)
    assert sd.owner == OWNER_SID and sd.group is None and sd.control == native[0]
    allow, obj, raw = sd.dacl
    assert allow == Ace(0, C.INHERITED_ACE, C.FILE_GENERIC_READ, EVERYONE)     # no object fields on plain ACEs
    assert (obj.object_flags, obj.object_type, obj.inherited_object_type) == (3, b"G" * 16, b"H" * 16)
    assert raw.sid is None and raw.raw == b"rawx"
    assert S.from_native((0, None, None, None)).dacl is None                   # no DACL is not an empty DACL
    # A queried plain DACL can be sent back unchanged.
    S.to_native(SecurityDescriptor(dacl=[allow]), C.DACL_SECURITY_INFORMATION)

def test_session_methods_validate_before_needing_a_connection():
    s = Session()
    with pytest.raises(ValueError):
        s.query_security(bytes(16), C.DACL_SECURITY_INFORMATION | 0x20)
    with pytest.raises(ValueError):
        s.set_security(bytes(16), C.DACL_SECURITY_INFORMATION, SecurityDescriptor())
    with pytest.raises(OSError):                                               # valid input, no connection
        s.query_security(bytes(16))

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
def scratch(smb):
    """Create a new scratch file with the given access, yield its handle, close and delete it afterwards."""
    made = []

    def make(access):
        name = f"sec_{uuid.uuid4().hex}.txt"
        h = smb.create(name, desired_access=access, disposition=C.FILE_CREATE, timeout=10)
        made.append((name, h))
        return h

    yield make
    for name, h in made:
        try:
            smb.close(h.file_id, timeout=10)
        finally:
            smb.unlink(name)

def _query(smb, file_id, info=S.QUERYABLE):
    try:
        return smb.query_security(file_id, info, timeout=10)
    except SMBError as e:
        if e.nt_status in NOT_IMPLEMENTED:
            pytest.skip(f"server does not implement security descriptors: {e}")
        raise                                    # access denied and the like are real failures

def test_query_security_of_new_file(smb, scratch):
    h = scratch(C.READ_CONTROL)
    sd = _query(smb, h.file_id)
    assert sd.owner and sd.owner.startswith("S-1-"), sd
    assert sd.group and sd.group.startswith("S-1-"), sd
    assert sd.dacl is not None and sd.control & C.SE_DACL_PRESENT, sd
    assert all(a.sid and a.sid.startswith("S-1-") for a in sd.dacl if a.type in (0, 1)), sd.dacl

    only_owner = _query(smb, h.file_id, C.OWNER_SECURITY_INFORMATION)
    assert only_owner.owner == sd.owner and only_owner.dacl is None

def _allowed(sd, sid):
    """Access granted to `sid` by the ALLOW entries of the DACL (OR-ed: a SID can have several)."""
    mask = 0
    for a in sd.dacl:
        if a.type == C.ACCESS_ALLOWED_ACE_TYPE and a.sid == sid:
            mask |= a.mask
    return mask

def test_set_dacl_changes_everyone_write_access(smb, scratch):
    h = scratch(C.READ_CONTROL | C.WRITE_DAC)
    before = _query(smb, h.file_id)
    # The intended change is to flip whether Everyone may write, so it is visible whatever the default was.
    grant_write = not _allowed(before, EVERYONE) & C.FILE_WRITE_DATA
    everyone = C.FILE_GENERIC_READ | (C.FILE_GENERIC_WRITE if grant_write else 0)
    # The owner keeps full control, so the test account can still query and delete the file.
    new = SecurityDescriptor(dacl=[Ace(C.ACCESS_ALLOWED_ACE_TYPE, 0, C.FILE_ALL_ACCESS, before.owner),
                                   Ace(C.ACCESS_ALLOWED_ACE_TYPE, 0, everyone, EVERYONE)])
    try:
        smb.set_security(h.file_id, C.DACL_SECURITY_INFORMATION, new, timeout=10)
    except SMBError as e:
        if e.nt_status in NOT_IMPLEMENTED:
            pytest.skip(f"server does not implement setting security descriptors: {e}")
        raise

    after = _query(smb, h.file_id)
    assert bool(_allowed(after, EVERYONE) & C.FILE_WRITE_DATA) == grant_write, (before.dacl, after.dacl)
    assert _allowed(after, EVERYONE) & C.FILE_READ_DATA, after.dacl
    owner_mask = _allowed(after, before.owner)
    assert owner_mask & (C.READ_CONTROL | C.WRITE_DAC) == C.READ_CONTROL | C.WRITE_DAC, after
    assert after.owner == before.owner                       # only the DACL was sent
