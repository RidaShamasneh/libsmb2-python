"""Security descriptors for Session.query_security / set_security.

libsmb2 decodes a queried descriptor into owner, group and DACL and encodes
SET_INFO from the same three parts. This module mirrors that model:

    sd = s.query_security(h.file_id)                     # owner, group and DACL
    sd.owner                                             # 'S-1-5-21-...-1000'
    for ace in sd.dacl:
        print(ace.type, hex(ace.mask), ace.sid)
    sd.dacl.append(Ace(C.ACCESS_ALLOWED_ACE_TYPE, 0, C.FILE_GENERIC_READ, "S-1-1-0"))
    s.set_security(h.file_id, C.DACL_SECURITY_INFORMATION, sd)

SIDs are strings in the usual S-R-I-S-S... form. `dacl` is None when the descriptor has no DACL and a
list (possibly empty) otherwise; set_security refuses a missing DACL, which would grant everyone access.
"""
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from . import constants as C

ACL_REVISION = 2
ACL_REVISION_DS = 4

QUERYABLE = C.OWNER_SECURITY_INFORMATION | C.GROUP_SECURITY_INFORMATION | C.DACL_SECURITY_INFORMATION

# How libsmb2 lays out the body of each ACE type (its decode_ace/encode_ace). Types not listed are kept
# as raw bytes after the 4-byte header.
_SID_LAYOUT = {0x00, 0x01, 0x02, 0x11, 0x13}       # mask, SID
_CALLBACK_LAYOUT = {0x09, 0x10, 0x12}              # mask, SID, application data
_OBJECT_LAYOUT = {0x05, 0x06, 0x07}                # mask, flags, two GUIDs, SID
# set_security refuses these because libsmb2 would encode them differently from [MS-DTYP]: it always
# writes both object GUIDs whatever the ObjectFlags say, and it gives 0x10 the callback layout although
# [MS-DTYP] 0x10 is SYSTEM_ALARM_CALLBACK_OBJECT (its ACCESS_DENIED_CALLBACK is 0x0A, kept raw here).
_NOT_SETTABLE = _OBJECT_LAYOUT | {0x10}

_DIGITS = re.compile(r"[0-9]+")


def sid_from_string(text: str) -> Tuple[int, bytes, List[int]]:
    """'S-1-5-32-544' -> (revision, 6-byte authority, sub-authorities). Raises ValueError."""
    parts = text.split("-") if isinstance(text, str) else []
    if len(parts) < 3 or parts[0] not in ("S", "s") or parts[1] != "1":
        raise ValueError(f"not a SID: {text!r}")
    auth = parts[2]
    if auth[:2] in ("0x", "0X"):
        authority = int(auth[2:], 16) if re.fullmatch(r"[0-9a-fA-F]+", auth[2:]) else -1
    else:
        authority = int(auth) if _DIGITS.fullmatch(auth) else -1
    if not 0 <= authority < 1 << 48:
        raise ValueError(f"bad SID identifier authority: {text!r}")
    subs = []
    for p in parts[3:]:
        if not _DIGITS.fullmatch(p) or int(p) >= 1 << 32:
            raise ValueError(f"bad SID sub-authority: {text!r}")
        subs.append(int(p))
    if len(subs) > 15:
        raise ValueError(f"a SID has at most 15 sub-authorities: {text!r}")
    return 1, authority.to_bytes(6, "big"), subs

def sid_to_string(sid: Tuple[int, bytes, List[int]]) -> str:
    """(revision, 6-byte authority, sub-authorities) -> 'S-1-...'. Large authorities print in hex."""
    revision, authority, subs = sid
    value = int.from_bytes(authority, "big")
    auth = str(value) if value < 1 << 32 else "0x%012X" % value
    return "S-%d-%s" % (revision, auth) + "".join("-%d" % s for s in subs)

@dataclass
class Ace:
    """One access control entry. `sid` is None only for ACE types libsmb2 keeps as raw bytes."""
    type: int
    flags: int
    mask: int
    sid: Optional[str]
    application_data: bytes = b""     # callback / resource-attribute ACEs
    raw: bytes = b""                  # body of ACE types libsmb2 does not decode
    object_flags: int = 0             # object ACEs (query only)
    object_type: bytes = b""
    inherited_object_type: bytes = b""

@dataclass
class SecurityDescriptor:
    owner: Optional[str] = None
    group: Optional[str] = None
    dacl: Optional[List[Ace]] = None
    control: int = 0                  # SE_* control bits as received; set_security manages SE_DACL_PRESENT
    dacl_revision: int = ACL_REVISION

def check_security_information(security_information: int) -> int:
    """Validate a query or set mask: some of OWNER, GROUP and DACL_SECURITY_INFORMATION."""
    if not isinstance(security_information, int) or security_information <= 0 or security_information & ~QUERYABLE:
        raise ValueError("security_information must combine OWNER_, GROUP_ and DACL_SECURITY_INFORMATION "
                         "(libsmb2 cannot return a SACL or other parts)")
    return security_information

def from_native(t) -> SecurityDescriptor:
    """Internal: the binding's (control, owner, group, dacl) tuple -> SecurityDescriptor."""
    if t is None:
        return SecurityDescriptor()
    control, owner, group, dacl = t
    sd = SecurityDescriptor(owner=None if owner is None else sid_to_string(owner),
                            group=None if group is None else sid_to_string(group), control=control)
    if dacl is not None:
        sd.dacl_revision, aces = dacl
        sd.dacl = []
        for typ, flags, mask, sid, oflags, otype, itype, appdata, raw in aces:
            ace = Ace(typ, flags, mask, None if sid is None else sid_to_string(sid), bytes(appdata), bytes(raw))
            if typ in _OBJECT_LAYOUT:
                ace.object_flags, ace.object_type, ace.inherited_object_type = oflags, bytes(otype), bytes(itype)
            sd.dacl.append(ace)
    return sd

def _ace_to_native(ace: Ace) -> Tuple[tuple, int]:
    """Validate one ACE; return (binding tuple, encoded size)."""
    if not isinstance(ace, Ace):
        raise TypeError("DACL entries must be Ace objects")
    if not 0 <= ace.type <= 0xFF or not 0 <= ace.flags <= 0xFF or not 0 <= ace.mask <= 0xFFFFFFFF:
        raise ValueError(f"ACE type, flags or mask out of range: {ace!r}")
    if ace.type in _NOT_SETTABLE:
        raise ValueError(f"ACE type 0x{ace.type:02x} cannot be set through libsmb2")
    if ace.object_flags or ace.object_type or ace.inherited_object_type:
        raise ValueError("object ACE fields are only valid on object ACE types")
    for name in ("application_data", "raw"):
        if len(getattr(ace, name)) % 4:
            raise ValueError(f"ACE {name} must be a multiple of 4 bytes (ACE sizes are 4-byte aligned)")
    if ace.type in _SID_LAYOUT or ace.type in _CALLBACK_LAYOUT:
        if ace.sid is None or ace.raw or (ace.application_data and ace.type not in _CALLBACK_LAYOUT):
            raise ValueError(f"ACE type 0x{ace.type:02x} needs a SID; raw is only for undecoded types and "
                             "application_data only for callback ACEs")
        sid = sid_from_string(ace.sid)
        size = 8 + 8 + 4 * len(sid[2]) + len(ace.application_data)
    else:
        if ace.sid is not None or ace.application_data:
            raise ValueError(f"ACE type 0x{ace.type:02x} is sent as raw bytes: give `raw`, not a SID")
        sid = None
        size = 4 + len(ace.raw)
    if size > 0xFFFF:
        raise ValueError("ACE larger than 65535 bytes")
    return (ace.type, ace.flags, ace.mask, sid, 0, b"", b"", bytes(ace.application_data), bytes(ace.raw)), size

def to_native(sd: SecurityDescriptor, security_information: int) -> tuple:
    """Internal: validate `sd` for set_security and build the binding's tuple. Only the parts named in
    security_information are sent; SE_DACL_PRESENT is set exactly when the DACL is."""
    if not isinstance(sd, SecurityDescriptor):
        raise TypeError("descriptor must be a SecurityDescriptor")
    info = check_security_information(security_information)
    if not 0 <= sd.control <= 0xFFFF:
        raise ValueError("control must fit in 16 bits")
    owner = group = dacl = None
    if info & C.OWNER_SECURITY_INFORMATION:
        if sd.owner is None:
            raise ValueError("OWNER_SECURITY_INFORMATION needs descriptor.owner")
        owner = sid_from_string(sd.owner)
    if info & C.GROUP_SECURITY_INFORMATION:
        if sd.group is None:
            raise ValueError("GROUP_SECURITY_INFORMATION needs descriptor.group")
        group = sid_from_string(sd.group)
    if info & C.DACL_SECURITY_INFORMATION:
        if sd.dacl is None:
            raise ValueError("DACL_SECURITY_INFORMATION needs descriptor.dacl; a missing (NULL) DACL "
                             "would grant everyone full access, so it is refused")
        if sd.dacl_revision not in (ACL_REVISION, ACL_REVISION_DS):
            raise ValueError("dacl_revision must be 2 or 4")
        aces, size = [], 8
        for ace in sd.dacl:
            native, n = _ace_to_native(ace)
            aces.append(native)
            size += n
        # The ACL header stores its size and ACE count in 16 bits, and libsmb2 does not check.
        if size > 0xFFFF or len(aces) > 0xFFFF:
            raise ValueError("DACL larger than 65535 bytes")
        dacl = (sd.dacl_revision, aces)
    control = sd.control & ~(C.SE_DACL_PRESENT | C.SE_SACL_PRESENT)
    if dacl is not None:
        control |= C.SE_DACL_PRESENT
    return control, owner, group, dacl
