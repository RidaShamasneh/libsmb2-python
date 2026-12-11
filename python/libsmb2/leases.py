"""Oplock levels and lease states as named values, plus the helper that adds a lease to a CREATE.

    from libsmb2 import Session, LeaseState, OplockLevel
    h = s.create("data.bin", disposition=C.FILE_OPEN_IF, lease_state=LeaseState.READ | LeaseState.HANDLE)
    h.oplock_level == OplockLevel.LEASE      # the server granted a lease
    h.lease.state                            # what it granted, e.g. LeaseState.READ

Both classes are int-based, so they compare equal to the plain numbers in `constants`.
"""
import enum
import os
from typing import Optional, Union

from . import constants as C
from . import createctx

__all__ = ["OplockLevel", "LeaseState", "new_lease_key"]


class OplockLevel(enum.IntEnum):
    """Oplock level of a CREATE request or reply ([MS-SMB2] 2.2.13)."""
    NONE = C.OPLOCK_NONE
    II = C.OPLOCK_II
    EXCLUSIVE = C.OPLOCK_EXCLUSIVE
    BATCH = C.OPLOCK_BATCH
    LEASE = C.OPLOCK_LEASE


class LeaseState(enum.IntFlag):
    """Caching rights of a lease. The combinations a server accepts are R, RW, RH and RWH
    (files) and R, RH (directories); others are refused or ignored by the server."""
    NONE = C.LEASE_NONE
    READ = C.LEASE_READ_CACHING
    HANDLE = C.LEASE_HANDLE_CACHING
    WRITE = C.LEASE_WRITE_CACHING

    @property
    def letters(self) -> str:
        """Windows-style short form, always in the order R, W, H: "RWH", "RH", or "" for NONE."""
        v = int(self)
        return ("R" if v & 1 else "") + ("W" if v & 4 else "") + ("H" if v & 2 else "")

    @classmethod
    def from_letters(cls, text: str) -> "LeaseState":
        """Inverse of `letters`: "RH" -> READ | HANDLE. Case-insensitive; unknown letters raise ValueError."""
        value = 0
        for ch in text.upper():
            bit = {"R": 1, "W": 4, "H": 2}.get(ch)
            if bit is None:
                raise ValueError(f"unknown lease letter {ch!r}; use R, W and H")
            value |= bit
        return cls(value)


def new_lease_key() -> bytes:
    """A random 16-byte lease key. Leases opened with the same key by one client share their state."""
    return os.urandom(16)


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def add_lease(contexts: Union[bytes, "createctx.ContextBuilder", None], key: Optional[bytes],
              state: int, version: int) -> "tuple[bytes, bytes]":
    """Return (encoded contexts with an RqLs added, the lease key used). Does not modify `contexts`."""
    if not _is_int(state) or not 0 <= state <= 7:
        raise ValueError("lease_state must be an int made of READ (1), HANDLE (2) and WRITE (4)")
    if key is None:
        key = new_lease_key()
    if version not in (1, 2):
        raise ValueError("lease_version must be 1 or 2")
    if isinstance(contexts, createctx.ContextBuilder):
        items = list(contexts._items)
    elif contexts:
        items = createctx.parse_contexts(contexts)
    else:
        items = []
    if any(name == createctx.LEASE for name, _ in items):
        raise ValueError("contexts already hold a lease request; pass either lease_state or an RqLs, not both")
    builder = createctx.ContextBuilder()
    for name, data in items:
        builder.add(name, data)
    builder.lease(key, int(state), version=version)
    return builder.build(), bytes(key)
