"""Python bindings for libsmb2 (SMB2/3 client library).

Two levels of API on one Session:

* file helpers: read_file, write_file, stat, listdir, mkdir, rmdir, unlink, rename
* raw requests: create (with create contexts), close, notify, ioctl, lock, echo, each
  available blocking (``create``) or as a Request (``create_async``)

A Session is not thread safe: use one per thread.
"""
import errno as _errno
import io as _io
from collections import deque as _deque
import struct as _struct
from collections import namedtuple as _namedtuple
from typing import Iterable, List, Optional, Sequence, Tuple, Union

from . import constants
from . import createctx
from . import dirinfo
from . import files
from . import leases
from . import security_descriptor
from .leases import LeaseState, OplockLevel, new_lease_key
from .files import SMBFile
from .dirinfo import DirEntry, decode_directory_buffer
from .security_descriptor import Ace, SecurityDescriptor
from .constants import *  # noqa: F401,F403  (re-exported for convenience)
import socket as _socket  # noqa: F401  (importing it also starts Winsock on Windows, which libsmb2 needs)
from ._libsmb2 import Session as _Session

__all__ = ["OplockBreak", "LeaseBreak", "Session", "Request", "SMBError", "NotifyOverflow", "CreateResult", "Change", "DirEntry", "SMBFile",
           "Ace", "SecurityDescriptor", "LeaseState", "OplockLevel", "new_lease_key", "decode_directory_buffer",
           "filetime_from_unix", "unix_from_filetime", "constants", "createctx", "dirinfo", "security_descriptor"]


class SMBError(OSError):
    """An SMB request failed. errno is mapped from the NT status, which is kept in nt_status."""

    def __init__(self, err: int, message: str, nt_status: int = 0):
        super().__init__(err, message)
        self.nt_status = nt_status


class NotifyOverflow(SMBError):
    """STATUS_NOTIFY_ENUM_DIR: the server's change buffer overflowed. Re-enumerate the directory."""


Change = _namedtuple("Change", "action name")

_CreateFields = _namedtuple(
    "_CreateFields",
    "file_id create_action oplock_level flags creation_time last_access_time last_write_time change_time "
    "allocation_size end_of_file file_attributes contexts")


class CreateResult(_CreateFields):
    """Reply to CREATE. Times are raw FILETIME values. `contexts` holds the reply's create contexts."""

    __slots__ = ()

    def parse_contexts(self) -> List[Tuple[bytes, bytes]]:
        return createctx.parse_contexts(self.contexts)

    @property
    def lease(self) -> Optional["createctx.Lease"]:
        """The lease the server granted (key, state, epoch...), or None if the reply carries none.
        A reply with oplock_level == OPLOCK_LEASE and no lease context is a server error and raises ValueError."""
        if not self.contexts:
            return None
        data = createctx.find_context(self.parse_contexts(), createctx.LEASE)
        if data is None:
            if self.oplock_level == constants.OPLOCK_LEASE:
                raise ValueError("server granted OPLOCK_LEASE but sent no lease context")
            return None
        lease = createctx.decode_lease(data)
        lease.state = leases.LeaseState(lease.state & 7)
        return lease


_FILETIME_EPOCH = 116444736000000000   # 100 ns ticks between 1601-01-01 and 1970-01-01


def filetime_from_unix(seconds: float) -> int:
    """Unix time (seconds, may be fractional) -> Windows FILETIME. Microsecond resolution, like libsmb2."""
    return int(round(seconds * 1_000_000)) * 10 + _FILETIME_EPOCH


def unix_from_filetime(filetime: int) -> float:
    """Windows FILETIME -> Unix time in seconds."""
    return (filetime - _FILETIME_EPOCH) / 10_000_000


def _smb_path(path: str) -> str:
    """SMB wants backslashes and no leading separator. '' is the share root."""
    return path.replace("/", "\\").lstrip("\\")


# OSError only picks FileNotFoundError, PermissionError, ... when it is built directly; a subclass has
# to inherit from them explicitly so `except FileNotFoundError` works for SMB failures too.
_BUILTIN_BY_ERRNO = {
    _errno.ENOENT: FileNotFoundError,
    _errno.EEXIST: FileExistsError,
    _errno.EACCES: PermissionError,
    _errno.EPERM: PermissionError,
    _errno.ENOTDIR: NotADirectoryError,
    _errno.EISDIR: IsADirectoryError,
    _errno.ETIMEDOUT: TimeoutError,
    _errno.ECONNRESET: ConnectionResetError,
    _errno.ECONNREFUSED: ConnectionRefusedError,
}
_exc_cache = {}


def _exception_class(err: int, base=SMBError):
    builtin = _BUILTIN_BY_ERRNO.get(err)
    if builtin is None:
        return base
    key = (base, builtin)
    if key not in _exc_cache:
        _exc_cache[key] = type("SMB" + builtin.__name__, (base, builtin), {})
    return _exc_cache[key]


def _raise(r: dict):
    base = NotifyOverflow if r["status"] == constants.STATUS_NOTIFY_ENUM_DIR else SMBError
    err = r["errno"] or _errno.EIO
    raise _exception_class(err, base)(err, r["message"] or f"status 0x{r['status']:08x}", r["status"])


OplockBreak = _namedtuple("OplockBreak", "file_id level")
OplockBreak.__doc__ = """The server is taking back an oplock. `level` is the oplock level you may keep (OPLOCK_NONE or
OPLOCK_II). libsmb2 acknowledges oplock breaks itself right away, so you cannot delay that."""

LeaseBreak = _namedtuple("LeaseBreak", "lease_key current_state new_state epoch flags reason access_mask_hint "
                                       "share_mask_hint ack_required")
LeaseBreak.__doc__ = """The server is reducing a lease from `current_state` to `new_state` (LEASE_* bits). When
`ack_required` is true the server waits for an acknowledgement: it is sent for you unless break_policy is "manual",
in which case call Session.ack_lease_break(lease_key, state) after flushing whatever you cached."""

_BREAK_POLICIES = {"release": 0, "accept": 1, "manual": 2}


class Request:
    """One outstanding request. Nothing happens on the wire until the session is serviced:
    call wait() / result(), or Session.poll()."""

    def __init__(self, session: "Session", request_id: int, convert):
        self._session = session
        self._id = request_id
        self._convert = convert
        self._result = None
        self._taken = False

    @property
    def id(self) -> int:
        return self._id

    @property
    def done(self) -> bool:
        return self._taken or self._session.is_done(self._id)

    def wait(self, timeout: Optional[float] = None) -> bool:
        """Service the session until this request completes. timeout is in seconds (None = forever)."""
        if self._taken:
            return True
        return self._session.wait(self._id, -1 if timeout is None else int(timeout * 1000))

    def result(self, timeout: Optional[float] = None):
        """Wait, then return the converted reply or raise SMBError. Raises TimeoutError on timeout."""
        if not self._taken:
            if not self.wait(timeout):
                raise TimeoutError("request did not complete in time")
            self._result = self._session.take(self._id)
            self._taken = True
        return self._finish(self._result)

    def _finish(self, r: dict):
        """Turn a taken result dict into the value, or raise the matching SMBError."""
        if r["status"] != 0:
            _raise(r)
        return self._convert(r)

    def cancel(self) -> None:
        """Ask the server to cancel. The request still completes, normally with STATUS_CANCELLED."""
        if not self._taken and not self._session.is_done(self._id):
            self._session.submit_cancel(self._id)


class Session(_Session):
    """An SMB2/3 session on one share.

        with Session() as s:
            s.connect("server.example.com", "share", "user", "password")
            h = s.create("hello.txt", desired_access=GENERIC_READ, disposition=FILE_OPEN)
            s.close(h.file_id)
    """

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.disconnect()
        return False

    _SIGNING = {False: 0, "off": 0, True: 1, "enabled": 1, "required": 2}
    _ENCRYPTION = {None: 0, "auto": 0, False: 1, "off": 1, "required": 2, True: 2}

    def connect(self, server, share, user, password, domain="", signing=True, timeout=0, encryption="auto"):
        """Connect to //server/share.

        signing:    "off" | "enabled" (default; used if the server asks) | "required" (fail instead of going
                    unsigned). True/False mean "enabled"/"off".
        encryption: "auto" (default; SMB 3 encryption is used when the server or share demands it) | "off"
                    (never; fails against a server/share that mandates it) | "required" (SMB 3 encryption or
                    fail). True/False mean "required"/"off".
        """
        try:
            sign_mode = self._SIGNING[signing]
            enc_mode = self._ENCRYPTION[encryption]
        except (KeyError, TypeError):
            raise ValueError("signing must be 'off', 'enabled' or 'required'; "
                             "encryption must be 'auto', 'off' or 'required'") from None
        self._signing_policy = ("off", "enabled", "required")[sign_mode]
        self._encryption_policy = ("auto", "off", "required")[enc_mode]
        super().connect(server, share, user, password, domain, sign_mode, enc_mode, timeout)

    @property
    def signing_policy(self) -> str:
        """The signing mode requested at connect(): "off", "enabled" or "required"."""
        return getattr(self, "_signing_policy", "enabled")

    @property
    def encryption_policy(self) -> str:
        """The encryption mode requested at connect(): "auto", "off" or "required"."""
        return getattr(self, "_encryption_policy", "auto")

    # ------------------------------------------------------------------ create / close
    def create_async(self, path: str = "", *, desired_access: int = constants.FILE_READ_DATA | constants.FILE_READ_ATTRIBUTES,
                     file_attributes: int = 0, share_access: int = constants.FILE_SHARE_ALL,
                     disposition: int = constants.FILE_OPEN, options: int = 0,
                     oplock: int = constants.OPLOCK_NONE, impersonation: int = 2,
                     contexts: Union[bytes, "createctx.ContextBuilder", None] = None,
                     lease_state: Optional[int] = None, lease_key: Optional[bytes] = None,
                     lease_version: int = 2) -> Request:
        """Queue a CREATE. `contexts` is encoded bytes or a ContextBuilder.

        lease_state asks for a lease (LeaseState flags). It sets oplock to OPLOCK_LEASE and adds the lease
        context to `contexts` for you; lease_key is its 16-byte key (random if omitted; the granted key is in
        result.lease.key); use lease_version=1 against a server limited to SMB 2.1. It cannot be combined with
        a real oplock level or with a lease already in `contexts`."""
        if lease_state is None:
            if lease_key is not None:
                raise ValueError("lease_key needs lease_state")
        else:
            if oplock not in (constants.OPLOCK_NONE, constants.OPLOCK_LEASE):
                raise ValueError("lease_state cannot be combined with an oplock level; leave oplock unset")
            contexts, _ = leases.add_lease(contexts, lease_key, lease_state, lease_version)
            oplock = constants.OPLOCK_LEASE
        if isinstance(contexts, createctx.ContextBuilder):
            contexts = contexts.build()
        rid = self.submit_create(_smb_path(path), desired_access, file_attributes, share_access, disposition,
                                 options, oplock, impersonation, bytes(contexts or b""))
        return Request(self, rid, lambda r: CreateResult(
            r["file_id"], r["create_action"], r["oplock_level"], r["flags"], r["creation_time"],
            r["last_access_time"], r["last_write_time"], r["change_time"], r["allocation_size"],
            r["end_of_file"], r["file_attributes"], r["contexts"]))

    def create(self, path: str = "", *, timeout: Optional[float] = None, **kwargs) -> CreateResult:
        """Blocking CREATE. See create_async for the keyword arguments."""
        return self.create_async(path, **kwargs).result(timeout)

    def open_directory(self, path: str = "") -> CreateResult:
        """Open a directory handle (the share root by default), for notify or listing."""
        return self.create(path, desired_access=constants.FILE_LIST_DIRECTORY | constants.FILE_READ_ATTRIBUTES
                           | constants.SYNCHRONIZE, options=constants.FILE_DIRECTORY_FILE)

    def close_async(self, file_id: bytes) -> Request:
        return Request(self, self.submit_close(file_id, 0), lambda r: None)

    def close(self, file_id: bytes, timeout: Optional[float] = None) -> None:
        """CLOSE a handle returned by create(). (disconnect() closes the whole session.)"""
        self.close_async(file_id).result(timeout)

    # ------------------------------------------------------------------ change notify
    def notify_async(self, file_id: bytes, *, filter: int = constants.NOTIFY_CHANGE_ALL, watch_tree: bool = False,
                     output_len: int = 65536) -> Request:
        """Queue CHANGE_NOTIFY on a directory handle. Completes when something changes.
        Note: a session timeout set with set_timeout() also applies to this request."""
        rid = self.submit_notify(file_id, constants.WATCH_TREE if watch_tree else 0, filter, output_len)
        return Request(self, rid, lambda r: [Change(a, n) for a, n in r["changes"]])

    def notify(self, file_id: bytes, *, timeout: Optional[float] = None, **kwargs) -> List[Change]:
        """Wait for changes on a directory handle. Returns [] on timeout, after cancelling the request.
        Raises NotifyOverflow if the server's buffer overflowed (re-list the directory)."""
        req = self.notify_async(file_id, **kwargs)
        if req.wait(timeout):
            return req.result()
        req.cancel()
        req.wait(5)                       # let the CANCELLED reply arrive so the id is released
        try:
            req.result(0)
        except SMBError as e:
            if e.nt_status != constants.STATUS_CANCELLED:
                raise
        return []

    # ------------------------------------------------------------------ ioctl
    def ioctl_async(self, file_id: bytes, ctl_code: int, data: bytes = b"", *, max_output: int = 0,
                    fsctl: bool = True) -> Request:
        """Queue an IOCTL/FSCTL. max_output=0 lets libsmb2 choose; it never sends exactly 0 (see README)."""
        rid = self.submit_ioctl(file_id, ctl_code, bytes(data), max_output, constants.IOCTL_IS_FSCTL if fsctl else 0)
        return Request(self, rid, lambda r: r["output"])

    def ioctl(self, file_id: bytes, ctl_code: int, data: bytes = b"", *, timeout: Optional[float] = None, **kw) -> bytes:
        """Blocking IOCTL. Returns the output buffer."""
        return self.ioctl_async(file_id, ctl_code, data, **kw).result(timeout)

    def request_resiliency(self, file_id: bytes, timeout_ms: int = 30000) -> None:
        """FSCTL_LMR_REQUEST_RESILIENCY: ask the server to keep the handle for timeout_ms after a network drop.
        Samba does not implement this FSCTL (it answers INVALID_DEVICE_REQUEST); Windows does."""
        self.ioctl(file_id, constants.FSCTL_LMR_REQUEST_RESILIENCY, _struct.pack("<II", timeout_ms, 0))

    # ------------------------------------------------------------------ lock
    def lock_async(self, file_id: bytes, locks: Iterable[Tuple[int, int, int]], *, sequence_number: int = 0,
                   sequence_index: int = 0) -> Request:
        """Queue LOCK. locks is [(offset, length, flags)]; flags are LOCKFLAG_* (shared or exclusive, optionally
        FAIL_IMMEDIATELY; UNLOCK must not be mixed with the others)."""
        return Request(self, self.submit_lock(file_id, list(locks), sequence_number, sequence_index), lambda r: None)

    def lock(self, file_id: bytes, locks: Iterable[Tuple[int, int, int]], *, timeout: Optional[float] = None, **kw) -> None:
        self.lock_async(file_id, locks, **kw).result(timeout)

    def unlock_async(self, file_id: bytes, ranges: Iterable[Tuple[int, int]]) -> Request:
        return self.lock_async(file_id, [(o, n, constants.LOCKFLAG_UNLOCK) for o, n in ranges])

    def unlock(self, file_id: bytes, ranges: Iterable[Tuple[int, int]], *, timeout: Optional[float] = None) -> None:
        """Release byte ranges given as [(offset, length)]."""
        self.unlock_async(file_id, ranges).result(timeout)

    # ------------------------------------------------------------------ query / set info
    def query_info_async(self, file_id: bytes, info_class: int = constants.FILE_ALL_INFORMATION, *,
                         info_type: int = constants.INFO_FILE, output_len: int = 65536) -> Request:
        """Queue QUERY_INFO. Only the classes libsmb2 can decode are accepted (ValueError otherwise):
        INFO_FILE: BASIC, STANDARD, POSITION, ALL, NETWORK_OPEN.
        INFO_FILESYSTEM: FS_VOLUME, FS_SIZE, FS_DEVICE, FS_ATTRIBUTE, FS_FULL_SIZE."""
        rid = self.submit_query_info(file_id, info_type, info_class, output_len)
        return Request(self, rid, lambda r: r["info"])

    def query_info(self, file_id: bytes, info_class: int = constants.FILE_ALL_INFORMATION, *,
                   info_type: int = constants.INFO_FILE, output_len: int = 65536,
                   timeout: Optional[float] = None) -> dict:
        """Blocking QUERY_INFO. Returns a dict of the decoded fields. Times are raw FILETIME values
        (use unix_from_filetime)."""
        return self.query_info_async(file_id, info_class, info_type=info_type, output_len=output_len).result(timeout)

    def query_fs_info(self, file_id: bytes, info_class: int = constants.FS_SIZE_INFORMATION, **kw) -> dict:
        """QUERY_INFO of the share's filesystem (size, volume label, attributes, ...) via any open handle."""
        return self.query_info(file_id, info_class, info_type=constants.INFO_FILESYSTEM, **kw)

    def set_times_async(self, file_id: bytes, *, creation: Optional[float] = None, access: Optional[float] = None,
                        write: Optional[float] = None, change: Optional[float] = None,
                        attributes: int = 0) -> Request:
        ft = lambda t: 0 if t is None else filetime_from_unix(t)  # noqa: E731
        rid = self.submit_set_basic(file_id, ft(creation), ft(access), ft(write), ft(change), attributes)
        return Request(self, rid, lambda r: None)

    def set_times(self, file_id: bytes, *, timeout: Optional[float] = None, **kw) -> None:
        """SET_INFO basic information. Keyword arguments creation, access, write and change are Unix seconds;
        None leaves a time unchanged. attributes=0 leaves the attributes unchanged.
        Needs FILE_WRITE_ATTRIBUTES access."""
        self.set_times_async(file_id, **kw).result(timeout)

    def set_end_of_file_async(self, file_id: bytes, size: int) -> Request:
        return Request(self, self.submit_set_eof(file_id, size), lambda r: None)

    def set_end_of_file(self, file_id: bytes, size: int, timeout: Optional[float] = None) -> None:
        """Truncate or extend a file. Needs FILE_WRITE_DATA access."""
        self.set_end_of_file_async(file_id, size).result(timeout)

    def set_delete_on_close_async(self, file_id: bytes, delete: bool = True) -> Request:
        return Request(self, self.submit_set_disposition(file_id, delete), lambda r: None)

    def set_delete_on_close(self, file_id: bytes, delete: bool = True, timeout: Optional[float] = None) -> None:
        """Mark the file (or empty directory) for deletion when the last handle closes. Needs DELETE access."""
        self.set_delete_on_close_async(file_id, delete).result(timeout)

    def rename_handle_async(self, file_id: bytes, new_path: str, *, replace: bool = False) -> Request:
        return Request(self, self.submit_set_name(file_id, _smb_path(new_path), replace, False), lambda r: None)

    def rename_handle(self, file_id: bytes, new_path: str, *, replace: bool = False,
                      timeout: Optional[float] = None) -> None:
        """Rename or move the open file or directory. new_path is relative to the share root.
        The handle must have been opened with DELETE access."""
        self.rename_handle_async(file_id, new_path, replace=replace).result(timeout)

    def link_handle_async(self, file_id: bytes, new_path: str, *, replace: bool = False) -> Request:
        return Request(self, self.submit_set_name(file_id, _smb_path(new_path), replace, True), lambda r: None)

    def link_handle(self, file_id: bytes, new_path: str, *, replace: bool = False,
                    timeout: Optional[float] = None) -> None:
        """Create a hard link to the open file. Not every server or filesystem supports this."""
        self.link_handle_async(file_id, new_path, replace=replace).result(timeout)

    # ------------------------------------------------------------------ security descriptors
    def query_security_async(self, file_id: bytes,
                             security_information: int = security_descriptor.QUERYABLE, *,
                             output_len: int = 65536) -> Request:
        """Queue QUERY_INFO for the security descriptor. security_information combines
        OWNER_, GROUP_ and DACL_SECURITY_INFORMATION (default: all three); anything else raises ValueError."""
        info = security_descriptor.check_security_information(security_information)
        rid = self.submit_query_security(file_id, info, output_len)
        return Request(self, rid, lambda r: security_descriptor.from_native(r["descriptor"]))

    def query_security(self, file_id: bytes, security_information: int = security_descriptor.QUERYABLE, *,
                       output_len: int = 65536, timeout: Optional[float] = None) -> SecurityDescriptor:
        """Blocking query of the owner, group and/or DACL. The handle needs READ_CONTROL."""
        return self.query_security_async(file_id, security_information, output_len=output_len).result(timeout)

    def set_security_async(self, file_id: bytes, security_information: int,
                           descriptor: SecurityDescriptor) -> Request:
        """Queue SET_INFO of the parts of `descriptor` named in security_information. The descriptor is
        validated first (ValueError / TypeError); see libsmb2.security_descriptor."""
        native = security_descriptor.to_native(descriptor, security_information)
        rid = self.submit_set_security(file_id, security_information, native)
        return Request(self, rid, lambda r: None)

    def set_security(self, file_id: bytes, security_information: int, descriptor: SecurityDescriptor, *,
                     timeout: Optional[float] = None) -> None:
        """Blocking set of the owner, group and/or DACL. Setting the DACL needs WRITE_DAC on the handle,
        the owner or group WRITE_OWNER."""
        self.set_security_async(file_id, security_information, descriptor).result(timeout)

    # ------------------------------------------------------------------ query directory
    def query_directory_async(self, file_id: bytes, pattern: str = "*", *,
                              info_class: int = constants.FILE_ID_BOTH_DIRECTORY_INFORMATION, flags: int = 0,
                              output_len: int = 65536, file_index: int = 0) -> Request:
        """Queue one QUERY_DIRECTORY call. The Request returns the raw reply buffer
        (decode with decode_directory_buffer). A directory needs several calls; see query_directory."""
        rid = self.submit_query_dir(file_id, info_class, flags, pattern, output_len, file_index)
        return Request(self, rid, lambda r: r["buffer"])

    def query_directory(self, file_id: bytes, pattern: str = "*", *,
                        info_class: int = constants.FILE_ID_BOTH_DIRECTORY_INFORMATION, skip_dots: bool = True,
                        output_len: int = 65536, timeout: Optional[float] = None) -> List[DirEntry]:
        """List a directory handle (see open_directory), following the server's paging until it is done.
        pattern is a wildcard such as '*' or '*.txt'. '.' and '..' are dropped unless skip_dots=False."""
        entries: List[DirEntry] = []
        flags = constants.QUERY_RESTART_SCANS
        while True:
            try:
                buf = self.query_directory_async(file_id, pattern, info_class=info_class, flags=flags,
                                                 output_len=output_len).result(timeout)
            except SMBError as e:
                if e.nt_status in (constants.STATUS_NO_MORE_FILES, constants.STATUS_NO_SUCH_FILE):
                    break
                raise
            if not buf:
                break
            entries.extend(decode_directory_buffer(buf, info_class))
            flags = 0
        if skip_dots:
            entries = [e for e in entries if e.name not in (".", "..")]
        return entries

    # ------------------------------------------------------------------ read / write / flush
    def read_async(self, file_id: bytes, offset: int, length: int) -> Request:
        """Queue one READ of at most max_read_size() bytes. The result may be shorter than asked."""
        return Request(self, self.submit_read(file_id, offset, length), lambda r: r["data"])

    def read(self, file_id: bytes, offset: int, length: int, *, timeout: Optional[float] = None) -> bytes:
        """One READ request. Returns b'' at end of file. May return fewer bytes than asked: use
        read_range to get exactly `length` bytes (or up to end of file)."""
        try:
            return self.read_async(file_id, offset, length).result(timeout)
        except SMBError as e:
            if e.nt_status == constants.STATUS_END_OF_FILE:
                return b""
            raise

    def write_async(self, file_id: bytes, offset: int, data: bytes, *, write_through: bool = False) -> Request:
        """Queue one WRITE of at most max_write_size() bytes. The result is the number of bytes written."""
        return Request(self, self.submit_write(file_id, offset, bytes(data), 1 if write_through else 0),
                       lambda r: r["count"])

    def write(self, file_id: bytes, offset: int, data: bytes, *, write_through: bool = False,
              timeout: Optional[float] = None) -> int:
        """One WRITE request. May write fewer bytes than given: use write_range to write all of them."""
        return self.write_async(file_id, offset, data, write_through=write_through).result(timeout)

    def flush_async(self, file_id: bytes) -> Request:
        return Request(self, self.submit_flush(file_id), lambda r: None)

    def flush(self, file_id: bytes, timeout: Optional[float] = None) -> None:
        """Ask the server to flush the file to stable storage (needs write access)."""
        self.flush_async(file_id).result(timeout)

    def io_chunk_sizes(self) -> Tuple[int, int]:
        """(read, write) request sizes used by read_range and write_range. 1 MiB (or the negotiated
        maximum) when the server supports multi-credit requests (SMB 2.1 and later), else 64 KiB."""
        if self.dialect() > 0x0202:
            return min(self.max_read_size(), 1 << 20), min(self.max_write_size(), 1 << 20)
        return min(self.max_read_size(), 65536), min(self.max_write_size(), 65536)

    @staticmethod
    def _drain(inflight) -> None:
        for req, *_ in inflight:
            try:
                req.result()
            except Exception:
                pass
        inflight.clear()

    def read_range(self, file_id: bytes, offset: int, length: int, *, chunk: Optional[int] = None,
                   window: int = 8, timeout: Optional[float] = None) -> bytes:
        """Read `length` bytes starting at `offset`, or fewer if the file ends first. The range is split
        into up to `window` pipelined requests of `chunk` bytes."""
        if length < 0 or offset < 0:
            raise ValueError("offset and length must be non-negative")
        chunk = chunk or self.io_chunk_sizes()[0]
        end = offset + length
        out = bytearray()
        inflight = _deque()
        next_off = offset
        at_eof = False
        try:
            while True:
                while not at_eof and len(inflight) < window and next_off < end:
                    ask = min(chunk, end - next_off)
                    inflight.append((self.read_async(file_id, next_off, ask), next_off, ask))
                    next_off += ask
                if not inflight:
                    break
                req, off, ask = inflight.popleft()
                try:
                    data = req.result(timeout)
                except SMBError as e:
                    if e.nt_status != constants.STATUS_END_OF_FILE:
                        raise
                    data = b""
                if not data:
                    at_eof = True
                    self._drain(inflight)
                    break
                out += data
                if len(data) < ask:
                    # Short read: end of file, or the server caps request size. Later requests were
                    # for offsets past the gap, so drop them and continue from where the data stopped.
                    self._drain(inflight)
                    next_off = off + len(data)
                    chunk = max(len(data), 4096)
        except BaseException:
            self._drain(inflight)
            raise
        return bytes(out)

    def write_range(self, file_id: bytes, offset: int, data: bytes, *, chunk: Optional[int] = None,
                    window: int = 8, write_through: bool = False, timeout: Optional[float] = None) -> int:
        """Write all of `data` at `offset` using up to `window` pipelined requests. Returns len(data)."""
        data = bytes(data)
        total = len(data)
        chunk = chunk or self.io_chunk_sizes()[1]
        inflight = _deque()
        next_pos = 0
        try:
            while next_pos < total or inflight:
                while len(inflight) < window and next_pos < total:
                    n = min(chunk, total - next_pos)
                    inflight.append((self.write_async(file_id, offset + next_pos, data[next_pos:next_pos + n],
                                                      write_through=write_through), next_pos, n))
                    next_pos += n
                req, at, n = inflight.popleft()
                count = req.result(timeout)
                if count < n:
                    if count == 0:
                        raise SMBError(_errno.EIO, "server wrote 0 bytes")
                    # Short write: resend the rest from where it stopped, with smaller requests.
                    self._drain(inflight)
                    next_pos = at + count
                    chunk = max(count, 4096)
        except BaseException:
            self._drain(inflight)
            raise
        return total

    # ------------------------------------------------------------------ open()
    def open(self, path: str, mode: str = "rb", buffering: int = -1, encoding: Optional[str] = None,
             errors: Optional[str] = None, newline: Optional[str] = None, *,
             share_access: int = constants.FILE_SHARE_ALL, contexts=None):
        """Open a remote file like the builtin open(). Modes: r, w, a, x, each with optional + and b/t.

            with s.open("log.txt", "a") as f:
                f.write("hello\n")
            with s.open("big.bin", "rb") as f:
                shutil.copyfileobj(f, out)

        buffering=0 returns the unbuffered SMBFile (binary only); otherwise it is wrapped in a buffered
        reader/writer sized to the request size, and in a TextIOWrapper for text modes. `file.file_id`
        (on the raw object: `f.raw.file_id` when buffered) gives the handle for raw requests."""
        kind, readable, writable, binary = files.parse_mode(mode)
        if buffering == 0 and not binary:
            raise ValueError("can't have unbuffered text I/O")
        h = self.create(path, desired_access=files.access_for(readable, writable), share_access=share_access,
                        disposition=files.DISPOSITION[kind], options=constants.FILE_NON_DIRECTORY_FILE,
                        contexts=contexts)
        try:
            raw = SMBFile(self, h.file_id, name=path, mode=mode, readable=readable, writable=writable,
                          append=(kind == "a"))
        except BaseException:
            self.close(h.file_id)
            raise
        if buffering == 0:
            return raw
        size = buffering if buffering > 1 else self.io_chunk_sizes()[0]
        if readable and writable:
            buffered = _io.BufferedRandom(raw, size)
        elif writable:
            buffered = _io.BufferedWriter(raw, size)
        else:
            buffered = _io.BufferedReader(raw, size)
        if binary:
            return buffered
        return _io.TextIOWrapper(buffered, encoding, errors, newline, line_buffering=(buffering == 1))

    # ------------------------------------------------------------------ misc
    # ------------------------------------------------------------------ oplock / lease breaks
    @property
    def break_policy(self) -> str:
        """How oplock/lease breaks are acknowledged: "release" (default; give up all caching), "accept" (keep what
        the server still allows) or "manual" (leases only: you call ack_lease_break; oplock breaks are still
        acknowledged by libsmb2, with "release")."""
        return ("release", "accept", "manual")[_Session.break_policy.fget(self)]

    @break_policy.setter
    def break_policy(self, value: str) -> None:
        try:
            _Session.break_policy.fset(self, _BREAK_POLICIES[value])
        except KeyError:
            raise ValueError("break_policy must be 'release', 'accept' or 'manual'") from None

    def take_breaks(self) -> list:
        """Break notifications received since the last call, oldest first (OplockBreak / LeaseBreak). They arrive
        while the session is serviced: inside wait()/result() or poll(). Use poll_breaks() to wait for one."""
        out = []
        for d in super().take_breaks():
            if d["type"] == "lease":
                out.append(LeaseBreak(d["lease_key"], d["current_state"], d["new_state"], d["epoch"], d["flags"],
                                      d["reason"], d["access_mask_hint"], d["share_mask_hint"],
                                      bool(d["flags"] & 0x01)))
            else:
                out.append(OplockBreak(d["file_id"], d["level"]))
        return out

    def poll_breaks(self, timeout: float = 0.0) -> list:
        """Service the session for up to `timeout` seconds and return any break notifications."""
        self.poll(int(timeout * 1000))
        return self.take_breaks()

    def ack_lease_break_async(self, lease_key: bytes, state: int = constants.LEASE_NONE) -> Request:
        """Queue the acknowledgement of a lease break. `state` is what you keep; it must not exceed the
        notification's new_state."""
        return Request(self, self.submit_lease_break_ack(bytes(lease_key), state), lambda r: None)

    def ack_lease_break(self, lease_key: bytes, state: int = constants.LEASE_NONE,
                        timeout: Optional[float] = None) -> None:
        self.ack_lease_break_async(lease_key, state).result(timeout)

    def echo_async(self) -> Request:
        return Request(self, self.submit_echo(), lambda r: None)

    def echo(self, timeout: Optional[float] = None) -> None:
        """Round trip to the server (keep-alive)."""
        self.echo_async().result(timeout)
