"""asyncio interface for libsmb2.

    import asyncio, libsmb2
    from libsmb2.aio import AsyncSession

    async def main():
        async with AsyncSession() as s:
            await s.connect("server", "share", "user", "password")
            await asyncio.gather(*(s.echo() for _ in range(10)))          # requests run concurrently
            data = await s.read_file("report.txt")
            d = await s.open_directory("")
            async for changes in s.watch(d.file_id):                       # change notify as an async iterator
                print(changes)

    asyncio.run(main())

It wraps a regular Session: its socket is registered with the event loop, every request is a Future, and
a one-second timer keeps libsmb2's own request timeouts running. connect() and disconnect() run in a
worker thread, because libsmb2 does them synchronously. Use the session from one event loop only.
Cancelling a task that awaits a request (including via asyncio.wait_for) asks the server to cancel it.
"""
import asyncio
import functools
import select as _select
import threading
from collections import deque
from typing import Dict, List, Optional, Tuple

from . import constants as C
from ._libsmb2 import POLLOUT as _POLLOUT   # the event bit libsmb2 uses on this platform
from . import (DirEntry, NotifyOverflow, Request, Session, SMBError, decode_directory_buffer)
from .files import DISPOSITION, access_for, parse_mode  # noqa: F401  (re-exported helpers)

__all__ = ["AsyncSession"]


class _ThreadWatcher(threading.Thread):
    """Wakes the event loop when the session socket is readable (or writable), for event loops that cannot
    watch sockets themselves, such as Windows' default ProactorEventLoop. The loop does all the real work."""

    def __init__(self, loop, fd, callback, want_write):
        super().__init__(daemon=True, name="libsmb2-socket-watch")
        self._loop, self._fd, self._callback, self._want_write = loop, fd, callback, want_write
        self._halt = threading.Event()

    def run(self):
        while not self._halt.is_set():
            try:
                r, w, _ = _select.select([self._fd], [self._fd] if self._want_write() else [], [], 0.05)
            except (OSError, ValueError):                  # socket closed under us
                break
            if self._halt.is_set():
                break
            if r or w:
                done = threading.Event()
                try:
                    self._loop.call_soon_threadsafe(self._fire, done)
                except RuntimeError:                         # event loop closed
                    break
                done.wait(1.0)                               # let the loop drain the socket before looking again

    def _fire(self, done):
        try:
            if not self._halt.is_set():
                self._callback()
        finally:
            done.set()

    def stop(self):
        # No join: this is called from the loop thread while the watcher may be waiting for the loop, and the
        # thread exits on its own within one select timeout.
        self._halt.set()


class AsyncSession:
    """`watcher` chooses how the socket is watched: "auto" (default) registers it with the event loop and falls
    back to a helper thread when the loop cannot watch sockets (Windows' default ProactorEventLoop); "loop" or
    "thread" force one way."""

    def __init__(self, session: Optional[Session] = None, *, watcher: str = "auto"):
        if watcher not in ("auto", "loop", "thread"):
            raise ValueError("watcher must be 'auto', 'loop' or 'thread'")
        self.session = session if session is not None else Session()
        self._watcher_mode = watcher
        self._thread: Optional[_ThreadWatcher] = None
        self._futs: Dict[int, Tuple[Request, asyncio.Future]] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._fd: Optional[int] = None
        self._writing = False
        self._tick = None
        self._busy = False        # connect()/disconnect() running in a worker thread
        self._break_q: Optional[asyncio.Queue] = None      # created by the first next_break()

    # ------------------------------------------------------------------ lifecycle
    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, *exc) -> bool:
        await self.disconnect()
        return False

    async def connect(self, *args, **kwargs) -> None:
        """Same arguments as Session.connect. Runs in a worker thread."""
        loop = asyncio.get_running_loop()
        self._busy = True
        try:
            await loop.run_in_executor(None, functools.partial(self.session.connect, *args, **kwargs))
        finally:
            self._busy = False

    async def disconnect(self) -> None:
        """Close the session. Requests still outstanding are completed or failed."""
        loop = asyncio.get_running_loop()
        self._unwatch()
        self._busy = True
        try:
            await loop.run_in_executor(None, self.session.disconnect)
        finally:
            self._busy = False
        self._complete_ready()
        for rid, (_req, fut) in list(self._futs.items()):
            if not fut.done():
                fut.set_exception(ConnectionError("session closed"))
        self._futs.clear()
        if self._break_q is not None:
            self._break_q.put_nowait(ConnectionError("session closed"))   # wake whoever waits for a break

    # ------------------------------------------------------------------ event loop plumbing
    def _watch(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            self._unwatch()
            self._loop = loop
        fd = self.session.fileno()
        if self._fd != fd:
            self._unwatch()
            use_thread = self._watcher_mode == "thread"
            if not use_thread:
                try:
                    loop.add_reader(fd, self._on_event)
                except NotImplementedError:
                    if self._watcher_mode == "loop":
                        raise RuntimeError("this event loop cannot watch sockets; use watcher='auto' or 'thread'") from None
                    use_thread = True
            if use_thread:
                self._thread = _ThreadWatcher(loop, fd, self._on_event, lambda: self._writing)
                self._thread.start()
            self._fd = fd
        self._sync_writer()
        if self._tick is None:
            self._tick = loop.call_later(1.0, self._on_tick)

    def _sync_writer(self) -> None:
        if self._fd is None or self._loop is None:
            return
        want = bool(self.session.events() & _POLLOUT)
        if self._thread is not None:                         # the helper thread reads this flag
            self._writing = want
        elif want and not self._writing:
            self._loop.add_writer(self._fd, self._on_event)
            self._writing = True
        elif not want and self._writing:
            self._loop.remove_writer(self._fd)
            self._writing = False

    def _unwatch(self) -> None:
        if self._thread is not None:
            self._thread.stop()
            self._thread = None
        elif self._loop is not None and self._fd is not None:
            try:
                self._loop.remove_reader(self._fd)
                if self._writing:
                    self._loop.remove_writer(self._fd)
            except Exception:
                pass
        self._fd = None
        self._writing = False
        if self._tick is not None:
            self._tick.cancel()
            self._tick = None

    def _on_tick(self) -> None:
        self._tick = None
        if self._futs:
            self._on_event()
            if self._futs and self._tick is None and self._loop is not None:
                self._tick = self._loop.call_later(1.0, self._on_tick)

    def _on_event(self) -> None:
        try:
            self.session.poll(0)
        except BaseException as exc:                      # connection broke: fail everything outstanding
            self._complete_ready()
            self._fail_all(exc)
            if self._break_q is not None:
                self._break_q.put_nowait(exc)               # wake whoever waits for a break
            return
        self._complete_ready()
        self._collect_breaks()
        if self._futs or self._break_q is not None:
            try:
                self._sync_writer()
            except Exception as exc:
                self._fail_all(exc)
        else:
            self._unwatch()

    def _complete_ready(self) -> None:
        for rid in [r for r in self._futs if self.session.is_done(r)]:
            req, fut = self._futs.pop(rid)
            result = self.session.take(rid)
            if fut.done():                                 # awaiter was cancelled: drop the reply
                continue
            try:
                fut.set_result(req._finish(result))
            except Exception as exc:
                fut.set_exception(exc)

    def _collect_breaks(self) -> None:
        if self._break_q is not None:
            for ev in self.session.take_breaks():
                self._break_q.put_nowait(ev)

    def _fail_all(self, exc: BaseException) -> None:
        for rid, (_req, fut) in list(self._futs.items()):
            if not fut.done():
                fut.set_exception(exc if isinstance(exc, Exception) else ConnectionError(str(exc)))
        self._futs.clear()
        self._unwatch()

    def _on_future_done(self, rid: int, fut: asyncio.Future) -> None:
        if fut.cancelled() and rid in self._futs:
            try:
                self.session.submit_cancel(rid)            # tell the server to stop; its reply is dropped
            except Exception:
                pass

    def _submit(self, make) -> asyncio.Future:
        if self._busy:
            raise RuntimeError("session is connecting or disconnecting")
        self._watch()                                       # before queueing: a failure here leaves nothing behind
        req = make()
        fut = asyncio.get_running_loop().create_future()
        self._futs[req.id] = (req, fut)
        fut.add_done_callback(functools.partial(self._on_future_done, req.id))
        self._on_event()                                    # send it now instead of waiting for the next event
        return fut

    async def _call(self, name: str, *args, **kwargs):
        return await self._submit(lambda: getattr(self.session, name + "_async")(*args, **kwargs))

    # ------------------------------------------------------------------ composite operations
    async def next_break(self, timeout: Optional[float] = None):
        """Wait for the next oplock/lease break notification (OplockBreak / LeaseBreak). Returns None if `timeout`
        seconds pass first. The session is watched from the first call on, even with no request outstanding."""
        if self._break_q is None:
            self._break_q = asyncio.Queue()
        self._watch()
        self._collect_breaks()
        try:
            ev = await asyncio.wait_for(self._break_q.get(), timeout)
        except asyncio.TimeoutError:
            return None
        if isinstance(ev, BaseException):
            raise ev if isinstance(ev, Exception) else ConnectionError(str(ev))
        return ev

    async def breaks(self):
        """Async generator of break notifications. Stops when the task is cancelled. Together with
        break_policy = "manual", acknowledge leases with `await ack_lease_break(key, state)`."""
        while True:
            yield await self.next_break()

    async def notify(self, file_id: bytes, *, timeout: Optional[float] = None, **kwargs) -> List:
        """Wait for changes on a directory handle. Returns [] if `timeout` seconds pass first."""
        try:
            return await asyncio.wait_for(self._call("notify", file_id, **kwargs), timeout)
        except asyncio.TimeoutError:
            return []

    async def watch(self, file_id: bytes, **kwargs):
        """Async generator of change lists from a directory handle. Yields None if the server's buffer
        overflowed (re-list the directory). Stops when the task is cancelled or the handle is closed."""
        while True:
            try:
                changes = await self._call("notify", file_id, **kwargs)
            except NotifyOverflow:
                yield None
                continue
            yield changes

    async def query_fs_info(self, file_id: bytes, info_class: int = C.FS_SIZE_INFORMATION, **kwargs) -> dict:
        return await self._call("query_info", file_id, info_class, info_type=C.INFO_FILESYSTEM, **kwargs)

    async def open_directory(self, path: str = ""):
        return await self._call("create", path, desired_access=C.FILE_LIST_DIRECTORY | C.FILE_READ_ATTRIBUTES
                                | C.SYNCHRONIZE, options=C.FILE_DIRECTORY_FILE)

    async def request_resiliency(self, file_id: bytes, timeout_ms: int = 30000) -> None:
        import struct
        await self._call("ioctl", file_id, C.FSCTL_LMR_REQUEST_RESILIENCY, struct.pack("<II", timeout_ms, 0))

    async def query_directory(self, file_id: bytes, pattern: str = "*", *,
                              info_class: int = C.FILE_ID_BOTH_DIRECTORY_INFORMATION, skip_dots: bool = True,
                              output_len: int = 65536) -> List[DirEntry]:
        entries: List[DirEntry] = []
        flags = C.QUERY_RESTART_SCANS
        while True:
            try:
                buf = await self._call("query_directory", file_id, pattern, info_class=info_class, flags=flags,
                                       output_len=output_len)
            except SMBError as e:
                if e.nt_status in (C.STATUS_NO_MORE_FILES, C.STATUS_NO_SUCH_FILE):
                    break
                raise
            if not buf:
                break
            entries.extend(decode_directory_buffer(buf, info_class))
            flags = 0
        if skip_dots:
            entries = [e for e in entries if e.name not in (".", "..")]
        return entries

    async def scandir(self, path: str = "", pattern: str = "*", **kwargs) -> List[DirEntry]:
        """List a directory by path."""
        d = await self.open_directory(path)
        try:
            return await self.query_directory(d.file_id, pattern, **kwargs)
        finally:
            await self.close(d.file_id)

    @staticmethod
    async def _drain(inflight, cancel: bool = False) -> None:
        futs = [f for f, *_ in inflight]
        inflight.clear()
        if cancel:
            for f in futs:
                f.cancel()
        elif futs:
            await asyncio.gather(*futs, return_exceptions=True)

    async def read_range(self, file_id: bytes, offset: int, length: int, *, chunk: Optional[int] = None,
                         window: int = 8) -> bytes:
        """Read `length` bytes at `offset` (fewer at end of file) with pipelined requests."""
        if length < 0 or offset < 0:
            raise ValueError("offset and length must be non-negative")
        chunk = chunk or self.session.io_chunk_sizes()[0]
        end = offset + length
        out = bytearray()
        inflight: deque = deque()
        next_off = offset
        at_eof = False
        try:
            while True:
                while not at_eof and len(inflight) < window and next_off < end:
                    ask = min(chunk, end - next_off)
                    inflight.append((self._submit(functools.partial(self.session.read_async, file_id, next_off, ask)),
                                     next_off, ask))
                    next_off += ask
                if not inflight:
                    break
                fut, off, ask = inflight.popleft()
                try:
                    data = await fut
                except SMBError as e:
                    if e.nt_status != C.STATUS_END_OF_FILE:
                        raise
                    data = b""
                if not data:
                    at_eof = True
                    await self._drain(inflight)
                    break
                out += data
                if len(data) < ask:                          # short read: end of file or server size cap
                    await self._drain(inflight)
                    next_off = off + len(data)
                    chunk = max(len(data), 4096)
        except BaseException:
            await self._drain(inflight, cancel=True)
            raise
        return bytes(out)

    async def write_range(self, file_id: bytes, offset: int, data: bytes, *, chunk: Optional[int] = None,
                          window: int = 8, write_through: bool = False) -> int:
        """Write all of `data` at `offset` with pipelined requests. Returns len(data)."""
        data = bytes(data)
        total = len(data)
        chunk = chunk or self.session.io_chunk_sizes()[1]
        inflight: deque = deque()
        next_pos = 0
        try:
            while next_pos < total or inflight:
                while len(inflight) < window and next_pos < total:
                    n = min(chunk, total - next_pos)
                    part = data[next_pos:next_pos + n]
                    inflight.append((self._submit(functools.partial(
                        self.session.write_async, file_id, offset + next_pos, part, write_through=write_through)),
                        next_pos, n))
                    next_pos += n
                fut, at, n = inflight.popleft()
                count = await fut
                if count < n:
                    if count == 0:
                        raise SMBError(5, "server wrote 0 bytes")
                    await self._drain(inflight)
                    next_pos = at + count
                    chunk = max(count, 4096)
        except BaseException:
            await self._drain(inflight, cancel=True)
            raise
        return total

    async def read_file(self, path: str) -> bytes:
        """Read a whole file."""
        h = await self._call("create", path, desired_access=C.FILE_READ_DATA | C.FILE_READ_ATTRIBUTES,
                             disposition=C.FILE_OPEN, options=C.FILE_NON_DIRECTORY_FILE)
        try:
            size = (await self._call("query_info", h.file_id, C.FILE_STANDARD_INFORMATION))["end_of_file"]
            return await self.read_range(h.file_id, 0, size)
        finally:
            await self.close(h.file_id)

    async def write_file(self, path: str, data: bytes) -> int:
        """Create or replace a file with `data`."""
        h = await self._call("create", path, desired_access=C.FILE_WRITE_DATA | C.FILE_WRITE_ATTRIBUTES
                             | C.FILE_READ_ATTRIBUTES, disposition=C.FILE_OVERWRITE_IF,
                             options=C.FILE_NON_DIRECTORY_FILE)
        try:
            return await self.write_range(h.file_id, 0, data) if data else 0
        finally:
            await self.close(h.file_id)


def _make(name: str):
    async def method(self, *args, **kwargs):
        return await self._call(name, *args, **kwargs)
    method.__name__ = name
    method.__qualname__ = f"AsyncSession.{name}"
    method.__doc__ = f"Awaitable form of Session.{name}_async: waits for the reply and returns its value."
    return method


# One awaitable per single-request operation that Session exposes as <name>_async.
for _name in ("create", "close", "ioctl", "lock", "unlock", "echo", "query_info", "set_times", "set_end_of_file",
              "set_delete_on_close", "rename_handle", "link_handle", "read", "write", "flush", "query_security",
              "set_security", "ack_lease_break"):
    setattr(AsyncSession, _name, _make(_name))
del _name
