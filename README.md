# libsmb2-python

Python bindings for [libsmb2](https://github.com/sahlberg/libsmb2), the SMB2/3 client library.
Built with pybind11 and scikit-build-core. libsmb2 is pinned as a git submodule at an unmodified
upstream release (v7.0.0) and linked statically, so the wheel has no separate `libsmb2.so`.

* **File helpers**: `read_file`, `write_file`, `stat`, `listdir`, `mkdir`, `rmdir`, `unlink`, `rename`.
* **Raw requests**: `create` (with create contexts), `close`, `notify` (change notify), `ioctl`, `lock`,
  `echo`, `query_info` / `query_fs_info`, `set_times`, `set_end_of_file`, `set_delete_on_close`,
  `rename_handle`, `link_handle`, `query_directory` and `query_security` / `set_security`, each blocking or
  as a cancellable `Request`.
* **Create contexts**: leases, durable handles, maximal access, query-on-disk-id and more, encoded and
  decoded in `libsmb2.createctx`.

Platform: Linux, macOS and other POSIX systems (the service loop uses `poll(2)`). Python 3.9 or newer.

## Install

Prebuilt wheels are published for Linux x86_64, i686 and aarch64, Windows AMD64 and macOS arm64 (Apple silicon), CPython 3.8 to
3.15: `pip install libsmb2`. Elsewhere pip builds from the source distribution, which needs the tools below.

Building from source:

```bash
git clone --recursive git@github.com:<you>/libsmb2-python.git
cd libsmb2-python
python3 install.py --test        # checks tools, builds into .venv, runs the tests
source .venv/bin/activate
```

`install.py` needs `git`, `cmake`, a C++ compiler and the Python headers
(`sudo apt install build-essential cmake python3-dev` on Debian/Ubuntu; on macOS
`xcode-select --install` and `brew install cmake`). Forgot `--recursive`? Run
`git submodule update --init --recursive`.

Manual install: `pip install .` inside a virtualenv.

## Oplock and lease breaks

A server can take back caching rights (an oplock or a lease) whenever another client wants the file. The break
arrives while the session is serviced, that is inside `result()`/`wait()` or `poll()`.

```python
s.break_policy = "manual"                       # "release" (default) | "accept" | "manual"
h = s.create(path, oplock=libsmb2.OPLOCK_LEASE,
             contexts=ContextBuilder().lease(key, LEASE_READ_CACHING | LEASE_WRITE_CACHING))
for ev in s.poll_breaks(timeout=5):             # services the session for up to 5 s
    if isinstance(ev, libsmb2.LeaseBreak) and ev.ack_required:
        ...flush what you cached...
        s.ack_lease_break(ev.lease_key, ev.new_state)
```

- `LeaseBreak` carries the lease key, the current and new state, the epoch and `ack_required`. `OplockBreak` carries the
  file id and the level you may keep.
- **Acknowledging.** `"release"` gives up all caching, `"accept"` keeps what the server still allows, and `"manual"`
  leaves lease acknowledgements to you (`ack_lease_break`). A lease break the server does not mark as needing an
  acknowledgement is never acknowledged.
- **Oplocks cannot be acknowledged late.** libsmb2 acknowledges an oplock break itself the moment it arrives, so with
  `"manual"` oplocks are released. If you need to flush before acknowledging, use a lease.
- **Encrypted sessions.** Breaks do not work on encrypted sessions. Both Samba and Windows send break notifications
  unencrypted, and the bundled libsmb2 closes the connection when an unencrypted message arrives on an encrypted
  session. This happens with `encryption="required"`, with a share that forces encryption, and with
  `server smb encrypt = required`. The next call raises `OSError: Unencrypted PDU received on an encrypted session`
  (`ConnectionResetError` on Linux, errno 108 on Windows). Use an unencrypted share if you need breaks.
- **asyncio.** `await a.next_break(timeout)` and `async for ev in a.breaks()` watch the connection even when no request is
  outstanding, and `await a.ack_lease_break(key, state)` acknowledges.

## Signing and encryption

```python
s.connect(server, share, user, password,
          signing="required",       # "off" | "enabled" (default) | "required"
          encryption="required")    # "auto" (default) | "off" | "required"
```

- `signing="required"` fails the connection instead of continuing unsigned. `True`/`False` still work and mean `"enabled"`/`"off"`.
- `encryption="required"` demands SMB 3 encryption and fails if the server doesn't negotiate it. `"off"` never uses it, so it fails against a server or share that mandates encryption. `"auto"` keeps libsmb2's default: encryption is used when the server or share demands it.
- `s.signing_policy` and `s.encryption_policy` return what was requested. libsmb2 has no public call to read back whether
  signing or encryption ended up active, so these report the requested policy rather than the negotiated state;
  `s.dialect()` shows the negotiated SMB version.
- `connect()` can be called again on the same `Session` (after `disconnect()` or a failed attempt). Each new attempt
  starts from a fresh libsmb2 context, so settings from an earlier attempt never carry over, for example an
  `encryption="off"` that was rejected. The client GUID and the timeout are kept.

## Quick start

```python
from libsmb2 import Session

with Session() as s:
    s.connect("server.example.com", "share", "user", "password")
    s.write_file("hello.txt", b"hi")
    print(s.read_file("hello.txt"), s.stat("hello.txt")["size"], s.listdir(""))
```

Failures raise `OSError` subclasses with a mapped `errno` (`FileNotFoundError`, `PermissionError`, ...).
Raw requests raise `SMBError`, an `OSError` that also carries `nt_status`.

## Raw requests

```python
from libsmb2 import Session, LeaseState, constants as C, createctx as X

with Session() as s:
    s.connect("server.example.com", "share", "user", "password")

    # CREATE with create contexts: ask for a lease and the maximal access
    ctx = X.ContextBuilder().maximal_access()
    h = s.create("data.bin", desired_access=C.GENERIC_READ | C.GENERIC_WRITE,
                 disposition=C.FILE_OPEN_IF, contexts=ctx,
                 lease_state=LeaseState.READ | LeaseState.HANDLE)   # adds the lease context for you
    lease = h.lease                       # what the server granted; None if no lease was given

    # byte-range lock, then release
    s.lock(h.file_id, [(0, 100, C.LOCKFLAG_EXCLUSIVE | C.LOCKFLAG_FAIL_IMMEDIATELY)])
    s.unlock(h.file_id, [(0, 100)])

    # FSCTL / IOCTL
    resume_key = s.ioctl(h.file_id, 0x00140078, max_output=32)    # FSCTL_SRV_REQUEST_RESUME_KEY
    s.close(h.file_id)

    # change notify on a directory
    d = s.open_directory("")
    for change in s.notify(d.file_id, timeout=30, watch_tree=True):   # [] on timeout
        print(change.action, change.name)
    s.close(d.file_id)
```

### Oplocks and leases

Ask for a lease when you open a file, and read back what the server granted:

```python
from libsmb2 import LeaseState, OplockLevel

h = s.create("data.bin", disposition=C.FILE_OPEN_IF,
             desired_access=C.FILE_READ_DATA | C.FILE_WRITE_DATA,
             lease_state=LeaseState.READ | LeaseState.HANDLE)    # "RH"
if h.oplock_level == OplockLevel.LEASE:
    print(h.lease.state.letters, h.lease.key.hex())             # e.g. "RH", the key it was opened with
```

* `lease_state` sets `oplock` to `OPLOCK_LEASE` and adds the lease context for you. Your own `contexts` are
  kept. Pass `lease_key=` (16 bytes) to share one lease between several opens, or leave it out for a random
  key. `lease_version=1` is for servers limited to SMB 2.1; the default, 2, adds an epoch.
* Servers accept the states R, RW, RH and RWH for files and R, RH for directories. The server may grant less
  than you asked for, or nothing: check `h.lease` (`None` means no lease) and `h.oplock_level`.
* Classic oplocks: pass `oplock=OplockLevel.II`, `.EXCLUSIVE` or `.BATCH`. The granted level is in
  `h.oplock_level`; it can be lower than requested.
* `LeaseState.from_letters("RWH")` and `LeaseState.letters` convert to and from the short Windows form.

### Handle-based file operations

```python
h = s.create("report.txt", desired_access=C.GENERIC_READ | C.GENERIC_WRITE | C.DELETE)

info = s.query_info(h.file_id)                         # FILE_ALL_INFORMATION by default
print(info["end_of_file"], info["name"], libsmb2.unix_from_filetime(info["last_write_time"]))
print(s.query_fs_info(h.file_id)["total_allocation_units"])

s.set_times(h.file_id, write=1_700_000_000.0)          # None leaves a time unchanged
s.set_end_of_file(h.file_id, 0)                        # truncate
s.rename_handle(h.file_id, "archive/report-old.txt")   # needs DELETE access on the handle
s.close(h.file_id)

d = s.open_directory("archive")
for e in s.query_directory(d.file_id, "*.txt"):        # pages through the whole directory
    print(e.name, e.end_of_file, e.file_attributes)
```

`query_info` accepts only the classes libsmb2 can decode: file BASIC, STANDARD, POSITION, ALL and
NETWORK_OPEN, and filesystem VOLUME, SIZE, DEVICE, ATTRIBUTE and FULL_SIZE. Anything else raises
`ValueError`, because libsmb2 would otherwise drop the connection when the reply arrives.
`set_*` covers basic info (times and attributes), end of file, delete-on-close, rename and hard link.
Times in results are raw FILETIME values; convert with `unix_from_filetime`.

### Security descriptors

`query_security` returns the owner, group and DACL of an open handle as a `SecurityDescriptor`, and
`set_security` writes them back. A mask chooses the parts: `OWNER_SECURITY_INFORMATION`,
`GROUP_SECURITY_INFORMATION` and `DACL_SECURITY_INFORMATION` (the query default is all three).

```python
from libsmb2 import Ace, Session, constants as C

h = s.create("report.txt", desired_access=C.READ_CONTROL | C.WRITE_DAC)
sd = s.query_security(h.file_id)                  # owner, group and DACL
print(sd.owner, sd.group)                         # SID strings, e.g. 'S-1-5-21-...-1000'
for ace in sd.dacl:
    print(ace.type, hex(ace.mask), ace.sid)       # ACCESS_ALLOWED_ACE_TYPE, FILE_GENERIC_READ, ...

sd.dacl.append(Ace(C.ACCESS_ALLOWED_ACE_TYPE, 0, C.FILE_GENERIC_READ, "S-1-1-0"))   # Everyone: read
s.set_security(h.file_id, C.DACL_SECURITY_INFORMATION, sd)
s.close(h.file_id)
```

The supported mask flags are `OWNER_SECURITY_INFORMATION`, `GROUP_SECURITY_INFORMATION`, and `DACL_SECURITY_INFORMATION`. The binding validates the mask and descriptor before sending the request.
`dacl=None` represents a missing or NULL DACL. Setting a NULL DACL is rejected. An empty list is accepted and represents a DACL with no ACEs. Use care when replacing a DACL with an empty list.

### File objects

`Session.open()` returns a normal Python file object (`io.RawIOBase`, wrapped in `Buffered*` or
`TextIOWrapper` as the mode requires), so `shutil`, `csv`, `json`, `pickle` and friends just work:

```python
with s.open("logs/app.log", "a", encoding="utf-8") as f:
    f.write("started\n")
with s.open("big.bin", "rb") as f:
    f.seek(1024); chunk = f.read(4096)
```

Modes `r w a x` with `+`, `b` and text options work as in `open()`. Reads and writes are pipelined and
use multi-credit requests on SMB 2.1+. For one-off ranges use `read_range(file_id, offset, length)` and
`write_range(file_id, offset, data)`. `f.file_id` gives the handle for raw calls.

### asyncio

```python
import asyncio
from libsmb2.aio import AsyncSession

async def main():
    async with AsyncSession() as s:
        await s.connect("server", "share", "user", "password")
        await asyncio.gather(*(s.echo() for _ in range(10)))     # requests run concurrently
        data = await s.read_file("report.txt")
        async for changes in s.watch((await s.open_directory("")).file_id):
            print(changes)                                        # None = overflow, re-list

asyncio.run(main())
```

The session socket is registered with the running event loop; `connect()` runs in a worker thread.
Cancelling a task (or `asyncio.wait_for`) sends an SMB2 CANCEL. Use one session from one loop.

### Callback-free raw async

Every raw call has an `_async` form that queues the request and returns a `Request`:

```python
req = s.notify_async(d.file_id, filter=C.NOTIFY_CHANGE_FILE_NAME)
s.write_file("x.txt", b"1")          # other calls keep working; the notify completes meanwhile
changes = req.result(timeout=10)     # waits (GIL released); raises SMBError / TimeoutError
req.cancel()                         # asks the server to cancel; result() then raises STATUS_CANCELLED
```

Nothing is sent until the session is serviced by `Request.wait()` / `result()`, `Session.wait(id, ms)`
or `Session.poll(ms)`. To drive it from your own event loop, register `Session.fileno()` with your
selector and call `poll(0)` when it is readable (or writable while requests are queued).

### Notes

* **One thread per Session.** libsmb2 contexts are not thread safe; a request submitted while another
  thread is inside `smb2_service` raises `RuntimeError`.
* **Timeouts.** `connect(timeout=...)` (seconds) applies to every request, including a pending
  `notify`. Use `timeout=0` (the default) for long watches, or call `set_timeout`.
* **Notify overflow.** If the server's change buffer overflows you get `NotifyOverflow`; list the
  directory again.
* **File paths** may use `/` or `\`; leading separators are dropped; `""` is the share root.
* **Resilient handles.** `request_resiliency()` sends `FSCTL_LMR_REQUEST_RESILIENCY`. Windows Server
  accepts it; Samba 4.23.6 answers `STATUS_INVALID_DEVICE_REQUEST` (tested), and the test suite skips it
  there. Durable handles (`ContextBuilder.durable_v2()` / `reconnect()`) are a separate mechanism that
  Samba does support.
* **Create contexts.** Upstream libsmb2 passes them as raw bytes, so encoding and decoding is done
  in Python (`libsmb2.createctx`). Contexts not covered by a helper can be added with
  `ContextBuilder.add(name, payload)`.

## Examples

`examples/example.py` demonstrates common `Session` operations on a writable SMB share. Run it from the repository root with the virtual environment activated. Replace the connection values with your own.

```bash
SMB_SERVER=127.0.0.1 SMB_SHARE=myshare SMB_USER=alice python examples/example.py
```

## Command-line tools

`utils/` contains small tools built on the `Session` API. They use `smb://[user@]server/share/path` URLs. Set `SMB_USER` or include the username in the URL. The scripts prompt for a password if `SMB_PASSWORD` is unset.

```bash
python utils/smb-ls.py smb://server/share                       # list the share root
python utils/smb-ls.py -l -a smb://alice@server/share/docs      # type, size, mtime; include dot files
python utils/smb-cat.py smb://server/share/docs/notes.txt       # print one or more files
python utils/smb-stat.py smb://server/share/docs/notes.txt      # type, size, links, inode and times
python utils/smb-cp.py notes.txt smb://server/share/docs/       # upload; a directory keeps the name
python utils/smb-cp.py smb://server/share/docs/notes.txt .      # download into the current directory
python utils/smb-cp.py smb://a/share/f smb://b/backup/f         # share to share
```

## Tests

```bash
pytest tests/test_createctx.py tests/test_security_descriptors.py tests/test_leases.py   # offline parts: no server needed
SMB_SERVER=<host> SMB_SHARE=<share> SMB_USER=<user> SMB_PASSWORD=<password> pytest
```

`tests/test_basic.py`, `test_async.py`, `test_files.py`, `test_aio.py` and the live part of `test_security_descriptors.py` are live tests: they skip unless `SMB_SERVER` is set, and also skip when the server cannot be reached.
The `live-tests` GitHub workflow runs them all against a Samba server on the CI runner.
A few tests also skip when the server lacks a feature (leases, resume keys, resiliency).

## Layout

```
python/libsmb2/      the Python package (API, constants, create-context codec)
src/_libsmb2.cpp     the pybind11 extension
third_party/libsmb2  upstream libsmb2 (submodule, unmodified)
third_party/pybind11 pybind11 (submodule)
examples/            a walkthrough of the Session API (example.py)
utils/               command-line tools: smb-ls, smb-cat, smb-stat, smb-cp
tests/  install.py  CMakeLists.txt  pyproject.toml
```

## Credits

These bindings are owned by Rida Shamasneh (<ridahani@gmail.com>). [libsmb2](https://github.com/sahlberg/libsmb2), the C library
they wrap, is the work of Ronnie Sahlberg and its contributors.

Maintainer: Shihnaz Nasser (<shihnaznasser123@gmail.com>).

## License

libsmb2 is LGPL-2.1-or-later and is linked into the extension module, so this package is distributed
under the same license.
