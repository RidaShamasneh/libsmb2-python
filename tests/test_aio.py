"""Live asyncio tests. Need SMB_SERVER/SMB_SHARE/SMB_USER/SMB_PASSWORD like the other live tests."""
import asyncio
import os
import uuid

import pytest

from libsmb2 import SMBError
from libsmb2.aio import AsyncSession
from server_features import requires_server_feature

SERVER = os.environ.get("SMB_SERVER")
pytestmark = pytest.mark.skipif(not SERVER, reason="SMB_SERVER not set")


def run(coro):
    return asyncio.run(coro)


# "thread" is the fallback used on Windows' default event loop; run the main tests both ways.
WATCHERS = ["auto", "thread"]


async def _connect(watcher="auto"):
    s = AsyncSession(watcher=watcher)
    await s.connect(SERVER, os.environ.get("SMB_SHARE", "testshare"), os.environ.get("SMB_USER", ""),
                    os.environ.get("SMB_PASSWORD", ""), timeout=15)
    return s


@pytest.mark.parametrize("watcher", WATCHERS)
def test_echo_gather(watcher):
    async def main():
        async with await _connect(watcher) as s:
            await asyncio.gather(*(s.echo() for _ in range(20)))
    run(main())


@pytest.mark.parametrize("watcher", WATCHERS)
def test_file_roundtrip(watcher):
    name = f"aio-{uuid.uuid4().hex}.bin"
    data = os.urandom(1_500_000)

    async def main():
        async with await _connect(watcher) as s:
            assert await s.write_file(name, data) == len(data)
            assert await s.read_file(name) == data
            h = await s.create(name, desired_access=0x00010000 | 0x80, disposition=1)
            await s.set_delete_on_close(h.file_id, True)
            await s.close(h.file_id)
            with pytest.raises(FileNotFoundError):
                await s.read_file(name)
    run(main())


def test_scandir():
    name = f"aio-{uuid.uuid4().hex}.txt"

    async def main():
        async with await _connect() as s:
            await s.write_file(name, b"x")
            assert name in [e.name for e in await s.scandir("")]
            h = await s.create(name, desired_access=0x00010000 | 0x80, disposition=1)
            await s.set_delete_on_close(h.file_id, True)
            await s.close(h.file_id)
    run(main())


@requires_server_feature("change_notify")
def test_wait_for_cancels_notify():
    async def main():
        async with await _connect() as s:
            d = await s.open_directory("")
            assert await s.notify(d.file_id, timeout=0.5) == []
            await s.echo()                                  # session still healthy after cancel
            await s.close(d.file_id)
            assert s.session.pending_count() == 0
    run(main())


def test_error_mapping():
    async def main():
        async with await _connect() as s:
            with pytest.raises(FileNotFoundError):
                await s.read_file(f"missing-{uuid.uuid4().hex}")
            with pytest.raises(SMBError):
                await s.close(b"\x00" * 16)
    run(main())
