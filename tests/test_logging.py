"""Logging integration. The first tests are offline; the last needs a live server."""
import logging
import os

import pytest

import libsmb2


def test_logger_is_silent_by_default():
    assert libsmb2.logger.name == "libsmb2"
    assert any(isinstance(h, logging.NullHandler) for h in libsmb2.logger.handlers)


def test_failed_connect_is_logged_without_password(caplog):
    secret = "hunter2-very-secret"
    s = libsmb2.Session()
    with caplog.at_level(logging.DEBUG, logger="libsmb2"):
        with pytest.raises(Exception):
            s.connect("203.0.113.1", "share", "someone", secret, timeout=1)
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "connecting to //203.0.113.1/share as someone" in text
    assert "failed" in text
    assert secret not in text


def test_set_debug_toggles_handler():
    n = len(libsmb2.logger.handlers)
    libsmb2.set_debug(True)
    assert len(libsmb2.logger.handlers) == n + 1
    assert libsmb2.logger.level == logging.DEBUG
    libsmb2.set_debug(False)
    assert len(libsmb2.logger.handlers) == n


def test_take_log_empty_on_fresh_session():
    assert libsmb2.Session().take_log() == []


needs_server = pytest.mark.skipif(not os.environ.get("SMB_SERVER"), reason="SMB_SERVER not set")


@needs_server
def test_live_requests_are_logged(caplog):
    s = libsmb2.Session()
    with caplog.at_level(logging.DEBUG, logger="libsmb2"):
        s.connect(os.environ["SMB_SERVER"], os.environ.get("SMB_SHARE", "share"),
                  os.environ.get("SMB_USER", ""), os.environ.get("SMB_PASSWORD", ""))
        h = s.create("", desired_access=libsmb2.FILE_READ_ATTRIBUTES | libsmb2.FILE_LIST_DIRECTORY,
                     options=libsmb2.FILE_DIRECTORY_FILE)
        s.close(h.file_id)
        s.disconnect()
    msgs = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("connected to") for m in msgs)
    assert any(m.startswith("create #") and "status 0x00000000" in m for m in msgs)
    assert any(m.startswith("close #") for m in msgs)
    assert not any(os.environ.get("SMB_PASSWORD", "\0") in m for m in msgs)
