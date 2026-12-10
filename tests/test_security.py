"""Signing / encryption controls. Argument handling is offline; the rest needs a live server."""
import os

import pytest

import libsmb2


def test_defaults_before_connect():
    s = libsmb2.Session()
    assert s.signing_policy == "enabled"
    assert s.encryption_policy == "auto"


@pytest.mark.parametrize("kwargs", [{"signing": "sometimes"}, {"encryption": "maybe"}, {"signing": 7}])
def test_invalid_values_rejected(kwargs):
    s = libsmb2.Session()
    with pytest.raises(ValueError):
        s.connect("203.0.113.1", "share", "u", "p", timeout=1, **kwargs)


def test_policy_recorded_even_if_connect_fails():
    s = libsmb2.Session()
    with pytest.raises(Exception):
        s.connect("203.0.113.1", "share", "u", "p", signing="required", encryption="required", timeout=1)
    assert s.signing_policy == "required"
    assert s.encryption_policy == "required"


@pytest.mark.parametrize("signing,expected", [(True, "enabled"), (False, "off"), ("off", "off"),
                                              ("enabled", "enabled"), ("required", "required")])
def test_signing_spellings(signing, expected):
    s = libsmb2.Session()
    with pytest.raises(Exception):
        s.connect("203.0.113.1", "share", "u", "p", signing=signing, timeout=1)
    assert s.signing_policy == expected


def test_reconnect_keeps_guid_and_timeout_after_failed_attempt():
    s = libsmb2.Session()
    guid = bytes(range(16))
    s.client_guid = guid
    s.set_timeout(1)
    for enc in ("off", "auto", "required"):
        with pytest.raises(Exception):
            s.connect("203.0.113.1", "share", "u", "p", encryption=enc)    # unreachable: fails after ~1 s
        assert s.client_guid == guid
        assert s.encryption_policy == enc


def test_repeated_failed_attempts_leave_session_usable():
    s = libsmb2.Session()
    for _ in range(2):
        with pytest.raises(Exception):
            s.connect("203.0.113.1", "share", "u", "p", timeout=1)
    assert not s.connected


needs_server = pytest.mark.skipif(not os.environ.get("SMB_SERVER"), reason="SMB_SERVER not set")


def _connect(**kw):
    s = libsmb2.Session()
    s.connect(os.environ["SMB_SERVER"], os.environ.get("SMB_SHARE", "share"),
              os.environ.get("SMB_USER", ""), os.environ.get("SMB_PASSWORD", ""), **kw)
    return s


@needs_server
@pytest.mark.parametrize("signing", ["off", "enabled"])
def test_live_signing_modes_connect_and_work(signing):
    s = _connect(signing=signing)
    try:
        h = s.create("", desired_access=libsmb2.FILE_READ_ATTRIBUTES | libsmb2.FILE_LIST_DIRECTORY,
                     options=libsmb2.FILE_DIRECTORY_FILE)
        s.close(h.file_id)
    finally:
        s.disconnect()


@needs_server
def test_live_required_modes_either_work_or_fail_cleanly():
    # A server may or may not support these; what must hold is a clean outcome, never a hang or a crash.
    for kw in ({"signing": "required"}, {"encryption": "required"}, {"encryption": "off"}):
        try:
            s = _connect(timeout=10, **kw)
        except (libsmb2.SMBError, OSError):
            continue
        s.disconnect()


@pytest.mark.skipif(not (os.environ.get("SMB_SERVER") and os.environ.get("SMB_ENCRYPTED_SHARE")),
                    reason="SMB_SERVER and SMB_ENCRYPTED_SHARE (a share that requires encryption) not set")
def test_live_reconnect_with_auto_resets_encryption():
    def connect(s, encryption):
        s.connect(os.environ["SMB_SERVER"], os.environ["SMB_ENCRYPTED_SHARE"], os.environ.get("SMB_USER", ""),
                  os.environ.get("SMB_PASSWORD", ""), timeout=10, encryption=encryption)

    fresh = libsmb2.Session()
    connect(fresh, "auto")                 # a fresh session with "auto" works on this share
    fresh.disconnect()

    s = libsmb2.Session()
    try:
        connect(s, "off")
    except (libsmb2.SMBError, OSError):
        pass                               # expected: the share requires encryption
    else:
        s.disconnect()
        pytest.skip("SMB_ENCRYPTED_SHARE accepted an unencrypted connection; it doesn't require encryption")

    connect(s, "auto")                     # Verify that "auto" works on the same session after the rejected "off" attempt.
    assert s.encryption_policy == "auto"
    s.disconnect()
