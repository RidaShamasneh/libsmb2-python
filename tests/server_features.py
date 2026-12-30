"""Skip a live test when the server does not implement the feature it exercises.

    @requires_server_feature("change_notify")
    def test_something(smb): ...

The test runs normally. If it fails with exactly the error that the feature's "not supported" answer maps to,
the test is reported as skipped instead of failed. Any other failure is still a failure, so a real bug is not
hidden. A feature is only listed here once a server has been seen to answer that way (see FEATURES).
"""
import functools

import pytest

from libsmb2 import SMBError

STATUS_NOT_IMPLEMENTED = 0xC0000002
STATUS_NOT_SUPPORTED = 0xC00000BB

# name -> (why it is skipped, NT statuses that mean "the server does not do this", message fragments of OSErrors
# that mean the same)
FEATURES = {
    # ksmbd answers SMB2 CHANGE_NOTIFY with STATUS_NOT_IMPLEMENTED
    "change_notify": ("server does not implement CHANGE_NOTIFY",
                      {STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED}, ()),
    # ksmbd sends the interim STATUS_PENDING reply to a blocked request unencrypted on an encrypted session,
    # which libsmb2 rightly refuses
    "encrypted_interim_replies": ("server sends interim replies unencrypted on an encrypted session",
                                  set(), ("Unencrypted PDU",)),
}


def _unsupported(feature, exc):
    why, statuses, fragments = FEATURES[feature]
    if isinstance(exc, SMBError):
        return why if exc.nt_status in statuses else None
    if isinstance(exc, OSError) and any(f in str(exc) for f in fragments):
        return why
    return None


def skip_if_unsupported(feature, exc):
    """Skip the running test if `exc` is feature's 'not supported' answer; otherwise return."""
    why = _unsupported(feature, exc)
    if why:
        pytest.skip(f"{why}: {exc}")


def requires_server_feature(*features):
    for f in features:
        if f not in FEATURES:
            raise ValueError(f"unknown server feature {f!r}; known: {sorted(FEATURES)}")

    def decorate(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except OSError as e:                      # SMBError is an OSError
                for f in features:
                    skip_if_unsupported(f, e)
                raise
        return wrapper
    return decorate
