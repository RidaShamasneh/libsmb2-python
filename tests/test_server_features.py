"""The requires_server_feature decorator: skips on a server's 'not supported' answer, never hides other failures."""
import pytest

from libsmb2 import SMBError
from server_features import STATUS_NOT_IMPLEMENTED, requires_server_feature


def test_unsupported_status_becomes_a_skip():
    @requires_server_feature("change_notify")
    def t():
        raise SMBError(22, "STATUS_NOT_IMPLEMENTED", STATUS_NOT_IMPLEMENTED)

    with pytest.raises(pytest.skip.Exception, match="CHANGE_NOTIFY"):
        t()


def test_other_smb_errors_still_fail():
    @requires_server_feature("change_notify")
    def t():
        raise SMBError(13, "STATUS_ACCESS_DENIED", 0xC0000022)

    with pytest.raises(SMBError):
        t()


def test_unencrypted_interim_reply_becomes_a_skip():
    @requires_server_feature("encrypted_interim_replies")
    def t():
        raise ConnectionResetError(104, "Unencrypted PDU received on an encrypted session")

    with pytest.raises(pytest.skip.Exception, match="unencrypted"):
        t()


def test_other_connection_errors_still_fail():
    @requires_server_feature("encrypted_interim_replies")
    def t():
        raise ConnectionResetError(104, "connection is broken")

    with pytest.raises(ConnectionResetError):
        t()


def test_a_feature_does_not_excuse_another_features_error():
    @requires_server_feature("encrypted_interim_replies")
    def t():
        raise SMBError(22, "STATUS_NOT_IMPLEMENTED", STATUS_NOT_IMPLEMENTED)

    with pytest.raises(SMBError):
        t()


def test_passes_through_result_and_arguments():
    @requires_server_feature("change_notify")
    def t(a, b=2):
        return a + b

    assert t(1, b=5) == 6


def test_unknown_feature_is_rejected_at_decoration_time():
    with pytest.raises(ValueError):
        requires_server_feature("no_such_feature")
