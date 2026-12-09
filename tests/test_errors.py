"""Error mapping that needs no server."""
import pytest

from libsmb2 import Session


def _refused():
    Session().connect("127.0.0.1:1", "share", "user", "password", timeout=5)   # nothing listens on port 1


def test_connect_refused_maps_to_a_subclass():
    with pytest.raises(ConnectionRefusedError):
        _refused()


def test_error_raised_while_handling_another_exception():
    # Regression: on Python < 3.12 an errno that maps to an OSError subclass raised inside an except or finally
    # block failed with "RuntimeError: pybind11::error_already_set: MISMATCH of original and normalized ...".
    try:
        raise ValueError("being handled")
    except ValueError:
        with pytest.raises(ConnectionRefusedError):
            _refused()
