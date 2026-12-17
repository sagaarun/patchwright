import jwt
import pytest

from app import issue, verify


def test_roundtrip():
    assert verify(issue("alice"))["sub"] == "alice"


def test_tampered_token_rejected():
    token = issue("alice")
    with pytest.raises(jwt.InvalidTokenError):
        verify(token[:-2] + ("AA" if not token.endswith("AA") else "BB"))
