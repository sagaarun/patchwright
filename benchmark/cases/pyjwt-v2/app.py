import jwt

KEY = "unit-test-signing-key"


def issue(user):
    return jwt.encode({"sub": user}, KEY, algorithm="HS256").decode("utf-8")


def verify(token):
    return jwt.decode(token, KEY)
