from app import app


def test_hello_escapes():
    client = app.test_client()
    assert client.get("/hello/%3Cb%3E").data == b"Hello &lt;b&gt;"
