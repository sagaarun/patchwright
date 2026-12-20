"""Simulated third-party library for offline end-to-end tests.

Its API depends on the version pinned in requirements.txt, mimicking a real breaking change:
1.x exposes fetch(url); 2.x removed it in favour of request(method, url).
"""
import os
import re

with open(os.path.join(os.path.dirname(__file__), "..", "requirements.txt")) as _f:
    __version__ = re.search(r"fakelib==([\d.]+)", _f.read()).group(1)

if int(__version__.split(".")[0]) < 2:
    def fetch(url):
        return f"GET {url}"
else:
    def request(method, url):
        return f"{method} {url}"


_MAJOR = int(__version__.split(".")[0])


def is_safe_url(url):
    """1.x: the advertised SSRF bug, every scheme is accepted. 2.x: only http(s)."""
    if _MAJOR < 2:
        return True
    return url.startswith(("http://", "https://"))
