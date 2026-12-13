"""The page and its icons, fetched the way a browser does."""

import socket
import threading
import urllib.request

import pytest

from legacy2nmos.httpd import make_server


@pytest.fixture
def fetch():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = make_server(None, {"http_port": port, "port": port})
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def get(path):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
            return r.headers.get("Content-Type"), r.read()
    yield get
    server.shutdown()
    server.server_close()


def test_icons_are_served_where_browsers_look(fetch):
    ctype, body = fetch("/favicon.ico")
    assert ctype in ("image/vnd.microsoft.icon", "image/x-icon")
    assert body[:4] == b"\x00\x00\x01\x00"          # ICO header, type 1 = icon

    ctype, body = fetch("/ui/favicon.svg")
    assert ctype == "image/svg+xml"
    assert b"<svg" in body

    for path in ("/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
        ctype, body = fetch(path)
        assert ctype == "image/png"
        assert body[:8] == b"\x89PNG\r\n\x1a\n"


def test_page_points_at_the_icons(fetch):
    page = fetch("/")[1].decode()
    assert 'href="/favicon.ico"' in page
    assert 'href="/ui/favicon.svg"' in page
    assert 'href="/apple-touch-icon.png"' in page
