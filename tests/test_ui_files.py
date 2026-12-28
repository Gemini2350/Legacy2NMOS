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


# ---- CORS: a browser controller reads the NMOS APIs from another origin ----

@pytest.fixture
def nmos(tmp_path, monkeypatch):
    import http.client
    from legacy2nmos import config as config_mod
    from legacy2nmos.config import Config
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    e = Engine(Config({"auto_registrar": False, "http_port": port}))
    e.streams["h1"] = {"hash": "h1", "name": "AVIO : 2", "mcast": "239.66.0.47", "port": 5004,
                       "src_ip": "10.0.0.1", "origin": "dante", "registered": True,
                       "external": False, "stale": False, "sender_id": "sender-1",
                       "sdp": "v=0\r\n"}
    server = make_server(e, e.config)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def request(method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(method, path, headers=headers or {})
        r = conn.getresponse()
        body = r.read()
        conn.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, body
    yield request
    server.shutdown()
    server.server_close()


def test_nmos_apis_carry_cors_headers(nmos):
    # every answer of an NMOS API, found or not
    for path in ("/x-nmos/node/v1.3/senders/", "/x-nmos/connection/v1.1/single/senders/",
                 "/x-nmos/connection/v1.1/single/receivers/no-such/staged/",
                 "/x-manifest/senders/no-such/manifest"):
        status, headers, _ = nmos("GET", path, {"Origin": "http://registry.example:8010"})
        assert headers.get("access-control-allow-origin") == "*", (path, status)
    # the pre-flight a browser sends before its PATCH to .../staged
    status, headers, body = nmos("OPTIONS", "/x-nmos/connection/v1.1/single/senders/x/staged/", {
        "Origin": "http://registry.example:8010", "Access-Control-Request-Method": "PATCH",
        "Access-Control-Request-Headers": "content-type"})
    assert status == 200 and body == b""
    assert headers["access-control-allow-origin"] == "*"
    assert "PATCH" in headers["access-control-allow-methods"]
    assert headers["access-control-allow-headers"] == "content-type"
    # the gateway's own API and page are not opened to other origins
    for method, path in (("GET", "/api/state"), ("GET", "/"), ("OPTIONS", "/api/config")):
        status, headers, _ = nmos(method, path, {"Origin": "http://evil.example"})
        assert "access-control-allow-origin" not in headers, path
    assert nmos("OPTIONS", "/api/config")[0] == 404


def test_connection_api_base_paths(nmos):
    import json
    for path, listing in (("/x-nmos/", ["node/", "connection/", "channelmapping/", "annotation/"]),
                          ("/x-nmos/channelmapping/", ["v1.0/"]),
                          ("/x-nmos/channelmapping/v1.0/", ["inputs/", "outputs/", "map/", "io/"]),
                          ("/x-nmos/channelmapping/v1.0/map/", ["activations/", "active/"]),
                          ("/x-nmos/connection/", ["v1.1/"]),
                          ("/x-nmos/connection/v1.1/", ["single/"]),
                          ("/x-nmos/connection/v1.1/single/", ["senders/", "receivers/"]),
                          ("/x-nmos/node/", ["v1.3/"])):
        status, _, body = nmos("GET", path)
        assert status == 200 and json.loads(body) == listing, path
