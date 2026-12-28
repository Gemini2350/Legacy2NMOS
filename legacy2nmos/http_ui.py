"""The web UI as the HTTP server hands it out: static files, nothing else.

The frontend lives in legacy2nmos/ui/ (index.html, app.js, style.css). It is
not rendered or filled in here — it talks to the backend only over the JSON
API (see http_api, docs/ui-api.md), so it can be worked on, replaced or served
from somewhere else without touching the gateway.
"""
import mimetypes
import os
import sys

# browsers and phones ask for these at the root, whatever the page says
ROOT_ICONS = {
    "/favicon.ico": "favicon.ico",
    "/apple-touch-icon.png": "apple-touch-icon.png",
    "/apple-touch-icon-precomposed.png": "apple-touch-icon.png",
}


def ui_dir():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return os.path.join(base, "legacy2nmos", "ui")
    return os.path.join(os.path.dirname(__file__), "ui")


def is_ui(path):
    return path in ("", "/ui") or path.startswith("/ui/") or path in ROOT_ICONS


def get(h, path):
    if path in ("", "/ui", "/ui/index.html"):
        return send_file(h, "index.html")
    if path in ROOT_ICONS:
        return send_file(h, ROOT_ICONS[path])
    return send_file(h, path[len("/ui/"):])


def send_file(h, relpath):
    path = os.path.normpath(os.path.join(ui_dir(), relpath))
    if not path.startswith(ui_dir()) or not os.path.isfile(path):
        return h.send_json({"error": "not found"}, 404)
    ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
    with open(path, "rb") as f:
        body = f.read()
    h.send_response(200)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)
