"""The HTTP server: one port, three separate things behind it.

    /, /ui/...        the web UI — static files                  (http_ui)
    /api/...          the gateway's own JSON API, used by the UI  (http_api)
    /x-nmos/...,      NMOS Node, Connection, Channel Mapping and Annotation APIs
    /x-manifest/...   and the transport files                     (http_nmos)

This module only takes a request and hands it to the one it belongs to. The
frontend knows the backend through /api alone; controllers and the registry
through /x-nmos alone.
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import http_api, http_nmos, http_ui
from .http_ui import ui_dir  # noqa: F401 - part of this module's interface


def make_server(engine, config):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        # ---- helpers the three parts answer with ----

        def end_headers(self):
            if http_nmos.is_nmos(self.path):
                http_nmos.cors_headers(self)
            super().end_headers()

        def send_json(self, data, status=200):
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def send_text(self, text, content_type="text/plain", status=200):
            body = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def read_body(self):
            length = int(self.headers.get("Content-Length", 0))
            return self.rfile.read(length) if length else b""

        def not_found(self):
            return self.send_json({"error": "not found"}, 404)

        # ---- routing ----

        def route(self):
            return self.path.split("?")[0].rstrip("/")

        def do_GET(self):
            path = self.route()
            if http_ui.is_ui(path):
                return http_ui.get(self, path)
            if path.startswith(http_api.PREFIX):
                return http_api.get(self, engine, config, path)
            return http_nmos.get(self, engine, path)

        def do_POST(self):
            path = self.route()
            if path.startswith(http_api.PREFIX):
                return http_api.post(self, engine, config, path)
            if http_nmos.is_nmos(path):
                return http_nmos.post(self, engine, path)
            return self.not_found()

        def do_DELETE(self):
            path = self.route()
            if path.startswith(http_api.PREFIX):
                return http_api.delete(self, engine, config, path)
            if http_nmos.is_nmos(path):
                return http_nmos.delete(self, engine, path)
            return self.not_found()

        def do_OPTIONS(self):
            return http_nmos.options(self, engine, self.route())

        def do_PATCH(self):
            return http_nmos.patch(self, engine, self.route())

    server = ThreadingHTTPServer(("0.0.0.0", config["http_port"]), Handler)
    server.daemon_threads = True
    return server
