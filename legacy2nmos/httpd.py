import json
import mimetypes
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import annotation
from .engine import list_interfaces


def ui_dir():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return os.path.join(base, "legacy2nmos", "ui")
    return os.path.join(os.path.dirname(__file__), "ui")


ROOT_ICONS = {
    "/favicon.ico": "favicon.ico",
    "/apple-touch-icon.png": "apple-touch-icon.png",
    "/apple-touch-icon-precomposed.png": "apple-touch-icon.png",
}


def make_server(engine, config):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        # ---- helpers ----

        def is_nmos(self):
            """An NMOS API path (Node, Connection, Annotation) or a transport
            file — as opposed to the gateway's own UI and /api."""
            path = self.path.split("?")[0]
            return path.startswith(("/x-nmos", "/x-manifest/"))

        def end_headers(self):
            # NMOS APIs must carry CORS headers on every response: a browser
            # controller (nmos-js, served by the registry) reads this API from
            # another origin and is refused without them. The gateway's own
            # /api stays same-origin only.
            if self.is_nmos():
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Expose-Headers", "Content-Length, Location")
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

        def send_file(self, relpath):
            path = os.path.normpath(os.path.join(ui_dir(), relpath))
            if not path.startswith(ui_dir()) or not os.path.isfile(path):
                return self.send_json({"error": "not found"}, 404)
            ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
            with open(path, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        # ---- routing ----

        def do_GET(self):
            path = self.path.split("?")[0].rstrip("/")

            if path in ("", "/ui", "/ui/index.html"):
                return self.send_file("index.html")
            if path.startswith("/ui/"):
                return self.send_file(path[len("/ui/"):])
            # browsers and phones ask for these at the root, whatever the page says
            if path in ("/favicon.ico", "/apple-touch-icon.png",
                        "/apple-touch-icon-precomposed.png"):
                return self.send_file(ROOT_ICONS[path])

            if path == "/api/state":
                return self.send_json(engine.state())
            if path == "/api/interfaces":
                return self.send_json(list_interfaces())
            if path == "/api/config":
                return self.send_json(config.public())
            if path == "/api/discover":
                qs = parse_qs(urlparse(self.path).query)
                domain = qs.get("domain", [config["dns_sd_domain"]])[0]
                try:
                    from .discovery import discover_registries, system_search_domains
                    candidates = discover_registries(domain, config["dns_sd_nameserver"])
                    domains = [domain] if domain else system_search_domains()
                except ImportError:
                    return self.send_json({"error": "dnspython not installed"}, 501)
                except Exception as e:
                    return self.send_json({"error": str(e)}, 502)
                return self.send_json({"domains": domains, "candidates": candidates})
            if path == "/api/cymatic/snapshot":
                qs = parse_qs(urlparse(self.path).query)
                host = qs.get("host", [""])[0]
                return self.send_json(engine.cymatic.snapshot(host))
            if path == "/api/lawo/browse":
                qs = parse_qs(urlparse(self.path).query)
                host = qs.get("host", [""])[0]
                port = int(qs.get("port", ["9000"])[0])
                node = qs.get("path", [""])[0] or None
                try:
                    return self.send_json({"elements":
                                           engine.lawo.browse(host, port, node)})
                except Exception as e:
                    return self.send_json({"error": str(e)}, 502)
            if path.startswith("/api/sdp/"):
                sdp = engine.get_sdp(path[len("/api/sdp/"):])
                if sdp is None:
                    return self.send_json({"error": "not found"}, 404)
                return self.send_text(sdp, "application/sdp")

            return self.nmos_get(path)

        def do_POST(self):
            path = self.path.split("?")[0].rstrip("/")
            try:
                if path == "/api/sdp":
                    body = json.loads(self.read_body() or b"{}")
                    h = engine.add_manual_sdp(body.get("sdp", ""))
                    return self.send_json({"ok": True, "hash": h})
                if path == "/api/config":
                    body = json.loads(self.read_body() or b"{}")
                    allowed = ("registrar", "auto_registrar", "dns_sd_domain",
                               "dns_sd_nameserver", "interface_ip", "sap_group",
                               "sap_port", "stream_timeout", "http_port",
                               "device_scan_interval", "registry_recheck_interval",
                               "sap_enabled", "dante_enabled",
                               "lawo_enabled", "cymatic_enabled",
                               "auto_rx", "auto_tx", "auto_aes67",
                               "disable_ptpv1")
                    if "default_aes67_latency_us" in body:
                        try:
                            latency = int(body["default_aes67_latency_us"] or 0)
                        except (TypeError, ValueError):
                            latency = -1
                        if not 0 <= latency <= 4_000_000:
                            return self.send_json({"ok": False, "error":
                                                   "Default AES67 latency must be empty (off) "
                                                   "or a positive number."}, 400)
                        config["default_aes67_latency_us"] = latency
                    for key in allowed:
                        if key in body:
                            config[key] = body[key]
                    config.save()
                    engine.restart()
                    return self.send_json({"ok": True})
                if path == "/api/start":
                    engine.start()
                    return self.send_json({"ok": True})
                if path == "/api/stop":
                    engine.stop()
                    return self.send_json({"ok": True})
                if path == "/api/receivers":
                    body = json.loads(self.read_body() or b"{}")
                    label = (body.get("label") or "").strip()
                    ip = (body.get("dante_device_ip") or "").strip()
                    base_ch = int(body.get("dante_base_channel") or 0)
                    channels = int(body.get("channels") or 2)
                    if not label or not ip or base_ch < 1:
                        raise ValueError("label, dante_device_ip and "
                                         "dante_base_channel (>=1) are required")
                    rx = engine.add_receiver(label, ip, base_ch, channels)
                    return self.send_json({"ok": True, "nmos_id": rx.nmos_id})
                if path == "/api/devices/refresh":
                    import threading
                    body = json.loads(self.read_body() or b"{}")
                    ip = (body.get("ip") or "").strip()
                    if ip:              # one device, answered when done
                        ok = engine.refresh_dante_device(ip)
                        return self.send_json({"ok": ok}, 200 if ok else 404)
                    threading.Thread(target=engine.receivers.refresh_devices,
                                     daemon=True).start()
                    return self.send_json({"ok": True})
                if path == "/api/devices/manual":
                    body = json.loads(self.read_body() or b"{}")
                    ok, msg = engine.add_manual_device((body.get("ip") or "").strip())
                    return self.send_json({"ok": ok, "message": msg},
                                          200 if ok else 400)
                if path == "/api/devices/latency":
                    body = json.loads(self.read_body() or b"{}")
                    ip = (body.get("ip") or "").strip()
                    try:
                        latency_us = int(body.get("latency_us"))
                    except (TypeError, ValueError):
                        return self.send_json({"ok": False, "message":
                                               "latency_us must be a number"}, 400)
                    ok, msg = engine.set_device_latency(ip, latency_us)
                    return self.send_json({"ok": ok, "message": msg},
                                          200 if ok else 400)
                if path == "/api/devices/ptpv1":
                    body = json.loads(self.read_body() or b"{}")
                    ip = (body.get("ip") or "").strip()
                    ok, msg = engine.set_device_ptpv1(ip, bool(body.get("enabled")))
                    return self.send_json({"ok": ok, "message": msg},
                                          200 if ok else 400)
                if path in ("/api/devices/aes67", "/api/devices/reboot",
                            "/api/devices/rename"):
                    body = json.loads(self.read_body() or b"{}")
                    ip = (body.get("ip") or "").strip()
                    if path.endswith("/aes67"):
                        ok, msg = engine.set_device_aes67(ip, bool(body.get("enabled")))
                    elif path.endswith("/reboot"):
                        ok, msg = engine.reboot_device(ip)
                    else:
                        ok, msg = engine.rename_device(ip, body.get("name") or "")
                    return self.send_json({"ok": ok, "message": msg},
                                          200 if ok else 400)
                if path.startswith("/api/receiver/") and path.endswith("/name"):
                    rid = path[len("/api/receiver/"):-len("/name")]
                    body = json.loads(self.read_body() or b"{}")
                    label = (body.get("name") or "").strip()
                    if not label:
                        return self.send_json({"ok": False,
                                               "message": "name must not be empty"}, 400)
                    ok = engine.rename_receiver(rid, label)
                    return self.send_json({"ok": ok}, 200 if ok else 404)
                if path.startswith("/api/stream/") and path.endswith("/name"):
                    h = path[len("/api/stream/"):-len("/name")]
                    body = json.loads(self.read_body() or b"{}")
                    ok = engine.set_stream_name(h, body.get("name") or "")
                    return self.send_json({"ok": ok}, 200 if ok else 404)
                if path == "/api/devices/tx":
                    body = json.loads(self.read_body() or b"{}")
                    ip = (body.get("ip") or "").strip()
                    channels = [int(c) for c in (body.get("channels") or [])]
                    multicast = (body.get("multicast") or "").strip()
                    port = int(body.get("port") or 5004)
                    name = (body.get("name") or "").strip()
                    ok, msg = engine.create_tx_flow(ip, channels, multicast, port, name)
                    return self.send_json({"ok": ok, "message": msg},
                                          200 if ok else 400)
                if path == "/api/lawo/device":
                    body = json.loads(self.read_body() or b"{}")
                    ok, msg = engine.lawo.add_device(
                        body.get("host") or "", body.get("port") or 9000,
                        body.get("label") or "")
                    return self.send_json({"ok": ok, "message": msg},
                                          200 if ok else 400)
                if path == "/api/lawo/set":
                    body = json.loads(self.read_body() or b"{}")
                    try:
                        engine.lawo.set_value(body["host"], body["port"],
                                              body["path"], body["value"],
                                              body.get("type", "int"))
                    except (OSError, KeyError) as e:
                        return self.send_json({"error": str(e)}, 502)
                    return self.send_json({"ok": True})
                if path == "/api/cymatic/device":
                    body = json.loads(self.read_body() or b"{}")
                    ok, msg = engine.cymatic.add_device(body.get("host") or "",
                                                        body.get("label") or "")
                    return self.send_json({"ok": ok, "message": msg},
                                          200 if ok else 400)
                if path == "/api/cymatic/ttl":
                    body = json.loads(self.read_body() or b"{}")
                    try:
                        changed = engine.cymatic.set_ttl(body["host"])
                    except Exception as e:
                        return self.send_json({"error": str(e)}, 502)
                    return self.send_json({"ok": True, "changed": changed})
            except ValueError as e:
                return self.send_json({"error": str(e)}, 400)
            return self.send_json({"error": "not found"}, 404)

        def do_DELETE(self):
            path = self.path.split("?")[0].rstrip("/")
            if path.startswith("/api/lawo/device/"):
                rest = path[len("/api/lawo/device/"):].split("/")
                ok = engine.lawo.remove_device(rest[0],
                                               rest[1] if len(rest) > 1 else 9000)
                return self.send_json({"ok": ok}, 200 if ok else 404)
            if path.startswith("/api/cymatic/device/"):
                from urllib.parse import unquote
                ok = engine.cymatic.remove_device(
                    unquote(path[len("/api/cymatic/device/"):]))
                return self.send_json({"ok": ok}, 200 if ok else 404)
            if path.startswith("/api/stream/"):
                ok = engine.remove_stream(path[len("/api/stream/"):], suppress=True)
                return self.send_json({"ok": ok}, 200 if ok else 404)
            if path.startswith("/api/receiver/"):
                ok = engine.remove_receiver(path[len("/api/receiver/"):])
                return self.send_json({"ok": ok}, 200 if ok else 404)
            if path.startswith("/api/devices/manual/"):
                ok = engine.remove_manual_device(path[len("/api/devices/manual/"):])
                return self.send_json({"ok": ok}, 200 if ok else 404)
            if path.startswith("/api/devices/"):       # an offline device, with its receivers
                ok, msg = engine.remove_device(path[len("/api/devices/"):])
                return self.send_json({"ok": ok, "message": msg},
                                      200 if ok else 404 if msg == "no such device" else 409)
            return self.send_json({"error": "not found"}, 404)

        # ---- IS-13 annotation API ----

        ANNOTATION = "/x-nmos/annotation/v1.0"

        def annotation_target(self, path):
            """-> (kind, id) for a resource path below the Annotation API, else None."""
            parts = path[len(self.ANNOTATION):].strip("/").split("/")
            if parts == ["node", "self"]:
                return "self", None
            if len(parts) == 3 and parts[0] == "node" and parts[1] in annotation.KINDS:
                return parts[1], parts[2]
            return None

        def annotation_get(self, path):
            rest = path[len("/x-nmos/annotation"):].strip("/")
            if rest == "":
                return self.send_json(["v1.0/"])
            if rest == "v1.0":
                return self.send_json(["node/"])
            if rest == "v1.0/node":
                return self.send_json(["self/", "sources/", "flows/", "devices/",
                                       "senders/", "receivers/"])
            parts = rest.split("/")
            if len(parts) == 3 and parts[:2] == ["v1.0", "node"] and parts[2] in annotation.KINDS:
                return self.send_json(annotation.listing(engine, parts[2]))
            target = self.annotation_target(path) if rest.startswith("v1.0/") else None
            found = annotation.resource(engine, *target) if target else None
            if found is None:
                return self.send_json({"code": 404, "error": "not found", "debug": None}, 404)
            return self.send_json(found)

        def annotation_patch(self, path):
            target = self.annotation_target(path)
            if target is None:
                return self.send_json({"code": 404, "error": "not found", "debug": None}, 404)
            try:
                try:
                    body = json.loads(self.read_body() or b"null")
                except ValueError:
                    raise annotation.AnnotationError(400, "the request body is not JSON")
                return self.send_json(annotation.patch(engine, target[0], target[1], body))
            except annotation.AnnotationError as e:
                return self.send_json(e.body(), e.status)
            except Exception as e:  # noqa: BLE001
                return self.send_json({"code": 500, "error": str(e), "debug": None}, 500)

        def do_OPTIONS(self):
            path = self.path.split("?")[0].rstrip("/")
            if path.startswith(self.ANNOTATION) and self.annotation_target(path):
                self.send_response(200)
                self.send_header("Allow", "GET, PATCH, OPTIONS")
                self.cors_preflight()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.is_nmos():
                # CORS pre-flight of a browser controller, e.g. before its
                # PATCH to .../staged
                self.send_response(200)
                self.cors_preflight()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self.send_json({"error": "not found"}, 404)

        def cors_preflight(self):
            self.send_header("Access-Control-Allow-Methods",
                             "GET, PUT, POST, PATCH, HEAD, OPTIONS, DELETE")
            self.send_header("Access-Control-Allow-Headers",
                             self.headers.get("Access-Control-Request-Headers")
                             or "Content-Type, Accept")
            self.send_header("Access-Control-Max-Age", "3600")

        def do_PATCH(self):
            path = self.path.split("?")[0].rstrip("/")
            if path.startswith(self.ANNOTATION + "/"):
                return self.annotation_patch(path)
            rx_prefix = "/x-nmos/connection/v1.1/single/receivers/"
            if path.startswith(rx_prefix) and path.endswith("/staged"):
                rid = path[len(rx_prefix):-len("/staged")]
                if rid not in engine.receivers.receivers:
                    return self.send_json({"error": "unknown receiver"}, 404)
                try:
                    body = json.loads(self.read_body() or b"{}")
                    engine.receivers.patch_staged(rid, body)
                    staged = engine.receivers.staged_view(rid)
                except ValueError as e:
                    return self.send_json({"error": str(e)}, 400)
                except Exception as e:
                    return self.send_json({"error": str(e)}, 500)
                return self.send_json(staged)
            tx_prefix = "/x-nmos/connection/v1.1/single/senders/"
            if path.startswith(tx_prefix) and path.endswith("/staged"):
                sender_id = path[len(tx_prefix):-len("/staged")]
                try:
                    body = json.loads(self.read_body() or b"{}")
                    status, payload = engine.patch_sender_staged(sender_id, body)
                except ValueError as e:
                    return self.send_json({"error": str(e)}, 400)
                except Exception as e:
                    return self.send_json({"error": str(e)}, 500)
                return self.send_json(payload, status)
            return self.send_json({"error": "not found"}, 404)

        # ---- NMOS node + connection API ----

        def nmos_get(self, path):
            if path == "/x-nmos/annotation" or path.startswith("/x-nmos/annotation/"):
                return self.annotation_get(path)
            res = engine.node_resources()

            if path == "/x-nmos/node/v1.3":
                return self.send_json(["self/", "devices/", "sources/", "flows/",
                                       "senders/", "receivers/"])
            if path == "/x-nmos/node/v1.3/self":
                return self.send_json(res["node"])
            if path == "/x-nmos/node/v1.3/devices":
                return self.send_json(res["devices"])
            if path == "/x-nmos/node/v1.3/sources":
                return self.send_json(res["sources"])
            if path == "/x-nmos/node/v1.3/flows":
                return self.send_json(res["flows"])
            if path == "/x-nmos/node/v1.3/senders":
                return self.send_json(res["senders"])
            if path == "/x-nmos/node/v1.3/receivers":
                return self.send_json(res["receivers"])

            # the base of the Connection API, down from the href in a device's
            # controls. Bulk operation is not implemented and so not listed.
            if path == "/x-nmos":
                return self.send_json(["node/", "connection/", "annotation/"])
            if path == "/x-nmos/node":
                return self.send_json(["v1.3/"])
            if path == "/x-nmos/connection":
                return self.send_json(["v1.1/"])
            if path == "/x-nmos/connection/v1.1":
                return self.send_json(["single/"])
            if path == "/x-nmos/connection/v1.1/single":
                return self.send_json(["senders/", "receivers/"])
            if path == "/x-nmos/connection/v1.1/single/senders":
                return self.send_json([f"{s['id']}/" for s in res["senders"]])
            if path == "/x-nmos/connection/v1.1/single/receivers":
                return self.send_json([f"{rid}/" for rid in engine.receivers.receivers])

            rx_prefix = "/x-nmos/connection/v1.1/single/receivers/"
            if path.startswith(rx_prefix):
                parts = path[len(rx_prefix):].split("/")
                rid = parts[0]
                sub = parts[1] if len(parts) > 1 else ""
                if rid not in engine.receivers.receivers:
                    return self.send_json({"error": "unknown receiver"}, 404)
                if sub == "constraints":
                    return self.send_json(engine.receivers.constraints(rid))
                if sub == "staged":
                    return self.send_json(engine.receivers.staged_view(rid))
                if sub == "active":
                    return self.send_json(engine.receivers.active_view(rid))
                if sub == "transporttype":
                    return self.send_json("urn:x-nmos:transport:rtp.mcast")
                if sub == "":
                    return self.send_json(["constraints/", "staged/", "active/",
                                           "transporttype/"])

            prefix = "/x-nmos/connection/v1.1/single/senders/"
            if path.startswith(prefix):
                rest = path[len(prefix):]
                parts = rest.split("/")
                sender_id = parts[0]
                sub = parts[1] if len(parts) > 1 else ""
                if sub in ("active", "staged"):
                    data = engine.connection_active(sender_id)
                    if data:
                        if sub == "staged":
                            data = dict(data, activation={"mode": None, "requested_time": None,
                                                          "activation_time": None})
                        return self.send_json(data)
                elif sub == "constraints":
                    if engine.connection_active(sender_id):
                        return self.send_json([{"source_ip": {}, "destination_ip": {},
                                                "source_port": {}, "destination_port": {},
                                                "rtp_enabled": {}}])
                elif sub == "transporttype":
                    if engine.connection_active(sender_id):
                        return self.send_json("urn:x-nmos:transport:rtp.mcast")
                elif sub == "" and engine.connection_active(sender_id):
                    return self.send_json(["constraints/", "staged/", "active/",
                                           "transportfile/", "transporttype/"])
                elif sub == "transportfile":
                    sdp = engine.sender_sdp(sender_id)
                    if sdp:
                        return self.send_text(sdp, "application/sdp")

            if path.startswith("/x-manifest/senders/") and path.endswith("/manifest"):
                sender_id = path[len("/x-manifest/senders/"):-len("/manifest")]
                sdp = engine.sender_sdp(sender_id)
                if sdp:
                    return self.send_text(sdp, "application/sdp")

            return self.send_json({"error": "not found"}, 404)

    server = ThreadingHTTPServer(("0.0.0.0", config["http_port"]), Handler)
    server.daemon_threads = True
    return server
