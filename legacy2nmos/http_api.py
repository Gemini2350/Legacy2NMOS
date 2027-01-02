"""The gateway's own JSON API (/api/...): everything the web UI does goes
through here and nothing else — the UI is static files (see http_ui) that talk
to the backend only over these routes. docs/ui-api.md lists them.

Each function gets the request handler `h` (send_json, send_text, read_body),
the engine and the config, and answers the request.
"""
import json
from urllib.parse import parse_qs, urlparse

from . import ui_state

PREFIX = "/api/"

# Every route of the API: (method, path, what it does). This is the contract
# between frontend and backend — docs/ui-api.md describes it, and
# tests/test_ui_api.py holds the three together (routes answered here, routes
# the frontend calls, routes documented).
ROUTES = (
    ("GET", "/api/state", "everything the UI shows (see ui_state)"),
    ("GET", "/api/config", "the settings"),
    ("GET", "/api/levels", "audio levels of the Dante devices, in dBFS"),
    ("POST", "/api/config", "write settings (CONFIG_KEYS), restart the engine"),
    ("GET", "/api/discover", "look for registries by DNS-SD (?domain=)"),
    ("POST", "/api/start", "start the engine"),
    ("POST", "/api/stop", "stop the engine"),
    ("POST", "/api/sdp", "add a stream from a pasted SDP"),
    ("GET", "/api/sdp/{hash}", "the SDP of a stream"),
    ("POST", "/api/stream/{hash}/name", "rename a stream (its NMOS sender)"),
    ("POST", "/api/stream/{hash}/channels", "choose the device's TX channels a Dante flow carries"),
    ("DELETE", "/api/stream/{hash}", "remove a stream"),
    ("POST", "/api/receivers", "make a receiver on a Dante device"),
    ("POST", "/api/virtual", "make a virtual device out of receivers on several devices"),
    ("POST", "/api/receiver/{id}/name", "rename a receiver"),
    ("POST", "/api/notes/{kind}/{id}", "set the description and tags of a device, sender or receiver"),
    ("POST", "/api/receiver/{id}/channels", "choose the stream channel for each Dante channel"),
    ("DELETE", "/api/receiver/{id}", "remove a receiver"),
    ("POST", "/api/devices/refresh", "ask one Dante device again (ip), or scan all"),
    ("POST", "/api/devices/manual", "add a Dante device by address"),
    ("DELETE", "/api/devices/manual/{ip}", "remove a device added by address"),
    ("DELETE", "/api/devices/{ip}", "forget an offline device and its receivers"),
    ("POST", "/api/devices/latency", "set a device's AES67 receive latency"),
    ("POST", "/api/devices/ptpv1", "switch a device's PTPv1 clock on or off"),
    ("POST", "/api/devices/identify", "flash a device's identify LED"),
    ("POST", "/api/devices/level", "analog level of an AVIO adapter channel"),
    ("POST", "/api/devices/preamp", "preamp of a Neutrik NA2: control address; inputs: gain, high-pass, pad, +48 V, MIC/LINE; outputs: mute, level"),
    ("POST", "/api/devices/aes67", "switch a device's AES67 mode on or off"),
    ("POST", "/api/devices/reboot", "reboot a device"),
    ("POST", "/api/devices/rename", "rename a device"),
    ("POST", "/api/devices/tx", "create an AES67 TX flow on a device"),
    ("GET", "/api/lawo/browse", "browse a Lawo device's Ember+ tree"),
    ("POST", "/api/lawo/device", "add a Lawo device"),
    ("POST", "/api/lawo/sender", "make a sender on a Lawo device and register it"),
    ("POST", "/api/lawo/receiver", "make a receiver on a Lawo device and register it"),
    ("POST", "/api/lawo/set", "set an Ember+ parameter"),
    ("GET", "/api/lawo/preamp", "read the preamp settings of a Lawo device's inputs"),
    ("POST", "/api/lawo/preamp", "set one preamp value of an input of a Lawo device"),
    ("DELETE", "/api/lawo/device/{host}/{port}", "remove a Lawo device"),
    ("POST", "/api/cymatic/device", "add a Cymatic / Archwave device"),
    ("POST", "/api/cymatic/ttl", "set the multicast TTL on a Cymatic device"),
    ("POST", "/api/cymatic/group", "how many output channels make one receiver"),
    ("DELETE", "/api/cymatic/device/{host}", "remove a Cymatic / Archwave device"),
)

# settings the UI may write (POST /api/config)
CONFIG_KEYS = ("registrar", "auto_registrar", "dns_sd_domain",
               "interface_ip", "sap_group",
               "sap_port", "stream_timeout", "http_port",
               "device_scan_interval", "registry_recheck_interval",
               "sap_enabled", "dante_enabled",
               "lawo_enabled", "cymatic_enabled",
               "auto_rx", "auto_tx", "auto_aes67",
               "disable_ptpv1")


def get(h, engine, config, path):
    if path == "/api/state":
        return h.send_json(ui_state.build(engine))
    if path == "/api/config":
        return h.send_json(config.public())
    if path == "/api/levels":
        return h.send_json(engine.metering.decibels())
    if path == "/api/discover":
        qs = parse_qs(urlparse(h.path).query)
        domain = qs.get("domain", [config["dns_sd_domain"]])[0]
        try:
            from .discovery import discover_registries, system_search_domains
            candidates = discover_registries(domain)
            domains = [domain] if domain else system_search_domains()
        except ImportError:
            return h.send_json({"error": "dnspython not installed"}, 501)
        except Exception as e:
            return h.send_json({"error": str(e)}, 502)
        return h.send_json({"domains": domains, "candidates": candidates})
    if path == "/api/lawo/preamp":
        qs = parse_qs(urlparse(h.path).query)
        try:
            return h.send_json(engine.lawo.preamp(qs.get("host", [""])[0],
                                                  int(qs.get("port", ["9000"])[0])))
        except Exception as e:  # noqa: BLE001 — the device does not answer
            return h.send_json({"message": str(e)}, 502)
    if path == "/api/lawo/browse":
        qs = parse_qs(urlparse(h.path).query)
        host = qs.get("host", [""])[0]
        port = int(qs.get("port", ["9000"])[0])
        node = qs.get("path", [""])[0] or None
        try:
            return h.send_json({"elements":
                                engine.lawo.browse(host, port, node)})
        except Exception as e:
            return h.send_json({"error": str(e)}, 502)
    if path.startswith("/api/sdp/"):
        sdp = engine.get_sdp(path[len("/api/sdp/"):])
        if sdp is None:
            return h.send_json({"error": "not found"}, 404)
        return h.send_text(sdp, "application/sdp")
    return h.send_json({"error": "not found"}, 404)


def post(h, engine, config, path):
    try:
        if path == "/api/sdp":
            body = json.loads(h.read_body() or b"{}")
            stream = engine.add_manual_sdp(body.get("sdp", ""))
            return h.send_json({"ok": True, "hash": stream})
        if path == "/api/config":
            body = json.loads(h.read_body() or b"{}")
            if "default_aes67_latency_us" in body:
                try:
                    latency = int(body["default_aes67_latency_us"] or 0)
                except (TypeError, ValueError):
                    latency = -1
                if not 0 <= latency <= 4_000_000:
                    return h.send_json({"ok": False, "error":
                                        "Default AES67 latency must be empty (off) "
                                        "or a positive number."}, 400)
                config["default_aes67_latency_us"] = latency
            for key in CONFIG_KEYS:
                if key in body:
                    config[key] = body[key]
            config.save()
            engine.restart()
            return h.send_json({"ok": True})
        if path == "/api/start":
            engine.start()
            return h.send_json({"ok": True})
        if path == "/api/stop":
            engine.stop()
            return h.send_json({"ok": True})
        if path == "/api/receivers":
            body = json.loads(h.read_body() or b"{}")
            label = (body.get("label") or "").strip()
            ip = (body.get("dante_device_ip") or "").strip()
            base_ch = int(body.get("dante_base_channel") or 0)
            channels = int(body.get("channels") or 2)
            if not label or not ip or base_ch < 1:
                raise ValueError("label, dante_device_ip and "
                                 "dante_base_channel (>=1) are required")
            rx = engine.add_receiver(label, ip, base_ch, channels)
            return h.send_json({"ok": True, "nmos_id": rx.nmos_id})
        if path == "/api/virtual":
            body = json.loads(h.read_body() or b"{}")
            members = body.get("members")
            if not isinstance(members, list):
                raise ValueError("members must be a list of receiver ids")
            rx = engine.add_virtual_device(body.get("label") or "", members,
                                           int(body.get("channels") or 0) or None)
            return h.send_json({"ok": True, "nmos_id": rx.nmos_id})
        if path == "/api/devices/refresh":
            import threading
            body = json.loads(h.read_body() or b"{}")
            ip = (body.get("ip") or "").strip()
            if ip:              # one device, answered when done
                ok = engine.refresh_dante_device(ip)
                return h.send_json({"ok": ok}, 200 if ok else 404)
            threading.Thread(target=engine.receivers.refresh_devices,
                             daemon=True).start()
            return h.send_json({"ok": True})
        if path == "/api/devices/manual":
            body = json.loads(h.read_body() or b"{}")
            ok, msg = engine.add_manual_device((body.get("ip") or "").strip())
            return h.send_json({"ok": ok, "message": msg},
                               200 if ok else 400)
        if path == "/api/devices/latency":
            body = json.loads(h.read_body() or b"{}")
            ip = (body.get("ip") or "").strip()
            try:
                latency_us = int(body.get("latency_us"))
            except (TypeError, ValueError):
                return h.send_json({"ok": False, "message":
                                    "latency_us must be a number"}, 400)
            ok, msg = engine.set_device_latency(ip, latency_us)
            return h.send_json({"ok": ok, "message": msg},
                               200 if ok else 400)
        if path == "/api/devices/ptpv1":
            body = json.loads(h.read_body() or b"{}")
            ip = (body.get("ip") or "").strip()
            ok, msg = engine.set_device_ptpv1(ip, bool(body.get("enabled")))
            return h.send_json({"ok": ok, "message": msg},
                               200 if ok else 400)
        if path == "/api/devices/level":
            body = json.loads(h.read_body() or b"{}")
            ip = (body.get("ip") or "").strip()
            if body.get("level") is None:           # no level: read it from the device
                ok, msg = engine.ask_avio_level(ip)
            else:
                ok, msg = engine.set_avio_level(ip, body.get("channel"), body.get("level"))
            return h.send_json({"ok": ok, "message": msg}, 200 if ok else 400)
        if path == "/api/devices/preamp":
            body = json.loads(h.read_body() or b"{}")
            ip = (body.get("ip") or "").strip()
            if "address" in body:
                ok, msg = engine.set_preamp_address(ip, body.get("address") or "")
            else:
                what = next((k for k in ("gain", "highpass", "pad", "phantom", "line", "mute", "level")
                             if k in body), "")
                ok, msg = engine.set_preamp(ip, body.get("channel"), what, body.get(what))
            return h.send_json({"ok": ok, "message": msg}, 200 if ok else 400)
        if path in ("/api/devices/aes67", "/api/devices/reboot",
                    "/api/devices/identify", "/api/devices/rename"):
            body = json.loads(h.read_body() or b"{}")
            ip = (body.get("ip") or "").strip()
            if path.endswith("/aes67"):
                ok, msg = engine.set_device_aes67(ip, bool(body.get("enabled")))
            elif path.endswith("/reboot"):
                ok, msg = engine.reboot_device(ip)
            elif path.endswith("/identify"):
                ok, msg = engine.set_device_identify(ip)
            else:
                ok, msg = engine.rename_device(ip, body.get("name") or "")
            return h.send_json({"ok": ok, "message": msg},
                               200 if ok else 400)
        if path.startswith("/api/notes/"):
            kind, _, rid = path[len("/api/notes/"):].partition("/")
            if kind not in ("devices", "senders", "receivers"):
                return h.send_json({"ok": False, "message": "no such kind"}, 404)
            ok, msg = engine.set_notes(kind, rid, json.loads(h.read_body() or b"{}"))
            return h.send_json({"ok": ok, "message": msg}, 200 if ok else 400)
        if path.startswith("/api/receiver/") and path.endswith("/name"):
            rid = path[len("/api/receiver/"):-len("/name")]
            body = json.loads(h.read_body() or b"{}")
            label = (body.get("name") or "").strip()
            if not label:
                return h.send_json({"ok": False,
                                    "message": "name must not be empty"}, 400)
            ok = engine.rename_receiver(rid, label)
            return h.send_json({"ok": ok}, 200 if ok else 404)
        if path.startswith("/api/receiver/") and path.endswith("/channels"):
            rid = path[len("/api/receiver/"):-len("/channels")]
            body = json.loads(h.read_body() or b"{}")
            try:
                ok = engine.set_receiver_channels(rid, body.get("stream_channels"))
            except ValueError as e:
                return h.send_json({"ok": False, "message": str(e)}, 400)
            return h.send_json({"ok": ok}, 200 if ok else 404)
        if path.startswith("/api/stream/") and path.endswith("/name"):
            stream = path[len("/api/stream/"):-len("/name")]
            body = json.loads(h.read_body() or b"{}")
            ok = engine.set_stream_name(stream, body.get("name") or "")
            return h.send_json({"ok": ok}, 200 if ok else 404)
        if path.startswith("/api/stream/") and path.endswith("/channels"):
            stream = path[len("/api/stream/"):-len("/channels")]
            body = json.loads(h.read_body() or b"{}")
            done = engine.set_sender_channels(stream, body.get("tx_channels") or [])
            if done is None:
                return h.send_json({"ok": False, "message": "no such stream"}, 404)
            return h.send_json({"ok": done[0], "message": done[1]},
                               200 if done[0] else 400)
        if path == "/api/devices/tx":
            body = json.loads(h.read_body() or b"{}")
            ip = (body.get("ip") or "").strip()
            channels = [int(c) for c in (body.get("channels") or [])]
            multicast = (body.get("multicast") or "").strip()
            port = int(body.get("port") or 5004)
            name = (body.get("name") or "").strip()
            ok, msg = engine.create_tx_flow(ip, channels, multicast, port, name)
            return h.send_json({"ok": ok, "message": msg},
                               200 if ok else 400)
        if path == "/api/lawo/device":
            body = json.loads(h.read_body() or b"{}")
            ok, msg = engine.lawo.add_device(
                body.get("host") or "", body.get("port") or 9000,
                body.get("label") or "")
            return h.send_json({"ok": ok, "message": msg},
                               200 if ok else 400)
        if path == "/api/lawo/sender":
            body = json.loads(h.read_body() or b"{}")
            ok, msg = engine.create_lawo_sender(
                body.get("host") or "", body.get("port") or 9000, body.get("name") or "",
                body.get("source") or "", body.get("first") or 1, body.get("channels") or 2,
                body.get("multicast") or "", body.get("rtp_port") or 5004)
            return h.send_json({"ok": ok, "message": msg}, 200 if ok else 400)
        if path == "/api/lawo/receiver":
            body = json.loads(h.read_body() or b"{}")
            ok, msg = engine.create_lawo_receiver(
                body.get("host") or "", body.get("port") or 9000, body.get("name") or "",
                body.get("output") or "", body.get("first") or 1, body.get("channels") or 2)
            return h.send_json({"ok": ok, "message": msg}, 200 if ok else 400)
        if path == "/api/lawo/preamp":
            body = json.loads(h.read_body() or b"{}")
            try:
                return h.send_json(engine.lawo.set_preamp(
                    body.get("host") or "", body.get("port") or 9000,
                    body.get("channel"), body.get("what"), body.get("value")))
            except ValueError as e:
                return h.send_json({"message": str(e)}, 400)
            except Exception as e:  # noqa: BLE001 — the device does not answer
                return h.send_json({"message": str(e)}, 502)
        if path == "/api/lawo/set":
            body = json.loads(h.read_body() or b"{}")
            try:
                engine.lawo.set_value(body["host"], body["port"],
                                      body["path"], body["value"],
                                      body.get("type", "int"))
            except (OSError, KeyError) as e:
                return h.send_json({"error": str(e)}, 502)
            return h.send_json({"ok": True})
        if path == "/api/cymatic/device":
            body = json.loads(h.read_body() or b"{}")
            ok, msg = engine.cymatic.add_device(body.get("host") or "",
                                                body.get("label") or "")
            return h.send_json({"ok": ok, "message": msg},
                               200 if ok else 400)
        if path == "/api/cymatic/ttl":
            body = json.loads(h.read_body() or b"{}")
            try:
                changed = engine.cymatic.set_ttl(body["host"])
            except Exception as e:
                return h.send_json({"error": str(e)}, 502)
            return h.send_json({"ok": True, "changed": changed})
        if path == "/api/cymatic/group":
            body = json.loads(h.read_body() or b"{}")
            engine.cymatic.set_group(body.get("host") or "", body.get("channels") or 0)
            return h.send_json({"ok": True})
    except ValueError as e:
        return h.send_json({"error": str(e)}, 400)
    return h.send_json({"error": "not found"}, 404)


def delete(h, engine, config, path):
    if path.startswith("/api/lawo/device/"):
        rest = path[len("/api/lawo/device/"):].split("/")
        ok = engine.lawo.remove_device(rest[0],
                                       rest[1] if len(rest) > 1 else 9000)
        return h.send_json({"ok": ok}, 200 if ok else 404)
    if path.startswith("/api/cymatic/device/"):
        from urllib.parse import unquote
        ok = engine.cymatic.remove_device(
            unquote(path[len("/api/cymatic/device/"):]))
        return h.send_json({"ok": ok}, 200 if ok else 404)
    if path.startswith("/api/stream/"):
        ok = engine.remove_stream(path[len("/api/stream/"):], suppress=True)
        return h.send_json({"ok": ok}, 200 if ok else 404)
    if path.startswith("/api/receiver/"):
        ok = engine.remove_receiver(path[len("/api/receiver/"):])
        return h.send_json({"ok": ok}, 200 if ok else 404)
    if path.startswith("/api/devices/manual/"):
        ok = engine.remove_manual_device(path[len("/api/devices/manual/"):])
        return h.send_json({"ok": ok}, 200 if ok else 404)
    if path.startswith("/api/devices/"):       # an offline device, with its receivers
        ok, msg = engine.remove_device(path[len("/api/devices/"):])
        return h.send_json({"ok": ok, "message": msg},
                           200 if ok else 404 if msg == "no such device" else 409)
    return h.send_json({"error": "not found"}, 404)
