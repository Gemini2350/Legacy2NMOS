"""The NMOS side of the HTTP server: IS-04 Node API, IS-05 Connection API
(senders and receivers), IS-08 Channel Mapping API, IS-13 Annotation API and
the transport files. What
controllers and the registry talk to — the web UI never does.

Each function gets the request handler `h` and the engine.
"""
import json

from . import annotation, channelmap

PREFIXES = ("/x-nmos", "/x-manifest/")
ANNOTATION = "/x-nmos/annotation/v1.0"
MAPPING = "/x-nmos/channelmapping"


def is_nmos(raw_path):
    """An NMOS API path (Node, Connection, Annotation) or a transport file —
    as opposed to the gateway's own UI and /api."""
    return raw_path.split("?")[0].startswith(PREFIXES)


def cors_headers(h):
    """NMOS APIs must carry CORS headers on every response: a browser
    controller (nmos-js, served by the registry) reads this API from another
    origin and is refused without them. The gateway's own /api stays
    same-origin only."""
    h.send_header("Access-Control-Allow-Origin", "*")
    h.send_header("Access-Control-Expose-Headers", "Content-Length, Location")


def cors_preflight(h):
    h.send_header("Access-Control-Allow-Methods",
                  "GET, PUT, POST, PATCH, HEAD, OPTIONS, DELETE")
    h.send_header("Access-Control-Allow-Headers",
                  h.headers.get("Access-Control-Request-Headers")
                  or "Content-Type, Accept")
    h.send_header("Access-Control-Max-Age", "3600")


# ---- IS-13 annotation API ----

def annotation_target(path):
    """-> (kind, id) for a resource path below the Annotation API, else None."""
    parts = path[len(ANNOTATION):].strip("/").split("/")
    if parts == ["node", "self"]:
        return "self", None
    if len(parts) == 3 and parts[0] == "node" and parts[1] in annotation.KINDS:
        return parts[1], parts[2]
    return None


def annotation_get(h, engine, path):
    rest = path[len("/x-nmos/annotation"):].strip("/")
    if rest == "":
        return h.send_json(["v1.0/"])
    if rest == "v1.0":
        return h.send_json(["node/"])
    if rest == "v1.0/node":
        return h.send_json(["self/", "sources/", "flows/", "devices/",
                            "senders/", "receivers/"])
    parts = rest.split("/")
    if len(parts) == 3 and parts[:2] == ["v1.0", "node"] and parts[2] in annotation.KINDS:
        return h.send_json(annotation.listing(engine, parts[2]))
    target = annotation_target(path) if rest.startswith("v1.0/") else None
    found = annotation.resource(engine, *target) if target else None
    if found is None:
        return h.send_json({"code": 404, "error": "not found", "debug": None}, 404)
    return h.send_json(found)


def annotation_patch(h, engine, path):
    target = annotation_target(path)
    if target is None:
        return h.send_json({"code": 404, "error": "not found", "debug": None}, 404)
    try:
        try:
            body = json.loads(h.read_body() or b"null")
        except ValueError:
            raise annotation.AnnotationError(400, "the request body is not JSON")
        return h.send_json(annotation.patch(engine, target[0], target[1], body))
    except annotation.AnnotationError as e:
        return h.send_json(e.body(), e.status)
    except Exception as e:  # noqa: BLE001
        return h.send_json({"code": 500, "error": str(e), "debug": None}, 500)


def options(h, engine, path):
    if path.startswith(ANNOTATION) and annotation_target(path):
        h.send_response(200)
        h.send_header("Allow", "GET, PATCH, OPTIONS")
        cors_preflight(h)
        h.send_header("Content-Length", "0")
        h.end_headers()
        return
    if is_nmos(h.path):
        # CORS pre-flight of a browser controller, e.g. before its
        # PATCH to .../staged
        h.send_response(200)
        cors_preflight(h)
        h.send_header("Content-Length", "0")
        h.end_headers()
        return
    return h.send_json({"error": "not found"}, 404)


def patch(h, engine, path):
    if path.startswith(ANNOTATION + "/"):
        return annotation_patch(h, engine, path)
    rx_prefix = "/x-nmos/connection/v1.1/single/receivers/"
    if path.startswith(rx_prefix) and path.endswith("/staged"):
        rid = path[len(rx_prefix):-len("/staged")]
        if rid not in engine.receivers.receivers:
            return h.send_json({"error": "unknown receiver"}, 404)
        try:
            body = json.loads(h.read_body() or b"{}")
            engine.receivers.patch_staged(rid, body)
            staged = engine.receivers.staged_view(rid)
        except ValueError as e:
            return h.send_json({"error": str(e)}, 400)
        except Exception as e:
            return h.send_json({"error": str(e)}, 500)
        return h.send_json(staged)
    tx_prefix = "/x-nmos/connection/v1.1/single/senders/"
    if path.startswith(tx_prefix) and path.endswith("/staged"):
        sender_id = path[len(tx_prefix):-len("/staged")]
        try:
            body = json.loads(h.read_body() or b"{}")
            status, payload = engine.patch_sender_staged(sender_id, body)
        except ValueError as e:
            return h.send_json({"error": str(e)}, 400)
        except Exception as e:
            return h.send_json({"error": str(e)}, 500)
        return h.send_json(payload, status)
    return h.send_json({"error": "not found"}, 404)


# ---- IS-08 channel mapping API ----

def mapping_path(path):
    """-> (device id or None, the path below …/channelmapping/v1.0 as a list),
    or None when the path is not below it. A device id right after the
    version selects that device's instance of the API."""
    parts = path[len(MAPPING):].strip("/").split("/")
    if parts[0] != "v1.0":
        return None
    parts = parts[1:]
    if parts and channelmap.is_device_id(parts[0]):
        return parts[0], parts[1:]
    return None, parts


def mapping_missing(h):
    return h.send_json({"code": 404, "error": "not found", "debug": None}, 404)


def mapping_get(h, engine, path):
    if path == MAPPING:
        return h.send_json(["v1.0/"])
    found = mapping_path(path)
    if found is None:
        return mapping_missing(h)
    scope, parts = found
    if not parts:
        return h.send_json(["inputs/", "outputs/", "map/", "io/"])
    io = channelmap.io(engine, scope)
    if parts == ["io"]:
        return h.send_json(io)
    if parts[0] in ("inputs", "outputs"):
        kind = io[parts[0]]
        if len(parts) == 1:
            return h.send_json([key + "/" for key in kind])
        entry = kind.get(parts[1])
        fields = {"properties": "properties", "channels": "channels", "caps": "caps",
                  **({"parent": "parent"} if parts[0] == "inputs" else {"sourceid": "source_id"})}
        if entry is None:
            return mapping_missing(h)
        if len(parts) == 2:
            return h.send_json([name + "/" for name in fields])
        if len(parts) == 3 and parts[2] in fields:
            return h.send_json(entry[fields[parts[2]]])
        return mapping_missing(h)
    if parts == ["map"]:
        return h.send_json(["activations/", "active/"])
    if parts == ["map", "active"]:
        return h.send_json(channelmap.active(engine, scope))
    if len(parts) == 3 and parts[:2] == ["map", "active"]:
        one = channelmap.active(engine, scope, parts[2])
        return h.send_json(one) if one else mapping_missing(h)
    if parts == ["map", "activations"]:
        return h.send_json({})          # immediate only: nothing is ever pending
    return mapping_missing(h)


def post(h, engine, path):
    """POST of an NMOS API: only IS-08 has one (…/map/activations)."""
    found = mapping_path(path) if path.startswith(MAPPING + "/") else None
    if found is None:
        return h.not_found()
    if found[1] != ["map", "activations"]:
        return mapping_missing(h)
    try:
        try:
            body = json.loads(h.read_body() or b"null")
        except ValueError:
            raise channelmap.MapError(400, "The request body is not JSON")
        return h.send_json(channelmap.activate(engine, body, found[0]))
    except channelmap.MapError as e:
        return h.send_json(e.body(), e.status)
    except Exception as e:  # noqa: BLE001
        return h.send_json({"code": 500, "error": str(e), "debug": None}, 500)


def delete(h, engine, path):
    """DELETE of an NMOS API: an IS-08 activation — none is ever pending."""
    if path.startswith(MAPPING + "/") and mapping_path(path):
        return mapping_missing(h)
    return h.not_found()


# ---- NMOS node + connection API ----

def get(h, engine, path):
    if path == MAPPING or path.startswith(MAPPING + "/"):
        return mapping_get(h, engine, path)
    if path == "/x-nmos/annotation" or path.startswith("/x-nmos/annotation/"):
        return annotation_get(h, engine, path)
    res = engine.node_resources()

    if path == "/x-nmos/node/v1.3":
        return h.send_json(["self/", "devices/", "sources/", "flows/",
                            "senders/", "receivers/"])
    if path == "/x-nmos/node/v1.3/self":
        return h.send_json(res["node"])
    if path == "/x-nmos/node/v1.3/devices":
        return h.send_json(res["devices"])
    if path == "/x-nmos/node/v1.3/sources":
        return h.send_json(res["sources"])
    if path == "/x-nmos/node/v1.3/flows":
        return h.send_json(res["flows"])
    if path == "/x-nmos/node/v1.3/senders":
        return h.send_json(res["senders"])
    if path == "/x-nmos/node/v1.3/receivers":
        return h.send_json(res["receivers"])

    # the base of the Connection API, down from the href in a device's
    # controls. Bulk operation is not implemented and so not listed.
    if path == "/x-nmos":
        return h.send_json(["node/", "connection/", "channelmapping/", "annotation/"])
    if path == "/x-nmos/node":
        return h.send_json(["v1.3/"])
    if path == "/x-nmos/connection":
        return h.send_json(["v1.1/"])
    if path == "/x-nmos/connection/v1.1":
        return h.send_json(["single/"])
    if path == "/x-nmos/connection/v1.1/single":
        return h.send_json(["senders/", "receivers/"])
    if path == "/x-nmos/connection/v1.1/single/senders":
        return h.send_json([f"{s['id']}/" for s in res["senders"]])
    if path == "/x-nmos/connection/v1.1/single/receivers":
        return h.send_json([f"{rid}/" for rid in engine.receivers.receivers])

    rx_prefix = "/x-nmos/connection/v1.1/single/receivers/"
    if path.startswith(rx_prefix):
        parts = path[len(rx_prefix):].split("/")
        rid = parts[0]
        sub = parts[1] if len(parts) > 1 else ""
        if rid not in engine.receivers.receivers:
            return h.send_json({"error": "unknown receiver"}, 404)
        if sub == "constraints":
            return h.send_json(engine.receivers.constraints(rid))
        if sub == "staged":
            return h.send_json(engine.receivers.staged_view(rid))
        if sub == "active":
            return h.send_json(engine.receivers.active_view(rid))
        if sub == "transporttype":
            return h.send_json("urn:x-nmos:transport:rtp.mcast")
        if sub == "":
            return h.send_json(["constraints/", "staged/", "active/",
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
                return h.send_json(data)
        elif sub == "constraints":
            if engine.connection_active(sender_id):
                return h.send_json([{"source_ip": {}, "destination_ip": {},
                                     "source_port": {}, "destination_port": {},
                                     "rtp_enabled": {}}])
        elif sub == "transporttype":
            if engine.connection_active(sender_id):
                return h.send_json("urn:x-nmos:transport:rtp.mcast")
        elif sub == "" and engine.connection_active(sender_id):
            return h.send_json(["constraints/", "staged/", "active/",
                                "transportfile/", "transporttype/"])
        elif sub == "transportfile":
            sdp = engine.sender_sdp(sender_id)
            if sdp:
                return h.send_text(sdp, "application/sdp")

    if path.startswith("/x-manifest/senders/") and path.endswith("/manifest"):
        sender_id = path[len("/x-manifest/senders/"):-len("/manifest")]
        sdp = engine.sender_sdp(sender_id)
        if sdp:
            return h.send_text(sdp, "application/sdp")

    return h.send_json({"error": "not found"}, 404)
