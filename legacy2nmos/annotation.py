"""AMWA IS-13 NMOS Annotation API v1.0: label, description and tags of the
node, its devices, senders and receivers, changed by a controller.

What a new label does depends on what the resource stands for:
- a Dante device's NMOS device: the Dante device itself is renamed (confirmed
  by the device), so Dante Controller shows the same name;
- a sender: the stream's NMOS name (as the pencil in the UI);
- a receiver: the receiver's name (as the pencil in the UI);
- the node and the gateway's own device: stored in the configuration.
Descriptions and user tags are stored in the configuration and survive
restarts. A sender and a receiver also show the tags of their device; one of
their own with the same name replaces it, and an inherited tag cannot be
removed on the sender or receiver, only on the device. Sources and flows are not offered (IS-13 lets a Node leave them out).

Status codes as the specification asks: 400 for a body that does not meet the
schema, 404 for an unknown resource, 500 for a request that cannot be processed
(a name the Dante device does not take, a read-only tag, a limit).
"""
from __future__ import annotations

KINDS = ("devices", "sources", "flows", "senders", "receivers")
USER_TAG = "urn:x-nmos:tag:user:"       # the namespace IS-13 makes read-write

MAX_LABEL = 128             # bytes, UTF-8 (IS-13 asks for at least 64)
MAX_DESCRIPTION = 512
MAX_TAGS = 16               # user tags per resource (at least 5)
MAX_TAG_NAME = 128
MAX_TAG_VALUES = 8
MAX_TAG_VALUE = 128


class AnnotationError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status

    def body(self):
        return {"code": self.status, "error": str(self), "debug": None}


def _size(text):
    return len(text.encode("utf-8"))


def listing(engine, kind):
    """The ids below /node/<kind>/, each with a trailing slash."""
    if kind in ("sources", "flows"):
        return []
    res = engine.node_resources()
    return [r["id"] + "/" for r in res[kind]]


def _target(engine, kind, rid):
    """-> (notes key, IS-04 resource, context) or AnnotationError 404."""
    res = engine.node_resources()
    if kind == "self":
        return "node", res["node"], None
    found = next((r for r in res.get(kind, []) if r["id"] == rid), None) \
        if kind in ("devices", "senders", "receivers") else None
    if found is None:
        raise AnnotationError(404, f"no such {kind[:-1] if kind != 'self' else 'node'}")
    if kind == "devices":
        if rid == engine.config["device_id"]:
            return "device:" + rid, found, None
        ip = next((m["ip"] for did, m in engine._device_members().items() if did == rid), None)
        return "device:" + rid, found, ip
    if kind == "receivers":
        return "receiver:" + rid, found, engine.receivers.get(rid)
    with engine.lock:
        stream = next((s for s in engine.streams.values()
                       if s.get("sender_id") == rid and not s.get("external")), None)
    if stream is None:
        raise AnnotationError(404, "no such sender")
    return engine._sender_notes_key(stream), found, stream


def resource(engine, kind, rid=None):
    """The resource as the Annotation API shows it; None when unknown."""
    try:
        _, found, _ = _target(engine, kind, rid)
    except AnnotationError:
        return None
    return {k: found[k] for k in ("id", "version", "label", "description", "tags")}


def _check(body):
    """400 for what the schema forbids, 500 for our own limits."""
    if not isinstance(body, dict):
        raise AnnotationError(400, "the request body has to be a JSON object")
    extra = set(body) - {"label", "description", "tags"}
    if extra:
        raise AnnotationError(400, "unknown property: " + ", ".join(sorted(extra)))
    for name, limit in (("label", MAX_LABEL), ("description", MAX_DESCRIPTION)):
        value = body.get(name)
        if value is not None and not isinstance(value, str):
            raise AnnotationError(400, f"{name} has to be a string or null")
        if isinstance(value, str) and _size(value) > limit:
            raise AnnotationError(500, f"{name} is longer than {limit} bytes")
    tags = body.get("tags")
    if tags is None:
        return
    if not isinstance(tags, dict):
        raise AnnotationError(400, "tags has to be an object or null")
    for name, values in tags.items():
        if values is not None and not (isinstance(values, list)
                                       and all(isinstance(v, str) for v in values)):
            raise AnnotationError(400, f"tag {name}: an array of strings or null")
        if not name.startswith(USER_TAG) or name == USER_TAG:
            raise AnnotationError(500, f"tag {name} cannot be changed here — only tags "
                                       f"named {USER_TAG}… can")
        if _size(name) > MAX_TAG_NAME:
            raise AnnotationError(500, f"tag name longer than {MAX_TAG_NAME} bytes: {name}")
        if values is not None and (len(values) > MAX_TAG_VALUES
                                   or any(_size(v) > MAX_TAG_VALUE for v in values)):
            raise AnnotationError(500, f"tag {name}: at most {MAX_TAG_VALUES} values of "
                                       f"{MAX_TAG_VALUE} bytes each")


def _set_label(engine, kind, key, context, label):
    """Apply a new label (None or "" = back to the default). Raises
    AnnotationError 500 when it cannot be done."""
    label = (label or "").strip()
    if kind == "senders":
        engine.set_stream_name(context["hash"], label)
        return
    if kind == "receivers":
        rx = context
        if not label and rx.members:
            label = "Virtual device"
        if not label and rx.cymatic:
            engine.rename_receiver(rx.nmos_id, "")      # back to the default name
            return
        if not label and rx.lawo:
            label = rx.lawo["stream"]
        if not label:
            dev = next((d for d in engine.receivers.devices if d.ip == rx.dante_device_ip), None)
            last = rx.dante_base_channel + rx.channels - 1
            label = (f"{dev.name if dev else rx.dante_device_ip} RX {rx.dante_base_channel}"
                     + (f"-{last}" if rx.channels > 1 else ""))
        engine.rename_receiver(rx.nmos_id, label)
        return
    if kind == "devices" and context:                # a Dante device: rename the device
        ip = context
        dev = next((d for d in engine.receivers.devices if d.ip == ip and d.reachable), None)
        if dev is None:
            raise AnnotationError(500, "the Dante device does not answer — it cannot be renamed now")
        if not label:
            label = dev.host                         # its factory name (mDNS host name)
            if not label:
                raise AnnotationError(500, "the default name of this Dante device is not "
                                           "known here — set a name instead of resetting it")
        if label != dev.name:
            ok, message = engine.rename_device(ip, label, refresh=False)
            if not ok:
                raise AnnotationError(500, f"Dante device {dev.name}: {message}")
            dev.name = label                         # shown at once; the next scan confirms it
        return
    notes = engine.config["annotations"].setdefault(key, {})
    if label:
        notes["label"] = label
    else:
        notes.pop("label", None)


def patch(engine, kind, rid, body):
    """Apply a PATCH; returns the updated resource. Raises AnnotationError."""
    key, _, context = _target(engine, kind, rid)
    _check(body)
    tags = body.get("tags")
    stored = dict((engine.config["annotations"].get(key) or {}).get("tags") or {})
    if "tags" in body:
        if tags is None:
            stored = {}                              # all read-write tags
        else:
            for name, values in tags.items():
                if values is None:
                    stored.pop(name, None)
                else:
                    stored[name] = list(values)
        if len(stored) > MAX_TAGS:
            raise AnnotationError(500, f"more than {MAX_TAGS} tags on one resource")
    # The label first: on a Dante device it is the one step that can fail.
    if "label" in body:
        _set_label(engine, kind, key, context, body["label"])
    notes = engine.config["annotations"].setdefault(key, {})
    if "description" in body:
        if body["description"]:
            notes["description"] = body["description"]
        else:
            notes.pop("description", None)           # back to the default text
    if "tags" in body:
        if stored:
            notes["tags"] = stored
        else:
            notes.pop("tags", None)
    if not notes:
        engine.config["annotations"].pop(key, None)
    engine.config.save()
    engine.republish(kind, rid, context)
    return resource(engine, kind, rid)


def short_tags(tags):
    """User tags without the namespace, as the UI shows them: name -> values."""
    return {name[len(USER_TAG):]: list(values) for name, values in (tags or {}).items()
            if name.startswith(USER_TAG) and name != USER_TAG}


def set_notes(engine, kind, rid, body):
    """What the UI's editor sends: `description` ("" = the default text) and
    `tags`, the whole set of the resource's own user tags by their short names
    (name -> values); a tag that is not in it is removed. Either may be left
    out. Returns the updated resource; raises AnnotationError."""
    if not isinstance(body, dict):
        raise AnnotationError(400, "the request body has to be a JSON object")
    change = {}
    if "description" in body:
        change["description"] = body["description"] or None
    if "tags" in body:
        wanted = body["tags"] or {}
        if not isinstance(wanted, dict):
            raise AnnotationError(400, "tags has to be an object")
        key, _, _ = _target(engine, kind, rid)
        stored = (engine.config["annotations"].get(key) or {}).get("tags") or {}
        tags = {name: None for name in stored}
        for name, values in wanted.items():
            name = str(name).strip()
            if not name:
                raise AnnotationError(400, "a tag needs a name")
            if isinstance(values, str):
                values = [values]
            tags[USER_TAG + name] = values
        change["tags"] = tags
    return patch(engine, kind, rid, change)
