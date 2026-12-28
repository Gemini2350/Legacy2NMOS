"""IS-08 Audio Channel Mapping, as the gateway offers it.

What can be mapped is which channel of the stream a receiver takes goes to
which of its Dante channels — the receiver's `stream_channels`:

    Input  "in-<receiver id>"    the channels of the stream that receiver takes
                                 (parent: that receiver)
    Output "out-<receiver id>"   the receiver's Dante RX channels

An Output takes channels from the Input of its own receiver only, or nothing
(silence). Virtual receivers have no channels of their own; their members do.

Every Dante device has its own instance of the API (…/channelmapping/v1.0/
<device id>/); without a device id all of them are shown. Activations are
immediate only.
"""
import re
import threading
import time
import uuid

UNROUTED = {"input": None, "channel_index": None}
NO_ACTIVATION = {"mode": None, "requested_time": None, "activation_time": None}
CHANNEL_KEY = re.compile(r"^(0|([1-9][0-9]*))$")
IDLE_INPUT_CHANNELS = 8      # channels offered while no stream is connected

_lock = threading.Lock()
_last = {"activation": dict(NO_ACTIVATION), "count": 0}


class MapError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status

    def body(self):
        return {"code": self.status, "error": str(self), "debug": None}


def is_device_id(text):
    try:
        return str(uuid.UUID(text)) == text.lower()
    except ValueError:
        return False


def _receivers(engine, scope):
    """The receivers with channels of their own, of one device or of all."""
    manager = engine.receivers
    with manager.lock:
        found = [rx for rx in manager.receivers.values() if not rx.members]
    return [rx for rx in found if scope is None or engine._receiver_device_id(rx) == scope]


def _input_channels(engine, rx):
    """How many channels the Input of a receiver has: those of the stream it
    is connected to — and never fewer than what is mapped."""
    manager = engine.receivers
    with manager.lock:
        summary = manager.state[rx.nmos_id]["summary"]
        connected = summary.get("channels") if summary.get("active") else None
    return max([connected or IDLE_INPUT_CHANNELS] + rx.sources())


def io(engine, scope=None):
    """GET /io: every Input and Output with what the single paths give."""
    inputs, outputs = {}, {}
    names = {d.ip: d.name for d in engine.receivers.devices}
    for rx in _receivers(engine, scope):
        device = names.get(rx.dante_device_ip) or rx.dante_device_ip
        last = rx.dante_base_channel + rx.channels - 1
        span = f"{rx.dante_base_channel}" + (f"-{last}" if rx.channels > 1 else "")
        inputs["in-" + rx.nmos_id] = {
            "properties": {"name": f"{rx.label} stream",
                           "description": f"Channels of the stream the receiver "
                                          f"{rx.label} takes"},
            "parent": {"id": rx.nmos_id, "type": "receiver"},
            "channels": [{"label": f"Stream ch {i + 1}"}
                         for i in range(_input_channels(engine, rx))],
            "caps": {"reordering": True, "block_size": 1},
        }
        outputs["out-" + rx.nmos_id] = {
            "properties": {"name": f"{device} RX {span}",
                           "description": f"Dante RX channels {span} of {device} "
                                          f"(receiver {rx.label})"},
            "source_id": None,
            "channels": [{"label": f"Dante RX {rx.dante_base_channel + i}"}
                         for i in range(rx.channels)],
            # its own receiver's stream, or nothing
            "caps": {"routable_inputs": ["in-" + rx.nmos_id, None]},
        }
    return {"inputs": inputs, "outputs": outputs}


def _entries(rx):
    return {str(i): ({"input": "in-" + rx.nmos_id, "channel_index": src - 1}
                     if src else dict(UNROUTED))
            for i, src in enumerate(rx.sources())}


def active(engine, scope=None, output=None):
    """GET /map/active (one Output: /map/active/<output id>); None for an
    Output that does not exist."""
    mapping = {"out-" + rx.nmos_id: _entries(rx) for rx in _receivers(engine, scope)}
    if output is not None:
        if output not in mapping:
            return None
        mapping = {output: mapping[output]}
    with _lock:
        return {"activation": dict(_last["activation"]), "map": mapping}


def activate(engine, body, scope=None):
    """POST /map/activations. -> the response body (200). The whole request is
    refused (MapError) when any part of it cannot be done; what it does not
    name stays as it is."""
    if not isinstance(body, dict) or not isinstance(body.get("activation"), dict) \
            or not isinstance(body.get("action"), dict):
        raise MapError(400, "Could not match the request to the schema")
    mode = body["activation"].get("mode")
    if mode in ("activate_scheduled_absolute", "activate_scheduled_relative"):
        raise MapError(400, "Scheduled activations are not offered by this device — "
                            "use activate_immediate")
    if mode != "activate_immediate":
        raise MapError(400, "Could not match the request to the schema")
    by_output = {"out-" + rx.nmos_id: rx for rx in _receivers(engine, scope)}
    wanted = {}
    for output, channels in body["action"].items():
        rx = by_output.get(output)
        if rx is None:
            raise MapError(400, f"There is no Output '{output}'")
        if not isinstance(channels, dict):
            raise MapError(400, "Could not match the request to the schema")
        sources = rx.sources()
        offered = _input_channels(engine, rx)
        for key, entry in channels.items():
            if not isinstance(key, str) or not CHANNEL_KEY.match(key) \
                    or int(key) >= rx.channels:
                raise MapError(400, f"Output '{output}' has no channel '{key}'")
            if not isinstance(entry, dict) or set(entry) != {"input", "channel_index"}:
                raise MapError(400, "Could not match the request to the schema")
            source, index = entry["input"], entry["channel_index"]
            if source is None and index is None:
                sources[int(key)] = 0
                continue
            if source is None or index is None:
                raise MapError(400, "input and channel_index are either both null "
                                    "(unrouted) or both set")
            if source != "in-" + rx.nmos_id:
                raise MapError(400, f"Input '{source}' cannot be routed to Output "
                                    f"'{output}': it takes the stream of its own "
                                    f"receiver only")
            if isinstance(index, bool) or not isinstance(index, int) \
                    or not 0 <= index < offered:
                raise MapError(400, f"Input '{source}' has no channel {index}")
            sources[int(key)] = index + 1
        if sources != rx.sources():     # what stays as it is is not connected again
            wanted[rx.nmos_id] = sources
    for rid, sources in wanted.items():
        try:
            engine.set_receiver_channels(rid, sources)
        except ValueError as e:
            raise MapError(400, str(e))
    ns = time.time_ns()
    done = {"mode": "activate_immediate", "requested_time": None,
            "activation_time": f"{ns // 1_000_000_000}:{ns % 1_000_000_000}"}
    with _lock:
        _last["activation"] = dict(done)
        _last["count"] += 1
        activation_id = str(_last["count"])
    return {activation_id: {"activation": done, "action": body["action"]}}
