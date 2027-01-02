"""IS-08 Audio Channel Mapping, as the gateway offers it.

What can be mapped is which channel of the stream a receiver takes goes to
which of its Dante channels — the receiver's `stream_channels`:

    Input  "in-<receiver id>"    the channels of the stream that receiver takes
                                 (parent: that receiver)
    Output "out-<receiver id>"   the receiver's Dante RX channels

An Output takes channels from the Input of its own receiver only, or nothing
(silence). Virtual receivers have no channels of their own; their members do.

And which TX channels of a Dante device a flow (an NMOS sender) carries:

    Input  "in-<device id>"      the TX channels of the Dante device
    Output "out-<sender id>"     the channels of the stream (source_id: its Source)

Such an Output takes every channel from the Input of its device, each TX
channel once, none unrouted. A new map re-creates the flow on the device.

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
        found = [rx for rx in manager.receivers.values() if not rx.members and not rx.foreign]
    return [rx for rx in found if scope is None or engine._receiver_device_id(rx) == scope]


def _input_channels(engine, rx):
    """How many channels the Input of a receiver has: those of the stream it
    is connected to — and never fewer than what is mapped."""
    manager = engine.receivers
    with manager.lock:
        summary = manager.state[rx.nmos_id]["summary"]
        connected = summary.get("channels") if summary.get("active") else None
    return max([connected or IDLE_INPUT_CHANNELS] + rx.sources())


def _senders(engine, scope):
    """(stream, its TX channels, its device id, its Dante device) for every
    registered sender whose channels can be chosen."""
    with engine.lock:
        streams = list(engine.streams.values())
    with engine.receivers.lock:
        devices = {d.ip: d for d in engine.receivers.devices}
    found = []
    for stream in streams:
        channels = engine.sender_channels(stream) if stream.get("sender_id") else None
        if not channels:
            continue
        device_id = engine._stream_device_id(stream)
        if scope is None or device_id == scope:
            found.append((stream, channels, device_id, devices.get(stream.get("src_ip"))))
    return sorted(found, key=lambda f: (f[0].get("name") or "", f[0]["sender_id"]))


def _tx_count(device, channels):
    return max([(device.tx_channels if device else 0) or 0] + channels)


def io(engine, scope=None):
    """GET /io: every Input and Output with what the single paths give."""
    inputs, outputs = {}, {}
    for stream, channels, device_id, device in _senders(engine, scope):
        where = (device.name if device else "") or stream.get("src_ip")
        names = (device.tx_names if device else None) or {}
        inputs.setdefault("in-" + device_id, {
            "properties": {"name": f"{where} TX",
                           "description": f"TX channels of the Dante device {where}"},
            "parent": {"id": None, "type": None},
            "channels": [{"label": names.get(n) or names.get(str(n)) or f"TX {n}"}
                         for n in range(1, _tx_count(device, channels) + 1)],
            "caps": {"reordering": True, "block_size": 1},
        })
        label = stream.get("name") or f"{stream.get('mcast')}:{stream.get('port')}"
        outputs["out-" + stream["sender_id"]] = {
            "properties": {"name": label,
                           "description": f"Channels of the stream {label} sent by {where}"},
            "source_id": stream.get("source_id"),
            "channels": [{"label": f"Stream ch {i + 1}"} for i in range(len(channels))],
            # every channel from its own device, none unrouted
            "caps": {"routable_inputs": ["in-" + device_id]},
        }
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
    for stream, channels, device_id, _ in _senders(engine, scope):
        mapping["out-" + stream["sender_id"]] = {
            str(i): {"input": "in-" + device_id, "channel_index": tx - 1}
            for i, tx in enumerate(channels)}
    if output is not None:
        if output not in mapping:
            return None
        mapping = {output: mapping[output]}
    with _lock:
        return {"activation": dict(_last["activation"]), "map": mapping}


def _sender_action(output, action, stream, current, device_id, device):
    """The TX channels a sender's Output is asked to carry — None when they
    stay as they are. MapError for what a flow cannot do."""
    if not isinstance(action, dict):
        raise MapError(400, "Could not match the request to the schema")
    new, top = list(current), _tx_count(device, current)
    for key, entry in action.items():
        if not isinstance(key, str) or not CHANNEL_KEY.match(key) or int(key) >= len(new):
            raise MapError(400, f"Output '{output}' has no channel '{key}'")
        if not isinstance(entry, dict) or set(entry) != {"input", "channel_index"}:
            raise MapError(400, "Could not match the request to the schema")
        source, index = entry["input"], entry["channel_index"]
        if source is None or index is None:
            raise MapError(400, f"Output '{output}' is a stream of a Dante device: "
                                f"none of its channels can be unrouted")
        if source != "in-" + device_id:
            raise MapError(400, f"Input '{source}' cannot be routed to Output "
                                f"'{output}': it takes the TX channels of its own device")
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < top:
            raise MapError(400, f"Input '{source}' has no channel {index}")
        new[int(key)] = index + 1
    if len(set(new)) != len(new):
        twice = next(c for c in new if new.count(c) > 1)
        raise MapError(400, f"Output '{output}' would carry TX channel {twice} twice — "
                            f"a Dante flow takes each TX channel once")
    return None if new == current else new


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
    senders = {"out-" + found[0]["sender_id"]: found for found in _senders(engine, scope)}
    wanted, wanted_senders = {}, {}
    for output, channels in body["action"].items():
        if output in senders:
            new = _sender_action(output, channels, *senders[output])
            if new is not None:
                wanted_senders[senders[output][0]["sender_id"]] = new
            continue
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
    for sender_id, channels in wanted_senders.items():
        done = engine.set_sender_channels(sender_id, channels)
        if not done or not done[0]:
            raise MapError(500, done[1] if done else "the sender is gone")
    ns = time.time_ns()
    done = {"mode": "activate_immediate", "requested_time": None,
            "activation_time": f"{ns // 1_000_000_000}:{ns % 1_000_000_000}"}
    with _lock:
        _last["activation"] = dict(done)
        _last["count"] += 1
        activation_id = str(_last["count"])
    return {activation_id: {"activation": done, "action": body["action"]}}
