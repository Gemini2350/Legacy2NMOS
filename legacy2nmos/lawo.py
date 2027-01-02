"""Lawo device side: manage devices controlled over Ember+.

Mirrors the Dante UX — add devices by IP, browse them, and (later) expose their
AES67 streams as NMOS senders/receivers. Ember+ trees are device-model specific,
so the Lawo tab ships a tree browser to locate the stream/routing parameters on
a real device before we map them to NMOS.
"""

import json
import re
import socket
import threading

from . import ember


def primary_sdp(sdp):
    """A Lawo sender's SDP as the gateway hands it on. The device always
    writes two legs (`a=group:DUP primary secondary`); a leg that is not in
    use has the address 0.0.0.0. Such a leg is dropped, and the grouping with
    it when only one leg is left — a receiver would otherwise be told to join
    0.0.0.0."""
    head, *media = re.split(r"(?m)^(?=m=)", sdp)
    live = [m for m in media if not re.search(r"(?m)^c=IN IP4 0\.0\.0\.0", m)]
    if not live or len(live) == len(media):
        return sdp
    if len(live) == 1:
        head = re.sub(r"(?m)^a=group:DUP.*\r?\n", "", head)
        live = [re.sub(r"(?m)^a=mid:.*\r?\n", "", live[0])]
    return head + "".join(live)


def tree(client, path, depth=8):
    """Everything below `path` as nested dicts: identifier -> value or dict."""
    out = {}
    for e in client.get_directory(path):
        if not e.identifier:
            continue
        if e.kind == "parameter":
            out[e.identifier] = e.value
        elif e.kind == "node" and depth:
            out[e.identifier] = tree(client, e.path, depth - 1)
    return out


def minimal_sdp(multicast, port, source, channels):
    """An SDP for a connection a controller made with transport parameters
    only: the device subscribes by SDP. L24 / 48 kHz / 1 ms, as AES67 has it."""
    lines = ["v=0", f"o=- 1 0 IN IP4 {source or multicast}", "s=NMOS connection", "t=0 0",
             f"m=audio {int(port)} RTP/AVP 98", f"c=IN IP4 {multicast}/32"]
    if source:
        lines.append(f"a=source-filter: incl IN IP4 {multicast} {source}")
    lines += [f"a=rtpmap:98 L24/48000/{int(channels)}", "a=recvonly", "a=ptime:1",
              "a=mediaclk:direct=0"]
    return "\r\n".join(lines) + "\r\n"


SAMPLE_RATE = 48000          # what an A__line device runs at
DEFAULT_DELAY = 144          # link offset of a receiver made here: 3 ms


def delay_us(samples):
    """A receiver's delay (link offset), which the device counts in samples,
    in microseconds as IS-05 has it."""
    return round(int(samples) * 1_000_000 / SAMPLE_RATE)


def delay_samples(us):
    return max(1, round(int(us) * SAMPLE_RATE / 1_000_000))


def receiver_health(status, error=""):
    """What an Rx stream's status says, in the gateway's words. Seen on an
    A__mic8: 6 while packets arrive, 4 with "No RTP Packets received!", 0
    while nothing is subscribed (and for the device's own sender)."""
    if status == 6:
        return "connected"
    if status == 4 or error:
        return "no_audio"
    return "none"


def stream_key(name):
    """The device's internal key of a stream the gateway makes for `name`."""
    return re.sub(r"[^A-Za-z0-9.-]+", "_", name).strip("_") or "sender"


class LawoManager:
    def __init__(self, config, log):
        self.config = config
        self.log = log
        self.lock = threading.RLock()
        self.state = {}      # "host:port" -> what read() last found on the device
        self.on_change = lambda: None      # the engine reads the devices again

    # ------------------------------------------------------------- devices

    def devices(self):
        with self.lock:
            return list(self.config["lawo_devices"])

    def add_device(self, host, port=9000, label=""):
        host = host.strip()
        if not host:
            return False, "enter a host/IP"
        entry = {"host": host, "port": int(port or 9000),
                 "label": label.strip() or host, "ip": self.ip_of(host)}
        ok, info = self._probe(entry)
        if ok:
            try:
                entry["identity"] = self.identity(host, entry["port"])
            except (OSError, ember.EmberError):
                pass
        with self.lock:
            if not any(d["host"] == host and d["port"] == entry["port"]
                       for d in self.config["lawo_devices"]):
                self.config["lawo_devices"].append(entry)
                self.config.save()
        self.log(f"Lawo device added: {host}:{entry['port']}"
                 + ("" if ok else " (no Ember+ response yet)"))
        self.on_change()
        return True, (info if ok else "added, but no Ember+ response on "
                      f"{host}:{entry['port']} — check routing/port")

    def remove_device(self, host, port):
        with self.lock:
            before = len(self.config["lawo_devices"])
            self.config["lawo_devices"] = [
                d for d in self.config["lawo_devices"]
                if not (d["host"] == host and int(d["port"]) == int(port))]
            if len(self.config["lawo_devices"]) != before:
                self.config.save()
                self.log(f"Lawo device removed: {host}:{port}")
                self.state.pop(f"{host}:{port}", None)
                self.on_change()
                return True
        return False

    def _probe(self, entry):
        try:
            with ember.EmberClient(entry["host"], entry["port"], timeout=2.5) as c:
                els = c.get_directory(None)
            names = ", ".join(e.identifier or f"#{e.number}" for e in els[:4])
            return True, f"connected — root: {names or 'empty'}"
        except (OSError, ember.EmberError):
            return False, ""

    # ------------------------------------------------------------- identity

    @staticmethod
    def ip_of(host):
        """The address a host name stands for; the name itself if it does not
        resolve (streams are matched to their device by this address)."""
        try:
            return socket.gethostbyname(host)
        except OSError:
            return host

    def device_for_ip(self, ip):
        """The Lawo device that has this address, or None."""
        if not ip:
            return None
        with self.lock:
            return next((d for d in self.config["lawo_devices"]
                         if ip in (d.get("ip"), d["host"])), None)

    def identity(self, host, port):
        """/identity (de.l-s-b.emberplus.identity): product, company, serial,
        version, role — whatever of it the device has."""
        with ember.EmberClient(host, int(port), timeout=3.0) as c:
            kids = c.get_directory(self._resolve(c, ("identity",)))
        return {e.identifier: str(e.value) for e in kids
                if e.kind == "parameter" and e.identifier and e.value not in (None, "")}

    # ------------------------------------------------------------- read
    # Where things are, read from an A__mic8 (firmware 4.3.1.2):
    #   /ravenna/routing/outputs/<if>/streams/<stream>/senders/<sender>/sdp
    #   /ravenna/routing/outputs/<if>/streams/<stream>/channels/_N/input
    #   /ravenna/routing/inputs/<if>/streams/<stream>/sourceSDP, status/…
    #   /ravenna/routing/inputs/<name>/_N   physical inputs (micline0)
    #   /ravenna/routing/outputs/<name>/_N  physical outputs (line0)

    def read(self, host, port):
        """What the device has now: identity, senders with their SDP,
        receivers, physical inputs and outputs. Only reads."""
        with ember.EmberClient(host, int(port), timeout=4.0) as c:
            identity = {k: str(v) for k, v in tree(c, self._resolve(c, ("identity",)), 0).items()
                        if v not in (None, "")}
            routing = self._resolve(c, ("ravenna", "routing"))
            axes = {e.identifier: e.path for e in c.get_directory(routing)}
            found = {"identity": identity, "interfaces": [], "senders": [],
                     "receivers": [], "sources": [], "outputs": []}
            for axis in ("outputs", "inputs"):
                for dev in c.get_directory(axes[axis]):
                    if dev.kind != "node" or not dev.identifier:
                        continue
                    kids = {k.identifier: k for k in c.get_directory(dev.path)}
                    if "streams" not in kids:          # physical inputs / outputs
                        chans = sorted((k for k in kids if (k or "").startswith("_")),
                                       key=lambda k: int(k.strip("_") or 0))
                        if chans and axis == "inputs":
                            found["sources"].append(
                                {"name": dev.identifier, "channels": len(chans)})
                        elif chans:                    # ... and what each output plays
                            found["outputs"].append(
                                {"name": dev.identifier, "channels": len(chans),
                                 "inputs": [tree(c, kids[k].path, 0).get("input") or ""
                                            for k in chans]})
                        continue
                    streams = tree(c, kids["streams"].path)
                    if axis == "outputs":
                        found["interfaces"].append(dev.identifier)
                    for key, st in streams.items():
                        if not isinstance(st, dict):
                            continue
                        chans = st.get("channels") or {}
                        order = sorted(chans, key=lambda k: int(k.strip("_") or 0))
                        if axis == "inputs":
                            found["receivers"].append({
                                "interface": dev.identifier, "stream": key,
                                "label": st.get("label") or key,
                                "channels": st.get("channelCount") or len(order),
                                "delay": st.get("delay") or 0,
                                "syntonized": bool(st.get("syntonized")),
                                "sdp": st.get("sourceSDP") or "",
                                "status": ((st.get("status") or {}).get("primary") or {})
                                .get("status"),
                                "error": (((st.get("status") or {}).get("primary") or {})
                                          .get("error") or {}).get("message") or "",
                                "disabled": bool(st.get("disabled"))})
                            continue
                        for sender, sn in (st.get("senders") or {}).items():
                            if not isinstance(sn, dict) or not sn.get("sdp"):
                                continue
                            found["senders"].append({
                                "interface": dev.identifier, "stream": key, "sender": sender,
                                "label": st.get("label") or key,
                                "sdp": primary_sdp(sn["sdp"]),
                                "multicast": sn.get("primaryAddress") or "",
                                "rtp_port": sn.get("primaryPort"),
                                "inputs": [(chans[k] or {}).get("input") or "" for k in order],
                                "disabled": bool(st.get("disabled") or sn.get("disabled"))})
        for r in found["receivers"]:       # the physical outputs each one plays on
            mine = f"{r['interface']}/{r['stream']}/"
            r["outputs"] = [f"{o['name']}/{n + 1}" for o in found["outputs"]
                            for n, src in enumerate(o["inputs"]) if src.startswith(mine)]
        return found

    # ------------------------------------------------------------- browse

    def browse(self, host, port, path=None):
        """Return the child elements at `path` (None = root) of a device."""
        with ember.EmberClient(host, int(port), timeout=3.0) as c:
            els = c.get_directory(path or None)
        return [e.as_dict() for e in els]

    def set_value(self, host, port, path, value, value_type="int"):
        tag = {"int": ember.U_INT, "string": ember.U_UTF8, "real": ember.U_REAL,
               "bool": ember.U_BOOL}.get(value_type, ember.U_INT)
        if tag == ember.U_REAL:
            value = float(value)
        elif tag == ember.U_INT:
            value = int(value)
        elif tag == ember.U_BOOL:
            value = bool(value)
        with ember.EmberClient(host, int(port), timeout=3.0) as c:
            c.set_parameter(path, value, tag)
        self.log(f"Lawo set {host}:{port} {path} = {value!r}")

    # ------------------------------------------------------------- A__line ops
    # Documented Ember+ API (A__line User Guide v1.8, ch. 9). Functions live
    # under /ravenna/routing/functions; paths are resolved by identifier so we
    # don't depend on numeric OIDs (which vary per device).

    _FUNC_BASE = ("ravenna", "routing", "functions")

    def _resolve(self, client, names, start=None):
        """Resolve a path of identifiers to a dotted numeric Ember+ path."""
        path = start
        for name in names:
            children = client.get_directory(path)
            match = next((e for e in children if e.identifier == name), None)
            if match is None:
                raise ember.EmberError(f"Ember+ node '{name}' not found under "
                                       f"{path or 'root'}")
            path = match.path
        return path

    def _invoke_func(self, host, port, func_name, args):
        with ember.EmberClient(host, int(port), timeout=4.0) as c:
            fpath = self._resolve(c, self._FUNC_BASE + (func_name,))
            success, result = c.invoke(fpath, args)
        return success, result

    S = ember.U_UTF8
    I = ember.U_INT
    B = ember.U_BOOL

    def create_input_stream(self, host, port, interface, stream_id,
                            delay=32, syntonized=False):
        return self._invoke_func(host, port, "createInputStream",
                                 [(interface, self.S), (stream_id, self.S),
                                  (delay, self.I), (syntonized, self.B)])

    def set_input_sdp(self, host, port, interface, stream_id, sdp):
        """Subscribe an existing Rx stream to a source by SDP (IS-05 activate)."""
        with ember.EmberClient(host, int(port), timeout=4.0) as c:
            path = self._resolve(c, ("ravenna", "routing", "inputs", interface,
                                     "streams", stream_id, "sourceSDP"))
            c.set_parameter(path, sdp, ember.U_UTF8)

    def create_output_stream(self, host, port, interface, stream_id, channels):
        return self._invoke_func(host, port, "createOutputStream",
                                 [(interface, self.S), (stream_id, self.S),
                                  (int(channels), self.I)])

    def create_output_sender(self, host, port, interface, stream_id, sender_id,
                             multicast, rtp_port=5004, codec=1, frame_size=48,
                             ttl=64):
        # codec: 0=L16, 1=L24, 2=L32, 3=AM824
        return self._invoke_func(host, port, "createOutputStreamSender",
                                 [(interface, self.S), (stream_id, self.S),
                                  (sender_id, self.S), (multicast, self.S),
                                  (int(rtp_port), self.I), (True, self.B),
                                  ("", self.S), (0, self.I), (False, self.B),
                                  (0, self.I), (int(codec), self.I),
                                  (int(frame_size), self.I), (int(ttl), self.I)])

    def connect_channel(self, host, port, output_path, input_path):
        return self._invoke_func(host, port, "connectChannel",
                                 [(output_path, self.S), (input_path, self.S)])

    # ------------------------------------------------------------- senders
    # A sender the gateway makes itself: a Tx stream of N channels, one
    # multicast sender on it, and the device's physical inputs connected to
    # its channels (A__line User Guide 9.3/9.4). What an existing sender is
    # set to is not in the documented tree ("TBD"), so existing ones are not
    # read. UNVERIFIED against a device.

    def io(self, host, port):
        """What a sender can be made of: the streaming interfaces (strm0) and
        the physical inputs with their channel count (the mono matrix' input
        axis: /ravenna/routing/inputs)."""
        interfaces, sources = [], []
        with ember.EmberClient(host, int(port), timeout=4.0) as c:
            for axis in ("outputs", "inputs"):
                root = self._resolve(c, ("ravenna", "routing", axis))
                for dev in c.get_directory(root):
                    if dev.kind != "node" or not dev.identifier:
                        continue
                    kids = c.get_directory(dev.path)
                    streaming = any(k.identifier == "streams" for k in kids)
                    if axis == "outputs" and streaming:
                        interfaces.append(dev.identifier)
                    elif axis == "inputs" and not streaming:
                        count = sum(1 for k in kids if (k.identifier or "").startswith("_"))
                        if count:
                            sources.append({"name": dev.identifier, "channels": count})
        return {"interfaces": interfaces, "sources": sources}

    @staticmethod
    def _failed(result):
        """The error of a function call, "" when it went through."""
        success, values = result
        text = next((v for v in values if isinstance(v, str) and v.strip()), "")
        try:            # {"code":17,"error":{"message":"Stream already exists …"},…}
            answer = json.loads(text)
            text = (answer.get("error") or {}).get("message") or answer.get("message") or text
        except (ValueError, AttributeError):
            pass
        return text or ("" if success else "the device refused the call")

    def create_sender(self, host, port, interface, stream_id, source, first,
                      channels, multicast, rtp_port=5004, label=""):
        """Make a Tx stream with one multicast sender and connect `channels`
        inputs of `source`, from channel `first` (1-based), to it. -> (ok, msg)"""
        err = self._failed(self.create_output_stream(host, port, interface, stream_id, channels))
        if err:
            return False, f"createOutputStream: {err}"
        sender_id = "s_" + stream_id                 # as the device names its own
        err = self._failed(self.create_output_sender(host, port, interface, stream_id,
                                                     sender_id, multicast, rtp_port))
        if not err:
            for n in range(int(channels)):
                err = self._failed(self.connect_channel(
                    host, port, f"{interface}/{stream_id}/{n}", f"{source}/{int(first) - 1 + n}"))
                if err:
                    err = f"connectChannel {n + 1}: {err}"
                    break
        else:
            err = f"createOutputStreamSender: {err}"
        if err:
            self.delete_sender(host, port, interface, stream_id, sender_id)   # nothing half-made
            return False, err
        if label and label != stream_id:
            self._invoke_func(host, port, "setOutputStreamLabel",
                              [(f"{interface}/{stream_id}", self.S), (label, self.S)])
        try:
            self._invoke_func(host, port, "saveRouting", [])        # keep it over a restart
        except (OSError, ember.EmberError):
            pass
        return True, "ok"

    def delete_sender(self, host, port, interface, stream_id, sender_id):
        """Remove a sender the gateway made, and its stream. -> (ok, msg)"""
        try:
            self._invoke_func(host, port, "deleteOutputStreamSender",
                              [(interface, self.S), (stream_id, self.S), (sender_id, self.S)])
            err = self._failed(self._invoke_func(
                host, port, "deleteOutputStream", [(interface, self.S), (stream_id, self.S)]))
            self._invoke_func(host, port, "saveRouting", [])        # gone after a restart too
        except (OSError, ember.EmberError) as e:
            return False, str(e)
        return (False, err) if err else (True, "ok")

    # ------------------------------------------------------------- receivers
    # An Rx stream takes its source as an SDP (subscribeSDP); an empty SDP
    # lets go of it. Its channels play where they are connected to a physical
    # output. Checked against an A__mic8.

    def subscribe(self, host, port, interface, stream_id, sdp):
        """Point an Rx stream at the stream this SDP describes; "" = at
        nothing. A second media section is taken as the second leg. -> (ok, msg)"""
        legs = len(re.findall(r"(?m)^m=", sdp))
        try:
            err = self._failed(self._invoke_func(
                host, port, "subscribeSDP",
                [(interface, self.S), (stream_id, self.S), (sdp, self.S),
                 (0, self.I), (1 if legs > 1 else -1, self.I)]))
            if not err:
                self._invoke_func(host, port, "saveRouting", [])
        except (OSError, ember.EmberError) as e:
            return False, str(e)
        return (False, err) if err else (True, "ok")

    def create_receiver(self, host, port, interface, stream_id, output, first,
                        channels, label="", delay=DEFAULT_DELAY):
        """Make an Rx stream and connect its first `channels` channels to the
        outputs of `output`, from output `first` (1-based). -> (ok, msg)"""
        try:
            err = self._failed(self.create_input_stream(host, port, interface, stream_id, delay))
            if err:
                return False, f"createInputStream: {err}"
            for n in range(int(channels)):
                err = self._failed(self.connect_channel(
                    host, port, f"{output}/{int(first) - 1 + n}", f"{interface}/{stream_id}/{n}"))
                if err:
                    self.delete_receiver(host, port, interface, stream_id)   # nothing half-made
                    return False, f"connectChannel {n + 1}: {err}"
            if label and label != stream_id:
                self.rename_receiver(host, port, interface, stream_id, label)
            self._invoke_func(host, port, "saveRouting", [])
        except (OSError, ember.EmberError) as e:
            return False, str(e)
        return True, "ok"

    def set_delay(self, host, port, interface, stream_id, samples, syntonized=False):
        """Give an Rx stream another delay (link offset, in samples). The
        delay itself is read-only; forceInputStream writes the stream anew and
        keeps its source and its outputs (seen on an A__mic8). -> (ok, msg)"""
        try:
            err = self._failed(self._invoke_func(
                host, port, "forceInputStream",
                [(interface, self.S), (stream_id, self.S), (int(samples), self.I),
                 (bool(syntonized), self.B)]))
            if not err:
                self._invoke_func(host, port, "saveRouting", [])
        except (OSError, ember.EmberError) as e:
            return False, str(e)
        return (False, err) if err else (True, "ok")

    def rename_receiver(self, host, port, interface, stream_id, label):
        return self._invoke_func(host, port, "setInputStreamLabel",
                                 [(f"{interface}/{stream_id}", self.S), (label, self.S)])

    def delete_receiver(self, host, port, interface, stream_id):
        """Remove an Rx stream; the outputs it played on are left without a
        source by the device. -> (ok, msg)"""
        try:
            err = self._failed(self._invoke_func(
                host, port, "deleteInputStream", [(interface, self.S), (stream_id, self.S)]))
            self._invoke_func(host, port, "saveRouting", [])
        except (OSError, ember.EmberError) as e:
            return False, str(e)
        return (False, err) if err else (True, "ok")

    # ------------------------------------------------------------- preamp
    # The microphone / line inputs: /IoControl/Boards/_0/InputChannels/_N/MicLine.
    # An input is in MIC or LINE mode (LineMode) and has a gain for each; pad
    # (20 dB on an A__mic8), +48 V and low cut belong to MIC. The device gives
    # the values and the limits, and cuts a gain off at them. Checked against
    # an A__mic8 — all but switching +48 V on.

    _PREAMP = ("IoControl", "Boards", "_0", "InputChannels")
    PREAMP = {"mic_gain": (("Microphone", "Gain"), ember.U_REAL),
              "line_gain": (("Line", "Gain"), ember.U_REAL),
              "line": (("LineMode",), ember.U_BOOL),
              "pad": (("Microphone", "Pad"), ember.U_BOOL),
              "phantom": (("Microphone", "PhantomPower"), ember.U_BOOL),
              "lowcut": (("Microphone", "LowCutFrequency"), ember.U_INT)}

    def preamp(self, host, port):
        """The inputs' preamp settings as the device has them now, with the
        limits of the two gains and the names of the low cut steps."""
        with ember.EmberClient(host, int(port), timeout=4.0) as c:
            root = self._resolve(c, self._PREAMP)
            chans = {k: v for k, v in tree(c, root).items()
                     if isinstance(v, dict) and "MicLine" in v}
            order = sorted(chans, key=lambda k: int(k.strip("_") or 0))
            out = {"inputs": [], "mic_gain": [0, 0], "line_gain": [0, 0], "lowcut_options": []}
            if order:
                first = self._resolve(c, (order[0], "MicLine"), root)
                for key, node in (("mic_gain", "Microphone"), ("line_gain", "Line")):
                    for e in c.get_directory(self._resolve(c, (node,), first)):
                        if e.identifier == "Gain":
                            out[key] = [e.extra.get("minimum"), e.extra.get("maximum")]
                        elif e.identifier == "LowCutFrequency":
                            out["lowcut_options"] = e.extra.get("enumeration") or []
        for n, key in enumerate(order):
            ml = chans[key]["MicLine"]
            mic, line = ml.get("Microphone") or {}, ml.get("Line") or {}
            out["inputs"].append({
                "channel": n + 1, "line": bool(ml.get("LineMode")),
                "mic_gain": mic.get("Gain"), "line_gain": line.get("Gain"),
                "pad": bool(mic.get("Pad")), "phantom": bool(mic.get("PhantomPower")),
                "overload": bool(mic.get("PhantomPowerOverload")),
                "lowcut": mic.get("LowCutFrequency") or 0,
                "effective": ml.get("EffectiveGain")})
        return out

    def set_preamp(self, host, port, channel, what, value):
        """Set one preamp value of input `channel` (1-based); returns the
        settings as the device has them afterwards. Raises ValueError."""
        if what not in self.PREAMP:
            raise ValueError(f"unknown preamp setting '{what}'")
        names, tag = self.PREAMP[what]
        try:
            channel = int(channel)
            value = (float(value) if tag == ember.U_REAL
                     else int(value) if tag == ember.U_INT else bool(value))
        except (TypeError, ValueError):
            raise ValueError("channel and value must be numbers") from None
        if channel < 1 or (tag == ember.U_INT and value < 0):
            raise ValueError("no such input or step")
        with ember.EmberClient(host, int(port), timeout=4.0) as c:
            path = self._resolve(c, self._PREAMP + (f"_{channel - 1}", "MicLine") + names)
            c.set_parameter(path, value, tag)
        self.log(f"Lawo {host}: input {channel} {what} = {value}")
        return self.preamp(host, port)

    # ------------------------------------------------------------- UI data

    def as_api(self):
        out = []
        for d in self.devices():
            st = self.state.get(f"{d['host']}:{d['port']}") or {}
            out.append(dict(
                d, online=bool(st.get("online")), error=st.get("error") or "",
                interfaces=st.get("interfaces") or [], sources=st.get("sources") or [],
                outputs=st.get("outputs") or [],
                senders=[{k: v for k, v in x.items() if k != "sdp"}
                         for x in st.get("senders") or []],
                receivers=[{k: v for k, v in x.items() if k != "sdp"}
                           for x in st.get("receivers") or []]))
        return {"devices": out}
