"""Dante receiver side: config-backed receiver maps, IS-05 state, activation.

One NMOS receiver = N Dante RX channels (default 2). On IS-05 activation the
SDP (or transport_params) is translated into Dante control commands and sent
to the device (the gateway always operates live).
"""

import copy
import threading
import time
import uuid
from dataclasses import asdict

from .dante_sdp import SdpParams, parse_aes67_sdp
from .translate import ReceiverMap, check_stream_channels, translate


# IS-05 transport parameter from the NMOS parameter register (ST 2110-10 /
# VSF TR-10-8): the delay a receiver plays a stream out with, in microseconds.
# For a Dante device that is its AES67 receive latency. The register also
# allows "auto" = "the minimum achievable delay is selected"; the gateway
# cannot tell what a Dante device can achieve for a given stream, so it does
# not offer that — the constraints say minimum and maximum instead.
LINK_OFFSET = "ext_link_offset_delay"


def empty_staged():
    return {
        "receiver_id": None,
        "sender_id": None,
        "master_enable": False,
        "activation": {"mode": None, "requested_time": None, "activation_time": None},
        "transport_file": {"data": None, "type": None},
        "transport_params": [{}],
    }


def _fresh_state():
    return {
        "staged": empty_staged(),
        "active": empty_staged(),
        "summary": {"active": False, "source": "", "sender_id": None},
        "last_result": [],       # translate() steps of the last activation
        "last_ack": None,        # True/False: did the device ACK the commands
        "last_activation": 0,
        "stream_health": "none",  # 'connected' | 'no_audio' | 'no_channel' | 'none'
        "rx_status_codes": [],     # raw per-channel Dante subscription codes
        "clock": {"sync": "", "role": "", "gm": ""},   # PTP state of the device
        "link_offset_us": None,   # AES67 latency the device had when the running
                                  # connection was made (it keeps that one)
    }


class ReceiverManager:
    """Holds the configured Dante receivers and their IS-05 state."""

    def __init__(self, config, log):
        self.config = config
        self.log = log
        self.lock = threading.RLock()
        self.receivers = {}   # nmos_id -> ReceiverMap
        self.state = {}       # nmos_id -> state dict
        self.devices = []     # discovered Dante devices (dataclasses)
        self.devices_updated = 0.0
        self.unanswered = {}  # ip -> "refused" | "silent": announced, not controllable
        self.sender_devices = lambda: ()    # addresses of devices with senders (engine)
        self.lawo = None                    # LawoManager (engine): receivers on Lawo devices
        self.cymatic = None                 # CymaticManager (engine)
        self.sender_for = lambda mcast, port: None   # NMOS sender on this address (engine)
        self.gave_up = set()  # announced devices that stopped answering in the last
                              # scan: no longer asked (see refresh_devices)
        self._netaudio_missing_logged = False
        self._status_listeners = []  # fns(nmos_id) — engine + IS-12 monitors
        self._clock_listeners = []   # fns(nmos_id) — IS-12 monitors
        self._reachable = {}         # device ip -> last reachable state (None at start)
        for r in config["receivers"]:
            rx = ReceiverMap(**r)
            self.receivers[rx.nmos_id] = rx
            self.state[rx.nmos_id] = _fresh_state()

    # ------------------------------------------------------------- config

    def add(self, label, dante_device_ip, dante_base_channel, channels=2, nmos_id=None):
        """nmos_id: the id to give it (derived from the device's MAC by the
        engine); a random one when none is given or it is taken already."""
        rx = ReceiverMap(label=label, dante_device_ip=dante_device_ip,
                         dante_base_channel=int(dante_base_channel),
                         channels=int(channels))
        with self.lock:
            if nmos_id and nmos_id not in self.receivers:
                rx.nmos_id = nmos_id
            self.receivers[rx.nmos_id] = rx
            self.state[rx.nmos_id] = _fresh_state()
            self.config["receivers"].append(asdict(rx))
            self.config.save()
        self.log(f"Receiver added: {rx.label} -> {rx.dante_device_ip} "
                 f"ch{rx.dante_base_channel}+{rx.channels}")
        return rx

    def rename(self, nmos_id, label):
        """Change a receiver's label (persisted). Returns the receiver or None."""
        label = (label or "").strip()
        with self.lock:
            rx = self.receivers.get(nmos_id)
            if not rx or not label:
                return None
            old, rx.label = rx.label, label
            for r in self.config["receivers"]:
                if r.get("nmos_id") == nmos_id:
                    r["label"] = label
            self.config.save()
        self.log(f"Receiver renamed: {old} -> {label}")
        return rx

    def add_virtual(self, label, members, channels=None):
        """A virtual receiver: one NMOS receiver that connects several
        ordinary receivers — on any Dante devices — together. Which stream
        channel goes where is each member's own channel map. `channels` is
        the channel count of the stream it takes; by default the highest
        stream channel a member uses. Raises ValueError."""
        label = (label or "").strip()
        members = list(dict.fromkeys(members or []))
        if not label:
            raise ValueError("a virtual device needs a name")
        with self.lock:
            if not members:
                raise ValueError("a virtual device needs at least one receiver")
            for mid in members:
                member = self.receivers.get(mid)
                if member is None:
                    raise ValueError(f"no such receiver: {mid}")
                if member.members:
                    raise ValueError(f"{member.label} is a virtual device itself")
                other = next((v for v in self.receivers.values() if mid in v.members), None)
                if other:
                    raise ValueError(f"{member.label} already belongs to {other.label}")
            if not channels:
                channels = max([c for mid in members for c in self.receivers[mid].sources()]
                               + [1])
            rx = ReceiverMap(label=label, dante_device_ip="", dante_base_channel=0,
                             channels=int(channels), members=members)
            self.receivers[rx.nmos_id] = rx
            self.state[rx.nmos_id] = _fresh_state()
            self.config["receivers"].append(asdict(rx))
            self.config.save()
            names = ", ".join(self.receivers[mid].label for mid in members)
        self.log(f"Virtual device added: {rx.label} = {names} ({rx.channels}ch)")
        return rx

    def virtual_of(self, nmos_id):
        """The virtual receiver an ordinary receiver belongs to, or None."""
        with self.lock:
            return next((v for v in self.receivers.values() if nmos_id in v.members), None)

    def _members_of(self, rx):
        with self.lock:
            return [self.receivers[mid] for mid in rx.members if mid in self.receivers]

    def set_stream_channels(self, nmos_id, stream_channels):
        """Which stream channel each Dante channel of the receiver takes
        (persisted). A connection that is up is made again with the new map,
        so the change is heard at once. Returns the receiver or None; raises
        ValueError for a map that does not fit the receiver."""
        with self.lock:
            rx = self.receivers.get(nmos_id)
            if not rx:
                return None
            if rx.foreign:
                raise ValueError("the channels of this receiver are set on the device")
            if rx.members:
                raise ValueError("a virtual device has no channels of its own — "
                                 "set them on its receivers")
            chosen = check_stream_channels(stream_channels, rx.channels)
            if chosen == rx.stream_channels:
                return rx
            rx.stream_channels = chosen
            for r in self.config["receivers"]:
                if r.get("nmos_id") == nmos_id:
                    r["stream_channels"] = list(chosen)
            self.config.save()
            state = self.state[nmos_id]
            active = copy.deepcopy(state["active"]) if state["summary"]["active"] else None
        self.log(f"Receiver {rx.label}: Dante ch "
                 f"{', '.join(str(rx.dante_base_channel + i) for i in range(rx.channels))} "
                 f"<- stream ch {', '.join(str(c) if c else 'none' for c in rx.sources())}")
        if active is not None:
            try:
                self._activate(rx, active)
            except Exception as e:  # noqa: BLE001 — the map is stored either way
                self.log(f"Receiver {rx.label}: connecting again with the new "
                         f"stream channels failed: {e}")
        return rx

    def _used_channels(self, rx):
        """The Dante channels of a receiver that take a stream channel."""
        return [rx.dante_base_channel + i for i, src in enumerate(rx.sources()) if src]

    def _fed_channels(self, rx, state):
        """The Dante channels of a receiver the connected stream really feeds:
        those whose stream channel the stream has. A mono stream feeds nothing
        to a receiver that takes stream channel 2."""
        have = (state.get("summary") or {}).get("channels")
        return [rx.dante_base_channel + i for i, src in enumerate(rx.sources())
                if src and (not have or src <= have)]

    def remove(self, nmos_id):
        with self.lock:
            rx = self.receivers.pop(nmos_id, None)
            self.state.pop(nmos_id, None)
            if rx:
                self.config["receivers"] = [
                    r for r in self.config["receivers"]
                    if r.get("nmos_id") != nmos_id]
                # a virtual device loses a member that is removed
                for v in self.receivers.values():
                    if nmos_id in v.members:
                        v.members.remove(nmos_id)
                        for r in self.config["receivers"]:
                            if r.get("nmos_id") == v.nmos_id:
                                r["members"] = list(v.members)
                self.config.save()
        if rx:
            self.log(f"Receiver removed: {rx.label}")
        return rx

    # ------------------------------------------------------------- IS-05

    def get(self, nmos_id):
        return self.receivers.get(nmos_id)

    def add_status_listener(self, fn):
        self._status_listeners.append(fn)

    def add_clock_listener(self, fn):
        """fn(nmos_id) when the PTP state of a receiver's device changed. Kept
        apart from the status listeners: the registry has no use for it."""
        self._clock_listeners.append(fn)

    def _notify_status(self, nmos_id):
        for fn in self._status_listeners:
            try:
                fn(nmos_id)
            except Exception as e:  # noqa: BLE001
                self.log(f"status listener error: {e}")

    def subscription(self, nmos_id):
        """Current IS-04 subscription {sender_id, active} for a receiver."""
        with self.lock:
            s = self.state[nmos_id]["summary"]
            return {"sender_id": s.get("sender_id") if s["active"] else None,
                    "active": bool(s["active"])}

    def staged(self, nmos_id):
        with self.lock:
            return self.state[nmos_id]["staged"]

    def active(self, nmos_id):
        with self.lock:
            return self.state[nmos_id]["active"]

    # ---- ext_link_offset_delay: the device's AES67 receive latency

    def _device_of(self, rx):
        return next((d for d in self.devices if d.ip == rx.dante_device_ip), None)

    def _link_offset_of(self, rx):
        """(latency, smallest, largest) in µs as the device last reported them,
        or None when it reports no latency (offline, no AES67)."""
        if rx.cymatic:              # the device's playout delay, with its limits
            d = rx.cymatic.get("delay") or {}
            per = d.get("us_per_sample") or 0
            if not d.get("samples") or not per:
                return None
            return (round(d["samples"] * per), round((d.get("min") or 0) * per),
                    round((d.get("max") or 0) * per))
        if rx.lawo:                 # its delay, which the device counts in samples
            from .lawo import delay_us
            samples = rx.lawo.get("delay")
            return (delay_us(samples), delay_us(1), 0) if samples else None
        dev = self._device_of(rx)
        if dev is None or not dev.reachable or not dev.aes67_latency_us:
            return None
        return dev.aes67_latency_us, dev.aes67_latency_min_us, dev.aes67_latency_max_us

    def _with_link_offset(self, rx, resource, running_us=None):
        """A copy of a staged / active resource whose legs carry the link
        offset: what a controller staged, else the delay of the running
        connection, else what the device is set to right now."""
        current = self._link_offset_of(rx)
        fallback = running_us if running_us else (current[0] if current else None)
        out = dict(resource)
        legs = []
        for leg in resource.get("transport_params") or [{}]:
            leg = dict(leg or {})
            if running_us:
                leg[LINK_OFFSET] = running_us
            elif LINK_OFFSET not in leg and fallback:
                leg[LINK_OFFSET] = fallback
            legs.append(leg)
        out["transport_params"] = legs
        return out

    def staged_view(self, nmos_id):
        """IS-05 /staged as served."""
        with self.lock:
            return self._with_link_offset(self.receivers[nmos_id],
                                          self.state[nmos_id]["staged"])

    def active_view(self, nmos_id):
        """IS-05 /active as served: a running connection shows the delay it
        was made with, whatever the device has been set to since."""
        with self.lock:
            state = self.state[nmos_id]
            running = state["link_offset_us"] if state["summary"]["active"] else None
            return self._with_link_offset(self.receivers[nmos_id], state["active"], running)

    def constraints(self, nmos_id):
        """IS-05 /constraints: one entry per leg with the parameters /staged
        shows; the link offset is limited to what the device takes."""
        with self.lock:
            rx = self.receivers[nmos_id]
            current = self._link_offset_of(rx)
            legs = self._with_link_offset(rx, self.state[nmos_id]["staged"])["transport_params"]
        out = []
        for leg in legs:
            entry = {key: {} for key in leg}
            if LINK_OFFSET in entry and current and current[1] and current[2]:
                entry[LINK_OFFSET] = {"minimum": current[1], "maximum": current[2]}
            out.append(entry)
        return out

    def clear_staged_link_offset(self, device_ip):
        """Drop a staged ext_link_offset_delay from every receiver on this
        device. Called after the latency was set another way (UI, default), so
        an older staged value does not overwrite it at the next activation."""
        with self.lock:
            for nmos_id, rx in self.receivers.items():
                if rx.dante_device_ip != device_ip:
                    continue
                for leg in self.state[nmos_id]["staged"].get("transport_params") or []:
                    leg.pop(LINK_OFFSET, None)

    def reconnect_device(self, device_ip):
        """Connect every running receiver on this device again: unsubscribe,
        then subscribe as before. A running stream keeps the latency it was
        connected with, so this is what makes a new latency heard. Returns the
        names of the receivers connected again."""
        with self.lock:
            running = [(rx, copy.deepcopy(self.state[nmos_id]["active"]))
                       for nmos_id, rx in self.receivers.items()
                       if rx.dante_device_ip == device_ip and not rx.members
                       and self.state[nmos_id]["summary"].get("active")]
        done = []
        for rx, active in running:
            for leg in active.get("transport_params") or []:
                leg.pop(LINK_OFFSET, None)        # the device has the new one already
            try:
                self._deactivate(rx)
                self._activate(rx, active)
                done.append(rx.label)
            except Exception as e:  # noqa: BLE001 — the others are still tried
                self.log(f"Receiver {rx.label}: connecting again failed: {e}")
        return done

    def _check_link_offset(self, rx, legs):
        """Refuse a staged link offset the device cannot be given (-> 400)."""
        if rx.members:
            for member in self._members_of(rx):     # every device must take it
                self._check_link_offset(member, legs)
            return
        for leg in legs or []:
            if not isinstance(leg, dict) or LINK_OFFSET not in leg:
                continue
            value = leg[LINK_OFFSET]
            with self.lock:
                current = self._link_offset_of(rx)
            if current is None:
                raise ValueError(f"{LINK_OFFSET}: the Dante device of this receiver reports "
                                 "no AES67 latency (offline, or AES67 is off)")
            low, high = current[1], current[2]
            limits = f"{low} to {high} microseconds" if low and high else "microseconds"
            if value == "auto":
                raise ValueError(f"{LINK_OFFSET}: \"auto\" is not offered by this receiver "
                                 f"— give the delay as a number, {limits}")
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{LINK_OFFSET} must be a whole number of microseconds")
            if (low and value < low) or (high and value > high) or value <= 0:
                raise ValueError(f"{LINK_OFFSET} {value} is outside what the device takes: "
                                 f"{limits}")

    def patch_staged(self, nmos_id, body):
        """Apply an IS-05 PATCH; activate immediately if requested.

        Returns the staged state. Activation runs the SDP -> Dante translation
        and sends the commands to the device (always live).
        """
        rx = self.receivers[nmos_id]
        if "transport_params" in body:
            self._check_link_offset(rx, body["transport_params"])
        with self.lock:
            st = self.state[nmos_id]["staged"]
            # IS-05: a PATCH merges into the staged parameters, it does not
            # replace them. Per leg the order is: the values already staged,
            # then the address/source/port from the SDP (only when this PATCH
            # carries a transport_file), then the fields sent in the PATCH.
            legs = [dict(leg or {}) for leg in (st.get("transport_params") or [{}])]
            tf = body.get("transport_file")
            if tf and tf.get("data"):
                st["transport_file"] = dict(tf)
                sdp = parse_aes67_sdp(tf["data"])
                for leg in legs:
                    leg["multicast_ip"] = sdp.multicast_ip
                    leg["source_ip"] = sdp.source_ip or None
                    leg["destination_port"] = sdp.port
            elif tf is not None:
                st["transport_file"] = dict(tf)
            if "transport_params" in body:
                incoming = body["transport_params"] or []
                while len(legs) < len(incoming):
                    legs.append({})
                for i, inleg in enumerate(incoming):
                    if inleg:
                        legs[i].update(inleg)
            st["transport_params"] = legs
            if "sender_id" in body:
                st["sender_id"] = body["sender_id"]
            if body.get("master_enable") is not None:
                st["master_enable"] = body["master_enable"]
            st["activation"] = body.get("activation") or {}

        act = st["activation"]
        if act.get("mode") == "activate_immediate" and st.get("master_enable", True):
            self._activate(rx, st)
        elif body.get("master_enable") is False and act.get("mode") == "activate_immediate":
            self._deactivate(rx)
            with self.lock:
                self.state[nmos_id]["summary"] = {"active": False, "source": "",
                                                  "sender_id": None}
                self.state[nmos_id]["stream_health"] = "none"
                self.state[nmos_id]["active"] = _snapshot(st, master_enable=False)
                st["activation"] = {"mode": None, "requested_time": None,
                                    "activation_time": _now_ts()}
            self._notify_status(nmos_id)
        return st

    def _deactivate(self, rx):
        """IS-05 disconnect: clear the Dante RX-channel subscriptions on the
        device so it actually stops receiving — not just flip the NMOS state."""
        from . import dante
        if rx.members:
            return self._fan_out(rx, {"master_enable": False,
                                      "activation": {"mode": "activate_immediate"}})
        if rx.foreign:
            ok, msg = (self._lawo_subscribe(rx, "") if rx.lawo
                       else self._cymatic_connect(rx, ""))
            with self.lock:
                self.state[rx.nmos_id]["last_result"] = [
                    {"step": "source cleared" if ok else f"not cleared: {msg}",
                     "hex": "", "ack": ok}]
                self.state[rx.nmos_id]["last_ack"] = ok
                self.state[rx.nmos_id]["last_activation"] = time.time()
            return None
        n = rx.channels
        steps = []
        for i in range(n):
            dante_ch = rx.dante_base_channel + i
            try:
                ok = dante.clear_subscription(rx.dante_device_ip, dante_ch)
            except OSError:
                ok = False
            steps.append({"step": f"unsubscribe dante-ch {dante_ch}",
                          "hex": "", "ack": ok})
            self.log(f"IS-05 deactivate {rx.label}: unsubscribe dante-ch {dante_ch} "
                     f"{'device confirmed' if ok else 'NOT confirmed'}")
        with self.lock:
            self.state[rx.nmos_id]["last_result"] = steps
            self.state[rx.nmos_id]["last_ack"] = (
                all(s["ack"] for s in steps) if steps else None)

    def _fan_out(self, rx, body):
        """Hand an IS-05 change of a virtual receiver to each of its members:
        every member is patched as a controller would patch it, so its Dante
        device is set up, its own state follows and it shows the sender.
        Returns the steps of all of them; what a member refused is one failed
        step."""
        steps = []
        for member in self._members_of(rx):
            try:
                self.patch_staged(member.nmos_id, copy.deepcopy(body))
                with self.lock:
                    done = copy.deepcopy(self.state[member.nmos_id]["last_result"])
            except Exception as e:  # noqa: BLE001 — the others are still done
                done = [{"step": str(e), "hex": "", "ack": False}]
                self.log(f"{rx.label}: {member.label} failed: {e}")
            for step in done:
                step["step"] = f"{member.label}: {step['step']}"
            steps += done
        acks = [s.get("ack") for s in steps if "ack" in s and s.get("required", True)]
        with self.lock:
            self.state[rx.nmos_id]["last_result"] = steps
            self.state[rx.nmos_id]["last_ack"] = all(acks) if acks else None
        return steps

    def _activate_virtual(self, rx, st):
        self.log(f"IS-05 activate {rx.label}: "
                 f"{', '.join(m.label for m in self._members_of(rx)) or 'no receivers'}")
        body = {"sender_id": st.get("sender_id"), "master_enable": True,
                "activation": {"mode": "activate_immediate"},
                "transport_params": copy.deepcopy(st.get("transport_params") or [{}])}
        if st.get("transport_file"):
            body["transport_file"] = dict(st["transport_file"])
        self._fan_out(rx, body)
        leg = (st.get("transport_params") or [{}])[0] or {}
        with self.lock:
            state = self.state[rx.nmos_id]
            state["last_activation"] = time.time()
            state["active"] = _snapshot(st, master_enable=True)
            state["summary"] = {
                "active": True,
                "sender_id": st.get("sender_id"),
                "mcast": leg.get("multicast_ip") or "",
                "source": f"{leg.get('source_ip') or ''} -> {leg.get('multicast_ip') or ''}:"
                          f"{leg.get('destination_port') or ''} ({rx.channels}ch)",
            }
            st["activation"] = {"mode": None, "requested_time": None,
                                "activation_time": _now_ts()}
        self._update_virtual(notify=False)
        self._notify_status(rx.nmos_id)

    def _update_virtual(self, notify=True):
        """A virtual receiver is as healthy as the worst of its members, and
        its clock is the worst of theirs."""
        order = ["no_audio", "no_channel", "warning", "unknown", "connected", "none"]
        sync_order = ["unlocked", "syncing", "", "locked", "leader"]
        changed = []
        with self.lock:
            for rid, rx in self.receivers.items():
                if not rx.members:
                    continue
                state = self.state[rid]
                members = [self.state[m.nmos_id] for m in self._members_of(rx)]
                clocks = [m.get("clock") or {} for m in members]
                clock = min(clocks, key=lambda c: sync_order.index(c.get("sync", ""))
                            if c.get("sync", "") in sync_order else 0,
                            default={"sync": "", "role": "", "gm": ""})
                state["rx_status_codes"] = [c for m in members
                                            for c in m.get("rx_status_codes", [])]
                state["rx_flow_codes"] = [c for m in members for c in m.get("rx_flow_codes", [])]
                health = "none"
                if state["summary"]["active"]:
                    found = {m["stream_health"] if m["summary"]["active"] else "no_audio"
                             for m in members}
                    health = next((h for h in order if h in found), "none")
                if health != state["stream_health"] or clock != state.get("clock"):
                    state["stream_health"] = health
                    state["clock"] = dict(clock)
                    changed.append(rid)
        if notify:
            for rid in changed:
                self._notify_status(rid)
                for fn in self._clock_listeners:
                    try:
                        fn(rid)
                    except Exception as e:  # noqa: BLE001
                        self.log(f"clock listener failed: {e}")

    def _activate(self, rx, st):
        if rx.members:
            return self._activate_virtual(rx, st)
        if rx.lawo:
            return self._activate_lawo(rx, st)
        if rx.cymatic:
            return self._activate_cymatic(rx, st)
        # Media parameters (channels, sample rate, ptime, payload type) come
        # from the SDP; the address, source and port come from the staged
        # transport_params, which the merge keeps in step with the SDP.
        sdp_text = (st.get("transport_file") or {}).get("data") or ""
        sdp = parse_aes67_sdp(sdp_text) if sdp_text else SdpParams(channels=rx.channels)
        leg = (st.get("transport_params") or [{}])[0] or {}
        if leg.get("multicast_ip"):
            sdp.multicast_ip = leg["multicast_ip"]
        if "source_ip" in leg:
            sdp.source_ip = leg.get("source_ip") or ""
        if leg.get("destination_port"):
            sdp.port = int(leg["destination_port"])
        self.log(f"IS-05 activate {rx.label}: {sdp.source_ip} -> "
                 f"{sdp.multicast_ip}:{sdp.port} ({sdp.channels}ch)")
        # The Dante device only receives an AES67 multicast whose prefix matches
        # its configured AES67 range — so align the prefix BEFORE the mapping.
        self._sync_prefix(rx, sdp.multicast_ip)
        # The latency has to be in the device BEFORE the stream is connected:
        # a running stream keeps the one it was connected with.
        latency_step, running_us = self._sync_link_offset(rx, st)
        with self.lock:
            was_running = bool(self.state[rx.nmos_id]["summary"].get("active"))
        if was_running and latency_step and latency_step.get("changed"):
            # this receiver is connected and its latency was just changed: it
            # is unsubscribed first, or the stream keeps running with the old one
            self._deactivate(rx)
        steps = translate(rx, sdp, send=True)
        if latency_step:
            steps.insert(0, latency_step)
        acks = [s.get("ack") for s in steps if "ack" in s and s.get("required", True)]
        with self.lock:
            state = self.state[rx.nmos_id]
            state["last_result"] = steps
            state["last_ack"] = all(acks) if acks else None
            state["last_activation"] = time.time()
            state["active"] = _snapshot(st, master_enable=True)
            state["link_offset_us"] = running_us
            state["summary"] = {
                "active": True,
                "sender_id": st.get("sender_id"),
                "mcast": sdp.multicast_ip,
                "channels": sdp.channels,
                "source": f"{sdp.source_ip} -> {sdp.multicast_ip}:{sdp.port} "
                          f"({sdp.channels}ch)",
            }
            st["activation"] = {"mode": None, "requested_time": None,
                                "activation_time": _now_ts()}
        for s in steps:
            self.log(f"  -> {s['step']}"
                     + ("" if "ack" not in s else f" ack={s['ack']}"))
        self._notify_status(rx.nmos_id)

    # ---- receivers on Lawo devices (Rx streams, over Ember+)

    def _lawo_subscribe(self, rx, sdp_text):
        at = rx.lawo
        if self.lawo is None:
            return False, "no Lawo connection"
        ok, msg = self.lawo.subscribe(at["host"], at["port"], at["interface"],
                                      at["stream"], sdp_text)
        self.log(f"Lawo {at['host']}: {rx.label} "
                 + ("-> no source" if not sdp_text else "-> new source")
                 + ("" if ok else f" NOT taken — {msg}"))
        return ok, msg

    def _activate_lawo(self, rx, st):
        """The device subscribes by SDP: the transport file as it came, or —
        a connection made with transport parameters only — one written from
        them."""
        from .lawo import minimal_sdp
        sdp_text = (st.get("transport_file") or {}).get("data") or ""
        leg = (st.get("transport_params") or [{}])[0] or {}
        if not sdp_text:
            if not leg.get("multicast_ip"):
                raise ValueError("a Lawo receiver needs a transport file (SDP) or a "
                                 "multicast address to connect to")
            sdp_text = minimal_sdp(leg["multicast_ip"], leg.get("destination_port") or 5004,
                                   leg.get("source_ip") or "", rx.channels)
        sdp = parse_aes67_sdp(sdp_text)
        self.log(f"IS-05 activate {rx.label}: {sdp.source_ip} -> "
                 f"{sdp.multicast_ip}:{sdp.port} ({sdp.channels}ch)")
        steps = []
        asked = leg.get(LINK_OFFSET)
        if isinstance(asked, int) and not isinstance(asked, bool) and self.lawo is not None:
            from .lawo import delay_samples, delay_us
            samples, at = delay_samples(asked), rx.lawo
            if samples != at.get("delay"):      # the device takes it on a running stream
                done, why = self.lawo.set_delay(at["host"], at["port"], at["interface"],
                                                at["stream"], samples,
                                                at.get("syntonized", False))
                if done:
                    at["delay"] = samples
                self.log(f"Lawo {at['host']}: {rx.label} link offset {delay_us(samples)} µs "
                         f"({samples} samples)" + ("" if done else f" NOT taken — {why}"))
                steps.append({"step": f"Lawo: link offset {samples} samples"
                              if done else f"Lawo: link offset — {why}",
                              "hex": "", "ack": done, "changed": done})
        ok, msg = self._lawo_subscribe(rx, sdp_text)
        ok = ok and all(s["ack"] for s in steps)
        with self.lock:
            state = self.state[rx.nmos_id]
            state["last_result"] = steps + [
                {"step": "Lawo: subscribed" if msg == "ok" else f"Lawo: {msg}",
                 "hex": "", "ack": msg == "ok"}]
            state["last_ack"] = ok
            state["last_activation"] = time.time()
            state["active"] = _snapshot(st, master_enable=True)
            state["stream_health"] = "none"       # the next read of the device says
            state["summary"] = {
                "active": True, "sender_id": st.get("sender_id"),
                "mcast": sdp.multicast_ip, "port": sdp.port, "channels": sdp.channels,
                "source": f"{sdp.source_ip} -> {sdp.multicast_ip}:{sdp.port} "
                          f"({sdp.channels}ch)"}
            st["activation"] = {"mode": None, "requested_time": None,
                                "activation_time": _now_ts()}
        self._notify_status(rx.nmos_id)
        if self.lawo is not None:                 # read the status once it has settled
            threading.Timer(3.0, self.lawo.on_change).start()

    def _device_state(self, rid, sdp_text, health):
        """Take over what the device of a Lawo or Cymatic receiver says it is
        connected to (its SDP, "" = nothing) and whether packets arrive. A
        connection made on the device itself shows as active. Call with the
        lock held. -> did anything change"""
        state = self.state[rid]
        if time.time() - state["last_activation"] < 2:
            return False                        # read while it was being connected
        summary, changed = state["summary"], False
        sdp_text = sdp_text.strip()
        if sdp_text:
            sdp = parse_aes67_sdp(sdp_text)
            if (not summary["active"] or (summary.get("mcast"), summary.get("port"))
                    != (sdp.multicast_ip, sdp.port)):
                # connected on the device itself, or before we started
                sender_id = self.sender_for(sdp.multicast_ip, sdp.port)
                resource = dict(
                    empty_staged(), sender_id=sender_id, master_enable=True,
                    transport_file={"data": sdp_text, "type": "application/sdp"},
                    transport_params=[{
                        "multicast_ip": sdp.multicast_ip,
                        "source_ip": sdp.source_ip or None,
                        "destination_port": sdp.port, "rtp_enabled": True}])
                state["active"] = resource
                state["staged"] = copy.deepcopy(resource)
                state["last_ack"] = True
                state["summary"] = {
                    "active": True, "sender_id": sender_id,
                    "mcast": sdp.multicast_ip, "port": sdp.port,
                    "channels": sdp.channels,
                    "source": f"{sdp.source_ip} -> {sdp.multicast_ip}:{sdp.port} "
                              f"({sdp.channels}ch)"}
                changed = True
        else:
            health = "none"
            if summary["active"]:
                state["summary"] = {"active": False, "source": "", "sender_id": None}
                state["active"] = _snapshot(state["active"], master_enable=False)
                changed = True
        if health != state["stream_health"]:
            state["stream_health"] = health
            changed = True
        return changed

    def sync_lawo(self, host, port, device_id, found):
        """Bring the receivers of one Lawo device in line with the Rx streams
        read from it (`found`, LawoManager.read). The device is where they
        live: what it is connected to and whether packets arrive is taken from
        it — also a connection made on the device itself.
        Returns (ids that are new, ids that are gone, ids that changed)."""
        from .lawo import receiver_health
        port = int(port)
        new, changed, seen = [], set(), set()
        with self.lock:
            for r in found:
                if r.get("disabled"):
                    continue
                rid = str(uuid.uuid5(uuid.UUID(device_id),
                                     f"receiver/{r['interface']}/{r['stream']}"))
                seen.add(rid)
                outputs = list(r.get("outputs") or [])
                channels = len(outputs) or int(r.get("channels") or 0) or 2
                rx = self.receivers.get(rid)
                if rx is None:
                    rx = ReceiverMap(
                        label=r["label"], dante_device_ip="", dante_base_channel=0,
                        channels=channels, nmos_id=rid,
                        lawo={"host": host, "port": port, "interface": r["interface"],
                              "stream": r["stream"], "outputs": outputs,
                              "delay": r.get("delay") or 0,
                              "syntonized": bool(r.get("syntonized"))})
                    self.receivers[rid] = rx
                    self.state[rid] = _fresh_state()
                    new.append(rid)
                elif (rx.label, rx.channels, rx.lawo.get("outputs"), rx.lawo.get("delay")) != (
                        r["label"], channels, outputs, r.get("delay") or 0):
                    rx.label, rx.channels = r["label"], channels
                    rx.lawo.update(outputs=outputs, delay=r.get("delay") or 0,
                                   syntonized=bool(r.get("syntonized")))
                    changed.add(rid)
                health = receiver_health(r.get("status"), r.get("error"))
                if self._device_state(rid, r.get("sdp") or "", health):
                    changed.add(rid)
            gone = [rid for rid, rx in self.receivers.items()
                    if rx.lawo and (rx.lawo["host"], rx.lawo["port"]) == (host, port)
                    and rid not in seen]
        for rid in gone:
            self.remove(rid)
        changed -= set(new)
        for rid in changed:
            self._notify_status(rid)
        return new, gone, sorted(changed)

    def drop_lawo(self, known):
        """Remove the receivers of Lawo devices that are no longer configured
        (`known`: the (host, port) that are). Returns their ids."""
        with self.lock:
            gone = [rid for rid, rx in self.receivers.items()
                    if rx.lawo and (rx.lawo["host"], rx.lawo["port"]) not in known]
        for rid in gone:
            self.remove(rid)
        return gone

    # ---- receivers on Cymatic / Archwave devices (output channels, HTTP)

    def _cymatic_connect(self, rx, sdp_text, stream_channels=None):
        at = rx.cymatic
        if self.cymatic is None:
            return False, "no Cymatic connection"
        ok, msg = self.cymatic.connect(at["host"], at["first"], rx.channels, sdp_text,
                                       stream_channels)
        self.log(f"Cymatic {at['host']}: {rx.label} "
                 + ("-> no source" if not sdp_text else "-> new source")
                 + ("" if ok else f" NOT taken — {msg}"))
        return ok, msg

    def _activate_cymatic(self, rx, st):
        """Every output channel of the receiver takes the stream's SDP and
        its own channel of it; the playout delay is the device's."""
        from .lawo import minimal_sdp
        sdp_text = (st.get("transport_file") or {}).get("data") or ""
        leg = (st.get("transport_params") or [{}])[0] or {}
        if not sdp_text:
            if not leg.get("multicast_ip"):
                raise ValueError("a Cymatic receiver needs a transport file (SDP) or a "
                                 "multicast address to connect to")
            sdp_text = minimal_sdp(leg["multicast_ip"], leg.get("destination_port") or 5004,
                                   leg.get("source_ip") or "", rx.channels)
        sdp = parse_aes67_sdp(sdp_text)
        self.log(f"IS-05 activate {rx.label}: {sdp.source_ip} -> "
                 f"{sdp.multicast_ip}:{sdp.port} ({sdp.channels}ch)")
        steps, at = [], rx.cymatic
        asked = leg.get(LINK_OFFSET)
        per = (at.get("delay") or {}).get("us_per_sample") or 0
        if isinstance(asked, int) and not isinstance(asked, bool) and per:
            samples = max(1, round(asked / per))
            if samples != at["delay"].get("samples"):
                done, why = self.cymatic.set_delay(at["host"], samples)
                if done:                        # it is the whole device's delay
                    for other in self.receivers.values():
                        if other.cymatic and other.cymatic["host"] == at["host"]:
                            other.cymatic["delay"]["samples"] = samples
                self.log(f"Cymatic {at['host']}: playout delay {samples} samples"
                         + ("" if done else f" NOT taken — {why}"))
                steps.append({"step": f"Cymatic: playout delay {samples} samples"
                              if done else f"Cymatic: playout delay — {why}",
                              "hex": "", "ack": done, "changed": done})
        ok, msg = self._cymatic_connect(rx, sdp_text, sdp.channels)
        with self.lock:
            state = self.state[rx.nmos_id]
            state["last_result"] = steps + [
                {"step": "Cymatic: connected" if ok else f"Cymatic: {msg}",
                 "hex": "", "ack": ok}]
            state["last_ack"] = ok and all(s["ack"] for s in steps)
            state["last_activation"] = time.time()
            state["active"] = _snapshot(st, master_enable=True)
            state["stream_health"] = "none"       # the next read of the device says
            state["summary"] = {
                "active": True, "sender_id": st.get("sender_id"),
                "mcast": sdp.multicast_ip, "port": sdp.port, "channels": sdp.channels,
                "source": f"{sdp.source_ip} -> {sdp.multicast_ip}:{sdp.port} "
                          f"({sdp.channels}ch)"}
            st["activation"] = {"mode": None, "requested_time": None,
                                "activation_time": _now_ts()}
        self._notify_status(rx.nmos_id)
        if self.cymatic is not None:
            threading.Timer(3.0, self.cymatic.on_change).start()

    def sync_cymatic(self, host, device_id, found, labels=None, group=0):
        """Bring the receivers of one Cymatic device in line with its output
        channels (`found`, CymaticManager.read): `group` channels in a row
        (RX_GROUP if not given) are one receiver, its id from the first of
        them. Returns (ids that are new, gone, changed)."""
        from .cymatic import RX_GROUP, CymaticManager
        RX_GROUP = max(1, int(group or RX_GROUP))
        outputs, labels = found["outputs"], labels or {}
        new, changed, seen = [], set(), set()
        with self.lock:
            for first in range(0, len(outputs), RX_GROUP):
                group = outputs[first:first + RX_GROUP]
                rid = str(uuid.uuid5(uuid.UUID(device_id), f"receiver/{first}"))
                seen.add(rid)
                last = first + len(group)
                label = labels.get(str(first)) or (
                    f"{found.get('name') or host} RX {first + 1}"
                    + (f"-{last}" if len(group) > 1 else ""))
                rx = self.receivers.get(rid)
                if rx is None:
                    rx = ReceiverMap(label=label, dante_device_ip="", dante_base_channel=0,
                                     channels=len(group), nmos_id=rid,
                                     cymatic={"host": host, "first": first,
                                              "delay": dict(found["delay"])})
                    self.receivers[rid] = rx
                    self.state[rid] = _fresh_state()
                    new.append(rid)
                elif (rx.label, rx.channels, rx.cymatic["delay"]) != (
                        label, len(group), found["delay"]):
                    rx.label, rx.channels = label, len(group)
                    rx.cymatic["delay"] = dict(found["delay"])
                    changed.add(rid)
                fed = [o for o in group if o["sdp"]]
                healths = {CymaticManager.health(o["status"]) for o in fed}
                health = ("no_audio" if "no_audio" in healths
                          else "connected" if "connected" in healths else "none")
                if self._device_state(rid, fed[0]["sdp"] if fed else "", health):
                    changed.add(rid)
            gone = [rid for rid, rx in self.receivers.items()
                    if rx.cymatic and rx.cymatic["host"] == host and rid not in seen]
        for rid in gone:
            self.remove(rid)
        changed -= set(new)
        for rid in changed:
            self._notify_status(rid)
        return new, gone, sorted(changed)

    def drop_cymatic(self, known):
        """Remove the receivers of Cymatic devices that are no longer
        configured (`known`: the hosts that are). Returns their ids."""
        with self.lock:
            gone = [rid for rid, rx in self.receivers.items()
                    if rx.cymatic and rx.cymatic["host"] not in known]
        for rid in gone:
            self.remove(rid)
        return gone

    def _sync_link_offset(self, rx, st):
        """Write a staged ext_link_offset_delay to the device as its AES67
        receive latency. -> (step for the activation result or None, the
        latency in µs the connection is made with or None if unknown).
        Without a staged value the device keeps what it is set to."""
        from . import dante
        leg = (st.get("transport_params") or [{}])[0] or {}
        wanted = leg.get(LINK_OFFSET)
        try:
            now = dante.read_aes67_latency(rx.dante_device_ip)
        except OSError:
            now = None
        current_ns = now[0] if now else None
        if not isinstance(wanted, int) or isinstance(wanted, bool):
            return None, (round(current_ns / 1000) if current_ns else None)
        asked = wanted * 1000
        text = f"AES67 latency {wanted / 1000:g} ms"
        if current_ns == asked:
            return {"step": f"{text} (already set)", "hex": "", "ack": True}, wanted
        pkt = dante.build_set_aes67_latency(asked)
        try:
            got = dante.set_aes67_latency(rx.dante_device_ip, asked)
        except OSError:
            got = None
        ok = got == asked
        self.log(f"IS-05 activate {rx.label}: {text} "
                 + ("set" if ok else "NOT taken by the device"
                    + (f", it stays at {got / 1e6:g} ms" if got else "")))
        in_force = got if got else current_ns
        return ({"step": f"set {text}", "hex": pkt.hex(), "ack": ok, "changed": ok},
                round(in_force / 1000) if in_force else None)

    def _sync_prefix(self, rx, multicast_ip):
        """Align the device's AES67 prefix to the patched multicast's second
        octet (239.<prefix>.x.x). Always runs — the device won't receive the
        stream otherwise."""
        try:
            prefix = int(multicast_ip.split(".")[1])
        except (IndexError, ValueError):
            return
        from . import dante
        try:
            current = dante.read_aes67_prefix(rx.dante_device_ip, timeout=1.0)
            if current == prefix:
                return
            ok = dante.set_aes67_prefix(rx.dante_device_ip, prefix)
        except OSError as e:
            self.log(f"Prefix set for {rx.dante_device_ip} failed: {e}")
            return
        self.log(f"Prefix: {rx.dante_device_ip} -> 239.{prefix}.x.x "
                 f"(matches {multicast_ip}) {'ACK' if ok else 'no ACK'}")

    # ------------------------------------------------------------- devices

    def refresh_devices(self):
        try:
            from .dante_devices import (discover_aes67_devices, query_manual_device,
                                        query_announced_device)
            devices = discover_aes67_devices()
        except Exception as e:
            self.log(f"Dante device scan failed: {e}")
            return
        # Add manually configured devices (cross-subnet) not found via mDNS.
        found = {d.ip for d in devices}
        for ip in self.config["manual_devices"]:
            if ip not in found:
                try:
                    devices.append(query_manual_device(ip))
                except Exception as e:  # noqa: BLE001
                    self.log(f"Manual device {ip} query failed: {e}")
        # Devices that announced themselves by unicast (they look for a Domain
        # Manager under our address) — this is how other subnets are covered.
        from . import dante
        found = {d.ip for d in devices}
        names = {d.name for d in devices}
        unanswered = {}
        gave_up = set()
        known = dante.announced_devices()   # cross-subnet discovery is always on
        # ... and every device that has a receiver or a sender here (the
        # engine names the ones with senders), announced or not. A
        # device in another subnet announces itself when it boots, not when
        # the gateway does: after a restart it would not be asked although it
        # answers. Devices are told apart by their MAC, so asking an address
        # again cannot bring a device in twice.
        with self.lock:
            ours = {rx.dante_device_ip for rx in self.receivers.values()
                    if rx.dante_device_ip}
        ours |= set(self.sender_devices())
        known = sorted(set(known) | ours)
        for ip in known:
            if ip in found:
                continue
            # Devices announce themselves only for a few minutes; after that
            # one is kept for as long as it answers.
            announcing = dante.announcing_now(ip)
            try:
                dev = query_announced_device(ip)
            except Exception as e:  # noqa: BLE001
                self.log(f"Announced device {ip} query failed: {e}")
                continue
            if dev is None and ip in dante.ANSWERED:
                # It used to answer. One more try (a single lost answer), then
                # it is left alone: it may have announced itself to another
                # gateway since, or have a new address. Its next announcement
                # here brings it back.
                try:
                    dev = query_announced_device(ip)
                except Exception:  # noqa: BLE001
                    dev = None
                if dev is None:
                    dante.forget_announced(ip)
                    gave_up.add(ip)
                    self.log(f"Dante device {ip} (found by DNS discovery) no longer answers — "
                             + ("asked again with every scan, it has senders or receivers here"
                                if ip in ours else
                                "not asked again until it announces itself here"))
                    continue
            if dev is None:
                # It reaches us but cannot be asked: say why instead of
                # silently leaving it out.
                why = dante.control_port_state(ip) if announcing else "open"
                if why != "open":
                    unanswered[ip] = why
                continue
            dante.note_alive(ip)
            # A multi-homed device announces from an address mDNS did not pick.
            if dev.name in names:
                continue
            devices.append(dev)
            found.add(ip)
            names.add(dev.name)
        for ip, why in unanswered.items():
            if self.unanswered.get(ip) != why:
                self.log(f"Dante device {ip} announces itself but "
                         + ("refuses control: UDP 4440 is closed (port unreachable). "
                            "A device enrolled in a Dante Domain does that"
                            if why == "refused" else
                            "does not answer on UDP 4440 (no reply at all — "
                            "routing or firewall towards the device)"))
        with self.lock:
            self.unanswered = unanswered
            self.gave_up = gave_up
            self.devices = devices
            self.devices_updated = time.time()
        self._reactivate_after_reboot(devices)
        self.update_clock()
        self._update_stream_health()

    def _reactivate_after_reboot(self, devices):
        """Re-run the Dante setup for every active receiver on a device that
        came back and whose Dante subscription is gone. The AES67 prefix only
        matters at the moment of the 0x3201 setup — once a subscription is in
        place it survives a prefix change, but it does NOT survive a reboot.
        So when the device comes back we re-activate each receiver whose own
        channels report subscription status 0 (no subscription), which also
        sets the prefix for each one in turn. A receiver whose channels still
        report a non-zero status is left alone: the device was only briefly
        silent, its subscription survived, and re-activating would interrupt
        the audio."""
        to_reactivate = []
        with self.lock:
            for d in devices:
                prev = self._reachable.get(d.ip)
                self._reachable[d.ip] = d.reachable
                if not d.reachable or prev is True:
                    continue
                for rx_id, rx in self.receivers.items():
                    if rx.dante_device_ip != d.ip:
                        continue
                    state = self.state[rx_id]
                    if not state["summary"]["active"]:
                        continue
                    channels = self._fed_channels(rx, state)
                    subscribed = all(d.rx_status.get(c, 0) != 0 for c in channels)
                    if subscribed:
                        self.log(f"Device of {rx.label} came back and its "
                                 f"subscription is still there — leaving it alone")
                        continue
                    to_reactivate.append((rx, copy.deepcopy(state["active"])))
        for rx, st in to_reactivate:
            self.log(f"Device of {rx.label} came back without the subscription — "
                     f"re-activating the connection (prefix set for this receiver)")
            try:
                self._activate(rx, st)
            except Exception as e:  # noqa: BLE001
                self.log(f"Re-activate of {rx.label} failed: {e}")

    def refresh_device(self, ip):
        """Re-query a single device right now. Returns False if it is unknown."""
        from .dante_devices import requery
        with self.lock:
            current = next((d for d in self.devices if d.ip == ip), None)
        if current is None:
            return False
        fresh = requery(current)
        with self.lock:
            self.devices = [fresh if d.ip == ip else d for d in self.devices]
            self.devices_updated = time.time()
        self._update_stream_health()
        return True

    def add_manual_device(self, ip):
        from .dante_devices import query_manual_device
        dev = query_manual_device(ip)
        with self.lock:
            if ip not in self.config["manual_devices"]:
                self.config["manual_devices"].append(ip)
                self.config.save()
            # show it immediately (unless already discovered via mDNS)
            if not any(d.ip == ip for d in self.devices):
                self.devices.append(dev)
        self.log(f"Manual device added: {ip}"
                 + ("" if dev.reachable else " (no response yet)"))
        return dev

    def remove_manual_device(self, ip):
        with self.lock:
            if ip in self.config["manual_devices"]:
                self.config["manual_devices"].remove(ip)
                self.config.save()
                self.devices = [d for d in self.devices if not (d.manual and d.ip == ip)]
                self.log(f"Manual device removed: {ip}")
                return True
        return False

    def update_clock(self):
        """Put what the devices report on the status channel — clock status,
        manufacturer and model — on the device cards and on their receivers;
        tell the BCP-008 monitors when a receiver's PTP state changed."""
        from . import dante
        changed = []
        with self.lock:
            by_ip = {}
            for d in self.devices:
                clock = dante.clock_status(d.ip) if d.reachable else None
                d.clock_sync = dante.clock_sync(clock)
                d.clock_role = dante.clock_role(clock)
                d.clock_ptpv1 = dante.ptp_version_state(clock, 1)
                d.clock_ptpv2 = dante.ptp_version_state(clock, 2)
                d.clock_gm = clock["grandmaster_id"] if clock else ""
                d.clock_parent = clock["parent_id"] if clock else ""
                d.clock_domain = clock["domain"] if clock else None
                d.manufacturer, d.product = dante.model_info(d.ip)
                # "AES67 ?" is settled as soon as the device's status reaches
                # us and it has stayed silent on the AES67 probe — no need to
                # wait for the next scan.
                if (d.reachable and d.aes67_supported is None
                        and dante.aes67_state(d.ip)[1] is None
                        and dante.status_reaches_us(d.ip)):
                    d.aes67_supported = False
                by_ip[d.ip] = d
            for rid, rx in self.receivers.items():
                if rx.members:
                    continue                    # follows its members, see _update_virtual
                dev = by_ip.get(rx.dante_device_ip)
                clock = ({"sync": dev.clock_sync, "role": dev.clock_role, "gm": dev.clock_gm}
                         if dev else {"sync": "", "role": "", "gm": ""})
                if clock != self.state[rid].get("clock"):
                    old = (self.state[rid].get("clock") or {}).get("sync", "")
                    self.state[rid]["clock"] = clock
                    changed.append((rid, old, clock["sync"]))
        for rid, old, new in changed:
            if old != new:
                self.log(f"PTP status for {self.receivers[rid].label}: "
                         f"{new or 'unknown'}")
            for fn in self._clock_listeners:
                try:
                    fn(rid)
                except Exception as e:  # noqa: BLE001
                    self.log(f"clock listener failed: {e}")

    def _update_stream_health(self):
        """Recompute each active receiver's RTP flow health from the scan and
        push a status update when it changed (feeds the BCP-008 monitors)."""
        from .dante_devices import stream_health
        by_ip = {}
        with self.lock:
            for d in self.devices:
                by_ip[d.ip] = d
            changed = []
            for rid, rx in self.receivers.items():
                state = self.state[rid]
                if not state["summary"]["active"] or rx.members or rx.foreign:
                    continue                    # see sync_lawo / sync_cymatic
                dev = by_ip.get(rx.dante_device_ip)
                fed = self._fed_channels(rx, state)
                if dev is None:
                    health = "unknown"
                    codes = []
                elif self._used_channels(rx) and not fed:
                    # connected, but the stream has none of the channels this
                    # receiver takes: nothing is subscribed, and that is a fault
                    health = "no_channel"
                    codes = [dev.rx_status.get(rx.dante_base_channel + i)
                             for i in range(rx.channels)]
                else:
                    channels = [rx.dante_base_channel + i for i in range(rx.channels)]
                    codes = [dev.rx_status.get(ch) for ch in channels]
                    # a channel that takes no stream channel is silent on purpose
                    healths = {stream_health(dev.rx_status.get(ch), dev.rx_flow.get(ch))
                               for ch in fed}
                    # Worst colour wins: red (no audio) > yellow (warning) >
                    # green (connected) > grey (none / no stream). A channel with
                    # no code (None -> 'none') counts as grey, not a failure.
                    if "no_audio" in healths:
                        health = "no_audio"
                    elif "warning" in healths:
                        health = "warning"
                    elif "connected" in healths:
                        health = "connected"
                    else:
                        health = "none"
                # Keep the raw per-channel status codes for the UI / calibration
                # — a "stuck no_audio" is then one glance away from the real code.
                state["rx_status_codes"] = codes
                state["rx_flow_codes"] = [] if dev is None else [
                    dev.rx_flow.get(rx.dante_base_channel + i)
                    for i in range(rx.channels)]
                if health != state["stream_health"]:
                    state["stream_health"] = health
                    changed.append((rid, codes))
        for rid, codes in changed:
            self.log(f"RTP flow health for {self.receivers[rid].label}: "
                     f"{self.state[rid]['stream_health']} (Dante codes {codes})")
            self._notify_status(rid)
        self._update_virtual()

    def late_packet_paths(self, nmos_id):
        """Late packets around a receiver, as its Dante device counts them:
        ({path index: count} for every receive path of the device,
         [(name, description, [path indexes])] — the receiver's own paths, one
         entry per network interface).
        The second part is empty when no RX flow of the device carries this
        receiver's channels; both are empty while no heartbeat of the device
        has reached us.

        Takes no lock: the BCP-008 monitors call this while holding theirs."""
        from . import dante
        rx = self.receivers.get(nmos_id)
        dev = next((d for d in list(self.devices) if rx and d.ip == rx.dante_device_ip), None)
        paths = dante.late_packets(dev.ip) if dev and dev.reachable else None
        if not paths:
            return {}, []
        if not dev.rx_flow_slots:
            return dict(paths), []
        channels = set(range(rx.dante_base_channel, rx.dante_base_channel + rx.channels))
        flows = sorted(n for n, chans in dict(dev.rx_flows).items() if channels & set(chans))
        per_interface = {}
        for index in sorted(paths):
            interface, flow = divmod(index, dev.rx_flow_slots)
            if flow + 1 in flows:
                per_interface.setdefault(interface, []).append(index)
        names = {0: "primary", 1: "secondary"}
        which = "RX flow " + ", ".join(str(n) for n in flows)
        return dict(paths), [
            (names.get(i, f"interface {i + 1}"),
             f"Late packets on {which} of {dev.name}, "
             f"{names.get(i, f'interface {i + 1}')} interface, as the device counts them",
             per_interface[i])
            for i in sorted(per_interface)]

    def late_packet_counters(self, nmos_id):
        """[(name, count, description)]: the device's own late packet counts
        for this receiver, one entry per network interface."""
        paths, groups = self.late_packet_paths(nmos_id)
        return [(name, sum(paths[i] for i in indexes), description)
                for name, description, indexes in groups]

    def stream_health(self, nmos_id):
        with self.lock:
            return self.state[nmos_id]["stream_health"]

    def scan_available(self):
        try:
            import zeroconf  # noqa: F401
            return True
        except ImportError:
            if not self._netaudio_missing_logged:
                self._netaudio_missing_logged = True
                self.log("zeroconf not installed - Dante mDNS discovery disabled "
                         "(pip install zeroconf); add devices by IP instead")
            return False

    # ------------------------------------------------------------- UI data

    def as_api(self):
        with self.lock:
            receivers = []
            for rid, rx in self.receivers.items():
                s = self.state[rid]
                receivers.append({
                    "nmos_id": rid,
                    "label": rx.label,
                    "dante_device_ip": rx.dante_device_ip,
                    "dante_base_channel": rx.dante_base_channel,
                    "channels": rx.channels,
                    "stream_channels": [] if rx.members else rx.sources(),
                    "members": list(rx.members),
                    "lawo": dict(rx.lawo),
                    "cymatic": dict(rx.cymatic),
                    "active": s["summary"]["active"],
                    "source": s["summary"]["source"],
                    "sender_id": s["summary"].get("sender_id"),
                    "stream_health": s["stream_health"],
                    "rx_status_codes": s.get("rx_status_codes", []),
                    "rx_flow_codes": s.get("rx_flow_codes", []),
                    "last_ack": s["last_ack"],
                    "last_activation": s["last_activation"],
                    "last_result": s["last_result"],
                })
            devices = [asdict(d) for d in self.devices]
            return {
                "receivers": receivers,
                "devices": devices,
                "devices_updated": self.devices_updated,
                "unanswered": [{"ip": ip, "reason": why}
                               for ip, why in sorted(self.unanswered.items())],
            }


def _snapshot(st, **over):
    """A deep copy of a staged/active state with some top-level fields set, so
    /staged and /active never share their transport_params leg objects (staging
    one must not change the other)."""
    snap = copy.deepcopy(st)
    snap.update(over)
    return snap


def _now_ts():
    ns = time.time_ns()
    return f"{ns // 1_000_000_000}:{ns % 1_000_000_000}"
