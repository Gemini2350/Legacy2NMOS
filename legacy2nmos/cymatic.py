"""Cymatic / Archwave AES67 device side.

Archwave AES67 devices (e.g. uNet2500, used by Cymatic) expose a simple
HTTP + JSON configuration protocol (Archwave "AES67 Configuration Protocol",
2017). Endpoints under the device URL:

  GET  /status          sources[] (TX) + outputs[] (RX) with status + SDP, PTP
  GET  /stream_list     AES67 streams on the network (name, channelCount)
  GET  /device_list     AES67 devices on the network
  GET  /general         global config (name, IP, PTP{ipTTL}, SAP{...})
  GET  /sources         TX streams (name, streamEnable, multicastAddress, RTPTTL)
  GET  /outputs         RX channels (name, streamPath | manualSDP + channel)
  POST /general /sources /outputs /command   write config / reboot

Mapping to NMOS (checked against a Cymatic uT24, "Main Firmware revision 4078"):
  Cymatic "source"  (TX) -> NMOS sender; the device writes the SDP (/status)
  Cymatic "outputs" (RX) -> one output is ONE channel, which takes one channel
                            of a stream (manualSDP + manualSDPChannel, 1-based).
                            Two of them in a row are one NMOS receiver (a stereo
                            pair); how many is set per device (rx_group).
  playoutDelay.delayInSamples (device-wide) -> IS-05 ext_link_offset_delay;
                            it is taken without a reboot.
Writing /outputs or /general means posting the whole object back.
Output status: 5 = receiving, 4 = waiting (subscribed, no packets), 0 = idle.
"Receiving" was never seen on the test device — the mapping is the document's.

Multicast TTL lives in two places and both default to 1 — we force 64:
  /general -> config.PTP.ipTTL         (device global)
  /sources -> each source.RTPTTL       (per TX stream)
"""

import threading

import requests

WANT_TTL = 64
RX_GROUP = 2                 # output channels that make one NMOS receiver, unless
                             # the device's entry says otherwise (rx_group)
STREAM_STATUS = {0: "idle", 1: "starting", 2: "transmitting", 3: "collision",
                 4: "waiting", 5: "receiving", 6: "error", 7: "no decoders"}


class CymaticManager:
    def __init__(self, config, log):
        self.config = config
        self.log = log
        self.lock = threading.RLock()
        self.state = {}      # host -> what read() last found on the device
        self.on_change = lambda: None      # the engine reads the devices again

    # ------------------------------------------------------------- devices

    def devices(self):
        with self.lock:
            return list(self.config["cymatic_devices"])

    def _url(self, host):
        return host if host.startswith("http") else f"http://{host}"

    def add_device(self, host, label=""):
        host = (host or "").strip()
        if not host:
            return False, "enter a host/IP (optionally with :port)"
        entry = {"host": host, "label": label.strip() or host}
        info = self._probe(host)
        with self.lock:
            if not any(d["host"] == host for d in self.config["cymatic_devices"]):
                self.config["cymatic_devices"].append(entry)
                self.config.save()
        self.log(f"Cymatic device added: {host}"
                 + ("" if info else " (no HTTP response yet)"))
        self.on_change()
        return True, info or ("added, but no HTTP response — check the address")

    def remove_device(self, host):
        with self.lock:
            before = len(self.config["cymatic_devices"])
            self.config["cymatic_devices"] = [
                d for d in self.config["cymatic_devices"] if d["host"] != host]
            if len(self.config["cymatic_devices"]) != before:
                self.config.save()
                self.log(f"Cymatic device removed: {host}")
                self.state.pop(host, None)
                self.on_change()
                return True
        return False

    def _get(self, host, path):
        r = requests.get(f"{self._url(host)}{path}", timeout=3)
        r.raise_for_status()
        return r.json()

    def _post(self, host, path, obj):
        r = requests.post(f"{self._url(host)}{path}", json=obj, timeout=4)
        r.raise_for_status()
        return r

    def _probe(self, host):
        try:
            st = self._get(host, "/status").get("ArchwaveAES67", {})
            return (f"connected — {st.get('manufacturer', '?')} "
                    f"{st.get('model', '')}").strip()
        except (requests.RequestException, ValueError):
            return ""

    # ------------------------------------------------------------- read

    def snapshot(self, host):
        """Combined view of one device for the UI."""
        out = {"host": host, "reachable": False, "model": "", "sources": [],
               "outputs": [], "ttl_ok": None}
        try:
            status = self._get(host, "/status").get("ArchwaveAES67", {})
            sources_cfg = self._get(host, "/sources").get("ArchwaveAES67", {}).get("sources", [])
            outputs_cfg = self._get(host, "/outputs").get("ArchwaveAES67", {}).get("outputs", [])
            general = self._get(host, "/general").get("ArchwaveAES67", {}).get("config", {})
        except (requests.RequestException, ValueError) as e:
            out["error"] = str(e)
            return out
        out["reachable"] = True
        out["model"] = f"{status.get('manufacturer', '')} {status.get('model', '')}".strip()
        st_sources = status.get("sources", [])
        st_outputs = status.get("outputs", [])
        for i, s in enumerate(sources_cfg):
            stat = st_sources[i]["status"] if i < len(st_sources) else None
            out["sources"].append({
                "index": i, "name": s.get("name", f"Source {i}"),
                "multicast": s.get("multicastAddress", ""),
                "enabled": bool(s.get("streamEnable")),
                "ttl": s.get("RTPTTL"), "status": STREAM_STATUS.get(stat, stat),
                "sdp": st_sources[i].get("SDP", "") if i < len(st_sources) else ""})
        for i, o in enumerate(outputs_cfg):
            stat = st_outputs[i]["status"] if i < len(st_outputs) else None
            out["outputs"].append({
                "index": i, "name": o.get("name", f"Output {i}"),
                "stream_path": o.get("streamPath", ""),
                "manual_sdp": o.get("manualSDP", ""),
                "status": STREAM_STATUS.get(stat, stat)})
        ip_ttl = (general.get("PTP") or {}).get("ipTTL")
        src_ttls = [s.get("RTPTTL") for s in sources_cfg]
        out["ttl_ok"] = (ip_ttl == WANT_TTL and all(t == WANT_TTL for t in src_ttls))
        return out

    def set_group(self, host, channels):
        """How many output channels of this device make one NMOS receiver."""
        channels = int(channels)
        if not 1 <= channels <= 64:
            raise ValueError("a receiver has 1 to 64 channels")
        with self.lock:
            entry = next((d for d in self.config["cymatic_devices"] if d["host"] == host), None)
            if entry is None:
                raise ValueError("no such Cymatic device")
            entry["rx_group"] = channels
            self.config.save()
        self.on_change()

    def device_for_ip(self, ip):
        """The configured device that has this address, or None."""
        if not ip:
            return None
        with self.lock:
            return next((d for d in self.config["cymatic_devices"]
                         if ip in (d.get("ip"), d["host"].split(":")[0])), None)

    @staticmethod
    def health(status):
        """An output channel's status in the gateway's words."""
        if status == 5:
            return "connected"
        if status in (3, 4, 6, 7):
            return "no_audio"
        return "none"

    def read(self, host):
        """What the device has now: what it says about itself, its senders
        with their SDP, its output channels. Only reads."""
        def part(path):
            return self._get(host, path).get("ArchwaveAES67", {})
        status = part("/status")
        sources = part("/sources").get("sources", [])
        outputs = part("/outputs").get("outputs", [])
        general = part("/general").get("config", {})
        delay = general.get("playoutDelay") or {}
        try:
            version = (self._get(host, "/sw_versions").get("ArchwaveVER", {})
                       .get("application") or {}).get("version", "")
        except (requests.RequestException, ValueError):
            version = ""
        st_src, st_out = status.get("sources", []), status.get("outputs", [])
        per_sample = float(delay.get("msPerSample") or 1000 / 48000)
        found = {
            "name": general.get("name") or "", "ip": general.get("currentIPaddress") or "",
            "mac": (general.get("MACaddress") or "").lower(),
            "manufacturer": status.get("manufacturer") or "",
            "model": status.get("model") or "", "version": version,
            "ptp": status.get("PTP") or {},
            "delay": {"samples": int(delay.get("delayInSamples") or 0),
                      "us_per_sample": per_sample * 1000,
                      "min": int(delay.get("min") or 0), "max": int(delay.get("max") or 0)},
            "senders": [], "outputs": []}
        for i, s in enumerate(sources):
            live = st_src[i] if i < len(st_src) else {}
            found["senders"].append({
                "index": i, "name": s.get("name") or f"Source {i + 1}",
                "multicast": s.get("multicastAddress") or "",
                "enabled": bool(s.get("streamEnable")), "ttl": s.get("RTPTTL"),
                "status": live.get("status"), "sdp": live.get("SDP") or ""})
        for i, o in enumerate(outputs):
            live = st_out[i] if i < len(st_out) else {}
            found["outputs"].append({
                "index": i, "name": o.get("name") or f"Channel {i + 1}",
                "sdp": o.get("manualSDP") or "", "channel": o.get("manualSDPChannel") or 0,
                "stream_path": o.get("streamPath") or "", "status": live.get("status")})
        return found

    # ------------------------------------------------------------- write

    def connect(self, host, first, count, sdp, stream_channels=None):
        """Point `count` output channels from index `first` at the stream this
        SDP describes: output n takes stream channel n + 1, an output the
        stream has no channel for takes nothing. "" = all of them at nothing.
        -> (ok, msg)"""
        try:
            outputs = self._get(host, "/outputs").get("ArchwaveAES67", {}).get("outputs", [])
            if first + count > len(outputs):
                return False, "the device has no such output channels"
            for n in range(count):
                fed = bool(sdp) and (stream_channels is None or n < stream_channels)
                outputs[first + n].update(manualSDP=sdp if fed else "", streamPath="",
                                          manualSDPChannel=n + 1)
            self._post(host, "/outputs", {"ArchwaveAES67": {"version": 1, "outputs": outputs}})
        except (requests.RequestException, ValueError) as e:
            return False, str(e)
        return True, "ok"

    def set_delay(self, host, samples):
        """The device's playout delay in samples (all its outputs). -> (ok, msg)"""
        try:
            cfg = self._get(host, "/general").get("ArchwaveAES67", {}).get("config", {})
            cfg.setdefault("playoutDelay", {})["delayInSamples"] = int(samples)
            self._post(host, "/general", {"ArchwaveAES67": {"version": 1, "config": cfg}})
        except (requests.RequestException, ValueError) as e:
            return False, str(e)
        return True, "ok"

    def set_output_sdp(self, host, index, sdp, channel=0):
        """Connect an RX output to a source by SDP (IS-05 activate)."""
        cfg = self._get(host, "/outputs").get("ArchwaveAES67", {})
        outputs = cfg.get("outputs", [])
        if index >= len(outputs):
            raise IndexError("output index out of range")
        outputs[index]["manualSDP"] = sdp
        outputs[index]["streamPath"] = ""   # manualSDP + streamPath are exclusive
        outputs[index]["manualSDPChannel"] = int(channel)
        self._post(host, "/outputs", {"ArchwaveAES67": {"version": 1,
                                                        "outputs": outputs}})
        self.log(f"Cymatic {host} output {index}: manualSDP set")

    def set_ttl(self, host, ttl=WANT_TTL):
        """Force ipTTL (global) and RTPTTL (per source) to `ttl`."""
        changed = []
        general = self._get(host, "/general").get("ArchwaveAES67", {})
        cfg = general.get("config", {})
        if (cfg.get("PTP") or {}).get("ipTTL") != ttl:
            cfg.setdefault("PTP", {})["ipTTL"] = ttl
            self._post(host, "/general", {"ArchwaveAES67": {"version": 1,
                                                           "config": cfg}})
            changed.append("ipTTL")
        srccfg = self._get(host, "/sources").get("ArchwaveAES67", {})
        sources = srccfg.get("sources", [])
        if any(s.get("RTPTTL") != ttl for s in sources):
            for s in sources:
                s["RTPTTL"] = ttl
            self._post(host, "/sources", {"ArchwaveAES67": {"version": 1,
                                                          "sources": sources}})
            changed.append(f"RTPTTL x{len(sources)}")
        if changed:
            self.log(f"Cymatic {host}: TTL -> {ttl} ({', '.join(changed)})")
        return changed

    # ------------------------------------------------------------- UI data

    def as_api(self):
        out = []
        for d in self.devices():
            st = self.state.get(d["host"]) or {}
            out.append(dict(
                d, online=bool(st.get("online")), error=st.get("error") or "",
                rx_group=int(d.get("rx_group") or RX_GROUP),
                name=st.get("name") or "", model=st.get("model") or "",
                manufacturer=st.get("manufacturer") or "", version=st.get("version") or "",
                ptp=st.get("ptp") or {}, delay=st.get("delay") or {},
                senders=[{k: v for k, v in x.items() if k != "sdp"}
                         for x in st.get("senders") or []],
                outputs=[{k: v for k, v in x.items() if k != "sdp"}
                         for x in st.get("outputs") or []]))
        return {"devices": out}
