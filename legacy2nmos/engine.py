import hashlib
import re
import socket
import struct
import threading
import time
import uuid
from collections import deque

import requests

from .receivers import ReceiverManager
from .sdp import parse_sdp, parse_sap, build_match_key, format_string, without_dante_keyword

HB_INTERVAL = 5
QUERY_CACHE_TTL = 10
EXTERNAL_RECHECK_INTERVAL = 30   # s between 'is the foreign sender still there?' checks


# NMOS ids of Dante devices (and of their senders and receivers) are derived
# from the device's MAC under this fixed namespace: the same device has the same
# ids in every installation, also after the configuration was lost.
MAC_NAMESPACE = uuid.UUID("8c2f9cac-4941-5990-8e4c-2bd843cc4537")
ASSET_TAG = "urn:x-nmos:tag:asset:"                    # BCP-002-02
GROUPHINT_TAG = "urn:x-nmos:tag:grouphint/v1.0"        # BCP-002-01
IDENTITY_GRACE = 20.0   # s a device seen for the first time is held back for its MAC


def gen_id():
    return str(uuid.uuid4())


def mac_device_id(mac):
    """NMOS device id of the Dante device with this MAC ("aa:bb:cc:dd:ee:ff")."""
    return str(uuid.uuid5(MAC_NAMESPACE, "dante-device/" + mac.lower()))


def mac_receiver_id(mac, base_channel, channels):
    """NMOS receiver id for RX channels base..base+n-1 of the device with this MAC."""
    return str(uuid.uuid5(MAC_NAMESPACE,
                          f"dante-receiver/{mac.lower()}/{int(base_channel)}/{int(channels)}"))


def now_ts():
    ns = time.time_ns()
    return f"{ns // 1_000_000_000}:{ns % 1_000_000_000}"


def sdp_hash(sdp):
    return hashlib.sha256(sdp.encode()).hexdigest()


def list_interfaces():
    """Return [{ip, name}] of usable IPv4 interfaces."""
    result = []
    try:
        import ifaddr
        for adapter in ifaddr.get_adapters():
            for ip in adapter.ips:
                if isinstance(ip.ip, str) and not ip.ip.startswith("169.254."):
                    result.append({"ip": ip.ip, "name": adapter.nice_name})
    except ImportError:
        pass
    if not result:
        result.append({"ip": _default_ip(), "name": "default"})
    return result


def _default_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class Engine:
    """SAP discovery + NMOS IS-04 registration, GUI-friendly."""

    def __init__(self, config):
        self.config = config
        self.lock = threading.RLock()
        self.streams = {}  # hash -> stream dict
        # Flows the user explicitly removed. A live multicast keeps getting
        # re-announced via SAP, which would otherwise re-add the sender within
        # seconds. We tombstone it by (mcast, port) so the delete sticks until
        # the flow is re-created. Cleared on re-create, not persisted.
        self.suppressed = set()
        self.log = deque(maxlen=300)
        self._lifecycle = threading.RLock()   # start / stop / restart, one at a time
        self._generation = 0                  # counts stops; see `running`
        self._thread = threading.local()
        self.running = False
        self.registry_ok = False
        self.registry_error = ""
        self.discovered_registrar = ""
        self.discovered_domain = ""     # the search domain the registry was found in
        self._domains = (None, 0.0, [])  # (configured domain, read at, search domains)
        self.sap_packets = 0
        self._threads = []
        self._node = None
        self._device = None             # the gateway's own NMOS device
        self._devices = {}              # NMOS device id -> resource, one per Dante device
        self._reg_lock = threading.RLock()   # registry writes, one at a time
        self._flow_lock = threading.RLock()  # create / move / delete of TX flows, one at a time
        self._changed = set()           # device ips that reported a change: refresh just those
        self._offline = set()           # Dante device ips that do not answer: not in the registry
        self._lawo_unanswered = set()   # reported themselves, no Ember+ answer (said once)
        self._caps_sent = {}            # receiver id -> caps last built for the registry
        self._dids = {}                 # device ip -> NMOS device id handed out in this run
        self._first_seen = {}           # device ip -> when it was first held back for its MAC
        self._held = set()              # device ips held back until their MAC is known
        self._replaced_logged = set()   # (ip, mac): "another device answers there" said once
        self._keep_existing_device_ids()
        self._cached_ip = None   # resolved advertised IP, kept stable per run
        self._cached_mac = (None, "")   # (ip, MAC of its interface)
        self._rescan = threading.Event()   # set by Dante change notifications
        self._sender_names = {}     # sender id -> (timestamp, info or None)
        self._sender_lookups = set()
        self._auto_tx_failed = set()    # device keys whose default TX failed
        self._aes67_pending = {}        # device ip -> when AES67 was switched on
        self._auto_aes67_tried = set()  # device keys AES67 was auto-enabled for
        self._auto_latency_tried = set()  # (device key, µs) the default latency
                                          # could not be written for in this run
        self._ptpv1_disabled = set()      # device keys the global "disable PTPv1"
                                          # was already applied to this run
        self._auto_aes67_reboot = {}    # device ip -> when its reboot became due
        self._last_external_check = 0
        self._moved_away = {}           # (mcast, port) -> ignore SAP until ts
        from .metering import Metering
        self.metering = Metering(
            lambda: [(d.ip, d.name, d.tx_channels, d.rx_channels)
                     for d in self.receivers.devices if d.reachable],
            self._log)
        self.receivers = ReceiverManager(config, self._log)
        self.receivers.sender_devices = self._sender_device_ips
        from .status import StatusChannel
        self.status = StatusChannel(
            lambda: [(d.ip, d.name) for d in self.receivers.devices if d.reachable],
            self._on_conmon, self._log)
        self.status.on_heartbeat = self.metering.feed_heartbeat
        from .lawo import LawoManager
        self.lawo = LawoManager(config, self._log)
        self.lawo.on_change = lambda: threading.Thread(
            target=self._scan_lawo, daemon=True).start()
        self.receivers.lawo = self.lawo
        from .lawo_home import HomeListener
        self.lawo_home = HomeListener(self._lawo_reported, self._log,
                                      int(config["lawo_home_port"] or 0))
        self.receivers.sender_for = self._sender_at
        from .cymatic import CymaticManager
        self.cymatic = CymaticManager(config, self._log)
        self.cymatic.on_change = lambda: threading.Thread(
            target=self._scan_cymatic, daemon=True).start()
        self.receivers.cymatic = self.cymatic
        self.receivers.add_status_listener(self._on_receiver_status)
        self._receivers_synced = False
        self.on_receivers_changed = None  # set by the IS-12 server
        self._sources = {}
        self._flows = {}
        self._senders = {}
        self._node_registered = False
        self._orphans_cleaned = False
        self._query_cache = {}
        self._query_cache_ts = 0
        self._last_discovery = 0
        self._last_recheck = 0

    # ------------------------------------------------------------------
    # lifecycle

    @property
    def running(self):
        """True while the engine runs — for the caller's own run of it. A
        worker thread belongs to the start() that created it: once the engine
        was stopped, that thread sees False for good, even if the engine has
        been started again before the thread noticed the stop. Without this a
        slow thread (a device scan takes seconds) survived a quick restart and
        ran next to its replacement."""
        return self._running and \
            getattr(self._thread, "generation", self._generation) == self._generation

    @running.setter
    def running(self, value):
        self._running = bool(value)

    def _spawn(self, target, name):
        generation = self._generation

        def run():
            self._thread.generation = generation
            target()
        t = threading.Thread(target=run, daemon=True, name=name)
        self._threads.append(t)
        t.start()

    def start(self):
        with self._lifecycle:
            self._start()

    def _start(self):
        with self.lock:
            if self.running:
                return
            self.running = True
        self._node = self._build_node()
        self._device = self._build_device()
        self._devices = {}
        self._node_registered = False
        self._receivers_synced = False
        for sdp in self.config["manual_sdps"]:
            self._ingest(sdp, origin="manual")
        self._threads = []
        self._spawn(self._maintenance_loop, "maint")
        # SAP discovery (listener) — optional, can be turned off in settings.
        if self.config["sap_enabled"]:
            self._spawn(self._sap_loop, "sap")
        else:
            self._log("SAP discovery disabled in settings")
        # Dante device scan (mDNS / manual cross-subnet) — optional.
        if not self.config["dante_enabled"]:
            self._log("Dante discovery disabled in settings")
        elif self.receivers.scan_available() or self.config["manual_devices"]:
            self._spawn(self._device_scan_loop, "dantescan")
            self._spawn(self._dante_notify_loop, "dantenotify")
            self._spawn(self._dante_heartbeat_loop, "danteheartbeat")
            self.metering.start()
            self.status.start()
            # Cross-subnet discovery (devices announcing on UDP 8000) is always on.
            self._spawn(self._announce_listen_loop, "danteannounce")
        if self.config["lawo_enabled"] or self.config["cymatic_enabled"]:
            self._spawn(self._other_devices_loop, "otherscan")
        if self.config["lawo_enabled"] and self.lawo_home.port:
            self.lawo_home.start()      # Lawo devices whose HOME address is ours
        self._log("Engine started")

    def stop(self):
        with self._lifecycle:
            with self.lock:
                self.running = False
                self._generation += 1      # the threads of this run are done for
            for t in self._threads:
                t.join(timeout=3)
            self._threads = []
            self.metering.stop()
            self.status.stop()
            self.lawo_home.stop()
            self._log("Engine stopped")

    def restart(self):
        # One restart at a time: two "Save" requests two seconds apart used to
        # interleave — the second one's stop() shut down metering and the
        # status channel of the engine the first had just started, and its own
        # start() then found the engine "already running".
        with self._lifecycle:
            self._restart()

    def _restart(self):
        self.stop()
        self._cached_ip = None   # re-resolve (interface_ip may have changed)
        with self.lock:
            self.streams.clear()
            self._sources.clear()
            self._flows.clear()
            self._senders.clear()
        self.registry_ok = False
        self._orphans_cleaned = False
        self._query_cache_ts = 0
        self._last_discovery = 0
        if self.config["registrar"]:
            self.discovered_registrar = ""
        self.start()

    # ------------------------------------------------------------------
    # public API for the GUI

    def state(self):
        """Everything the web UI shows, as /api/state hands it out. Built in
        ui_state: the engine does not know what the UI looks like."""
        from . import ui_state
        return ui_state.build(self)

    def _free_multicast(self, ip, prefix):
        """A multicast address for this device's next TX flow that no known
        stream uses: 239.<prefix>.<3rd>.<4th octet of the device> first (the
        default flow's address), then counting the third octet up."""
        with self.lock:
            used = {s["mcast"] for s in self.streams.values()}
        o = ip.split(".")
        try:
            third, last = int(o[2]), int(o[3])
        except (IndexError, ValueError):
            return ""
        for step in range(256):
            candidate = f"239.{prefix or 69}.{(third + step) % 256}.{last}"
            if candidate not in used:
                return candidate
        return ""

    def _sender_info(self, sender_id):
        """Human names for a connected sender: its label and the device it
        belongs to. Our own senders are answered locally; foreign ones are
        looked up in the registry in the background (state() must not block),
        so the first call may return None and a later one the names."""
        if not sender_id:
            return None
        with self.lock:
            stream = next((s for s in self.streams.values()
                           if s.get("sender_id") == sender_id), None)
            if stream:
                dev = next((d.name for d in self.receivers.devices
                            if d.ip == stream["src_ip"]), "")
                return {"label": stream["name"] or stream["mcast"],
                        "device": dev or stream["src_ip"]}
            cached = self._sender_names.get(sender_id)
            fresh = cached and time.time() - cached[0] < (300 if cached[1] else 20)
            if not fresh and sender_id not in self._sender_lookups and self._registrar():
                self._sender_lookups.add(sender_id)
                threading.Thread(target=self._lookup_sender, args=(sender_id,),
                                 daemon=True).start()
            return cached[1] if cached else None

    def _lookup_sender(self, sender_id):
        info = None
        try:
            query = self._registrar().replace("registration", "query")
            r = requests.get(f"{query}/senders/{sender_id}", timeout=2)
            if r.status_code == 200:
                sender = r.json()
                info = {"label": sender.get("label", ""), "device": ""}
                d = requests.get(f"{query}/devices/{sender.get('device_id')}", timeout=2)
                if d.status_code == 200:
                    device = d.json()
                    info["device"] = device.get("label", "")
                    if not info["device"]:
                        n = requests.get(f"{query}/nodes/{device.get('node_id')}", timeout=2)
                        if n.status_code == 200:
                            info["device"] = n.json().get("label", "")
        except (requests.RequestException, ValueError):
            info = None
        with self.lock:
            self._sender_names[sender_id] = (time.time(), info)
            self._sender_lookups.discard(sender_id)

    def get_sdp(self, h):
        """The SDP of a stream as controllers get it (see sender_sdp)."""
        with self.lock:
            s = self.streams.get(h)
            return without_dante_keyword(s["sdp"]) if s else None

    def add_manual_sdp(self, sdp):
        sdp = sdp.replace("\r\n", "\n").strip() + "\n"
        parsed = parse_sdp(sdp)
        if not parsed.get("ip") or not parsed.get("port"):
            raise ValueError("SDP is missing a connection address (c=) or media port (m=audio)")
        h = self._ingest(sdp, origin="manual")
        with self.lock:
            if sdp not in self.config["manual_sdps"]:
                self.config["manual_sdps"].append(sdp)
                self.config.save()
        return h

    def _flow_key(self, mcast, port):
        return f"{mcast}:{port if port is not None else ''}"

    def _flow_name(self, mcast, port):
        if not mcast:
            return ""
        return self.config["flow_names"].get(self._flow_key(mcast, port), "")

    def set_stream_name(self, h, name):
        """Assign (or clear) the NMOS label of a stream. Stored per multicast:port
        so it persists across restarts and survives SAP re-announcements, then
        the sender is re-registered with the new label."""
        name = (name or "").strip()
        with self.lock:
            s = self.streams.get(h)
        if not s:
            return False
        key = self._flow_key(s["mcast"], s["port"])
        with self.lock:
            if name:
                self.config["flow_names"][key] = name
            else:
                self.config["flow_names"].pop(key, None)
            self.config.save()
            s["name"] = name or parse_sdp(s["sdp"]).get("name", "")
        self._reregister_labels(s)
        self._log(f"Renamed {s['mcast']} -> {s['name'] or '(default)'}")
        return True

    def _reregister_labels(self, stream):
        """Re-POST source/flow/sender for an already-registered stream so a label
        change reaches the registry, keeping the existing resource ids."""
        if not (self._registrar() and stream.get("sender_id") and not stream["external"]):
            return
        sid, fid, seid = stream["source_id"], stream["flow_id"], stream["sender_id"]
        with self._reg_lock:
            # A stream first heard over SAP can turn out to be a Dante device's
            # flow: it then moves to that device.
            self._ensure_device_registered(self._stream_device_id(stream),
                                           stream.get("src_ip"))
            source = {**self._build_source(sid, stream), "id": sid}
            flow = {**self._build_flow(fid, sid, stream), "id": fid, "source_id": sid}
            sender = {**self._build_sender(seid, fid, stream), "id": seid, "flow_id": fid}
            with self.lock:
                self._sources[sid] = source
                self._flows[fid] = flow
                self._senders[seid] = sender
            self._post("source", source)
            self._post("flow", flow)
            self._post("sender", sender)
            self._sync_devices()

    def remove_stream(self, h, suppress=False):
        with self.lock:
            s = self.streams.pop(h, None)
            if s and suppress and s.get("mcast"):
                self.suppressed.add((s["mcast"], s.get("port")))
        if not s:
            return False
        if s["origin"] == "manual":
            with self.lock:
                if s["sdp"] in self.config["manual_sdps"]:
                    self.config["manual_sdps"].remove(s["sdp"])
                    self.config.save()
        # For a flow that lives on one of our Dante devices, tear it down on the
        # device itself and confirm via the device's ARC ack — do not rely on
        # SAP. Only on explicit user delete (suppress=True), never on churn.
        if suppress:
            self._delete_dante_flow(s)
            self._delete_lawo_sender(s)
        self._unregister_stream(s)
        self._log(f"Removed {s['name'] or h[:8]}")
        return True

    # -- Lawo devices over Ember+ -----------------------------------------
    # The senders of a Lawo device are read from the device, SDP included
    # (LawoManager.read). SAP plays no part.

    def _scan_lawo(self, only=None):
        """Read every Lawo device and bring its NMOS senders in line."""
        from . import ember
        for entry in self.lawo.devices():
            if only and (entry["host"], int(entry["port"])) != only:
                continue
            key = f"{entry['host']}:{entry['port']}"
            try:
                found = self.lawo.read(entry["host"], entry["port"])
            except (OSError, ember.EmberError, KeyError) as e:
                was = self.lawo.state.get(key) or {}
                if was.get("online", True):
                    self._log(f"Lawo {entry['host']} does not answer: {e}")
                self.lawo.state[key] = dict(was, online=False, error=str(e))
                continue
            if not (self.lawo.state.get(key) or {}).get("online"):
                self._log(f"Lawo {entry['host']}: {found['identity'].get('product', '')} "
                          f"{len(found['senders'])} sender(s), "
                          f"{len(found['receivers'])} receiver(s)")
            self.lawo.state[key] = dict(found, online=True, error="")
            ip = self.lawo.ip_of(entry["host"])
            with self.lock:
                if entry.get("identity") != found["identity"] or entry.get("ip") != ip:
                    entry["identity"], entry["ip"] = found["identity"], ip
                    self.config.save()
            seen = set()
            for snd in found["senders"]:
                if snd["disabled"]:
                    continue
                h = self._ingest(snd["sdp"], origin="lawo")
                with self.lock:
                    stream = self.streams.get(h)
                    if stream is not None:
                        stream["lawo"] = {"host": entry["host"], "port": int(entry["port"]),
                                          "interface": snd["interface"],
                                          "stream": snd["stream"], "sender": snd["sender"]}
                        seen.add(h)
                        # the label on the device is the name (the SDP only
                        # carries the stream's key); a name set here wins
                        name = self._flow_name(stream["mcast"], stream["port"]) or snd["label"]
                        renamed = name != stream["name"]
                        stream["name"] = name
                if stream is not None and renamed:
                    self._reregister_labels(stream)
            with self.lock:
                gone = [h for h, x in self.streams.items() if x["origin"] == "lawo"
                        and h not in seen and (x.get("lawo") or {}).get("host") == entry["host"]
                        and (x.get("lawo") or {}).get("port") == int(entry["port"])]
            for h in gone:
                self.remove_stream(h)          # no longer on the device
            self._lawo_receivers_changed(*self.receivers.sync_lawo(
                entry["host"], entry["port"], self._lawo_device_id(entry),
                found["receivers"]))
        if not only:
            self._lawo_receivers_changed(
                (), self.receivers.drop_lawo(
                    {(d["host"], int(d["port"])) for d in self.lawo.devices()}), ())
            known = {(d["host"], int(d["port"])) for d in self.lawo.devices()}
            with self.lock:
                gone = [h for h, x in self.streams.items() if x["origin"] == "lawo"
                        and ((x.get("lawo") or {}).get("host"),
                             (x.get("lawo") or {}).get("port")) not in known]
            for h in gone:
                self.remove_stream(h)          # its device was removed
        self._sync_devices()

    def _lawo_reported(self, ip, hostname, device_id=""):
        """A Lawo device connected to us as its HOME server (lawo_home): it is
        added as a Lawo device when it is not one yet and answers on Ember+."""
        with self.lock:
            known = any(ip in (d.get("ip"), d["host"]) or d["host"] == hostname
                        for d in self.config["lawo_devices"])
        if known:
            return False
        ok, _ = self.lawo._probe({"host": ip, "port": 9000})
        if not ok:
            if ip not in self._lawo_unanswered:
                self._lawo_unanswered.add(ip)
                self._log(f"Lawo device {hostname} ({ip}) reported itself, but does not "
                          f"answer on Ember+ (TCP 9000) — not added")
            return False
        self._lawo_unanswered.discard(ip)
        self._log(f"Lawo device {hostname} ({ip}) reported itself — added")
        self.lawo.add_device(ip, 9000)
        return True

    # -- Cymatic / Archwave devices over HTTP --------------------------------
    # Senders and output channels are read from the device (CymaticManager.read).

    def _cymatic_device_id(self, entry):
        """NMOS device id of a Cymatic device: from the node id and its host."""
        return str(uuid.uuid5(uuid.UUID(self.config["node_id"]),
                              f"cymatic:{entry['host']}"))

    def _scan_cymatic(self):
        """Read every Cymatic device and bring its NMOS senders and receivers
        in line."""
        import requests as rq
        for entry in self.cymatic.devices():
            host = entry["host"]
            try:
                found = self.cymatic.read(host)
            except (rq.RequestException, ValueError, KeyError) as e:
                was = self.cymatic.state.get(host) or {}
                if was.get("online", True):
                    self._log(f"Cymatic {host} does not answer: {e}")
                self.cymatic.state[host] = dict(was, online=False, error=str(e))
                continue
            if not (self.cymatic.state.get(host) or {}).get("online"):
                self._log(f"Cymatic {host}: {found['name']} ({found['model']}), "
                          f"{len(found['senders'])} sender(s), "
                          f"{len(found['outputs'])} output channel(s)")
            self.cymatic.state[host] = dict(found, online=True, error="")
            about = {k: found[k] for k in ("name", "ip", "mac", "manufacturer", "model",
                                           "version")}
            with self.lock:
                if entry.get("about") != about or entry.get("ip") != found["ip"]:
                    entry["about"], entry["ip"] = about, found["ip"]
                    self.config.save()
            seen = set()
            for snd in found["senders"]:
                if not snd["enabled"] or not snd["sdp"]:
                    continue
                h = self._ingest(snd["sdp"], origin="cymatic")
                with self.lock:
                    stream = self.streams.get(h)
                    if stream is not None:
                        stream["cymatic"] = {"host": host, "index": snd["index"]}
                        seen.add(h)
            with self.lock:
                gone = [h for h, x in self.streams.items() if x["origin"] == "cymatic"
                        and h not in seen and (x.get("cymatic") or {}).get("host") == host]
            for h in gone:
                self.remove_stream(h)          # switched off or renamed on the device
            self._lawo_receivers_changed(*self.receivers.sync_cymatic(
                host, self._cymatic_device_id(entry), found, entry.get("rx_labels"),
                entry.get("rx_group") or 0))
        known = {d["host"] for d in self.cymatic.devices()}
        with self.lock:
            gone = [h for h, x in self.streams.items() if x["origin"] == "cymatic"
                    and (x.get("cymatic") or {}).get("host") not in known]
        for h in gone:
            self.remove_stream(h)              # its device was removed
        self._lawo_receivers_changed((), self.receivers.drop_cymatic(known), ())
        self._sync_devices()

    def _build_cymatic_device(self, did, entry, senders=(), receivers=()):
        """The NMOS device of a Cymatic device, named as the device names
        itself, with what it says about itself as asset tags."""
        about = entry.get("about") or {}
        kind = " ".join(x for x in (about.get("manufacturer"), about.get("model")) if x)
        resource = {
            "id": did,
            "version": now_ts(),
            "label": (entry.get("label") if entry.get("label") != entry["host"] else "")
                     or about.get("name") or entry["host"],
            "description": f"Cymatic / Archwave device {entry['host']}"
                           + (f" — {kind}" if kind else ""),
            "tags": self._asset_tags(about.get("manufacturer") or "Archwave",
                                     about.get("model") or "AES67 device",
                                     about.get("mac") or entry["host"], "AES67 device"),
            "type": "urn:x-nmos:device:generic",
            "node_id": self.config["node_id"],
            "senders": sorted(senders),
            "receivers": sorted(receivers),
            "controls": [{
                "href": f"http://{self._ip()}:{self.config['http_port']}/x-nmos/connection/v1.1/",
                "type": "urn:x-nmos:control:sr-ctrl/v1.1",
            }, {
                "href": f"ws://{self._ip()}:{self.config['ncp_port']}/x-nmos/ncp/v1.0/{did}",
                "type": "urn:x-nmos:control:ncp/v1.0",
            }],
        }
        return self._annotate("device:" + did, resource)

    def _cymatic_entry(self, rx):
        return next((d for d in self.cymatic.devices()
                     if d["host"] == rx.cymatic.get("host")), None)

    def _sender_at(self, mcast, port):
        """The NMOS sender that sends to this address, or None."""
        with self.lock:
            return next((s.get("sender_id") for s in self.streams.values()
                         if s.get("mcast") == mcast and (s.get("port") or 5004) == port
                         and s.get("sender_id")), None)

    def _lawo_receivers_changed(self, new, gone, changed):
        """After a Lawo device was read: tell the registry and the monitors."""
        for rid in gone:
            self._forget_receiver(rid)
        for rid in changed:                     # the status listeners posted it already
            rx = self.receivers.get(rid)
            monitor = getattr(self, "is12", None)
            if rx is not None and monitor is not None:
                monitor.receiver_renamed(rid, rx.label)
        if new or gone:
            if self._node_registered:
                self._sync_receivers()
            if self.on_receivers_changed:
                self.on_receivers_changed()

    def _lawo_entry(self, rx):
        """The configured Lawo device a receiver is on, or None."""
        return next((d for d in self.lawo.devices()
                     if d["host"] == rx.lawo.get("host")
                     and int(d["port"]) == rx.lawo.get("port")), None)

    def _receiver_ip(self, rx):
        """The address of the device a receiver is on ("" for a virtual one)."""
        if rx.lawo:
            entry = self._lawo_entry(rx) or {}
            return entry.get("ip") or rx.lawo["host"]
        if rx.cymatic:
            entry = self._cymatic_entry(rx) or {}
            return entry.get("ip") or rx.cymatic["host"].split(":")[0]
        return rx.dante_device_ip

    def create_lawo_receiver(self, host, port, name, output, first, channels, interface=""):
        """Make a receiver on a Lawo device: an Rx stream whose channels play
        on `channels` physical outputs of `output`, from output `first`.
        -> (ok, msg)"""
        from . import ember
        from .lawo import stream_key
        with self.lock:
            entry = next((d for d in self.config["lawo_devices"]
                          if d["host"] == host and int(d["port"]) == int(port or 9000)), None)
        name = (name or "").strip()
        if entry is None:
            return False, "no such Lawo device"
        if not name:
            return False, "give the receiver a name"
        try:
            first, channels = int(first), int(channels)
        except (TypeError, ValueError):
            return False, "first output and channels are whole numbers"
        if first < 1 or not 1 <= channels <= 64:
            return False, "the first output starts at 1; 1 to 64 channels"
        try:
            found = self.lawo.read(host, entry["port"])
            interface = interface or (found["interfaces"] or ["strm0"])[0]
            have = next((o["channels"] for o in found["outputs"] if o["name"] == output), 0)
            if not have:
                return False, f"the device has no output '{output}'"
            if first + channels - 1 > have:     # the device takes any number without an error
                return False, f"'{output}' has {have} outputs"
            if any(r["stream"] == stream_key(name) for r in found["receivers"]):
                return False, "a receiver of this name exists on the device"
            ok, msg = self.lawo.create_receiver(host, entry["port"], interface,
                                                stream_key(name), output, first, channels,
                                                label=name)
        except (OSError, ember.EmberError, KeyError) as e:
            return False, f"Ember+ error: {e}"
        if not ok:
            return False, msg
        self._log(f"Lawo {host}: receiver {name} on {output} {first}"
                  + (f"-{first + channels - 1}" if channels > 1 else ""))
        self._scan_lawo(only=(host, int(entry["port"])))
        return True, "ok"

    def _delete_lawo_sender(self, s):
        """Remove the sender behind stream `s` from its Lawo device."""
        at = s.get("lawo")
        if s.get("origin") != "lawo" or not at:
            return
        ok, msg = self.lawo.delete_sender(at["host"], at["port"], at["interface"],
                                          at["stream"], at["sender"])
        self._log(f"Lawo {at['host']}: sender {s['name']} "
                  + ("removed" if ok else f"not removed on the device — {msg}"))

    def create_lawo_sender(self, host, port, name, source, first, channels,
                           multicast, rtp_port=5004, interface=""):
        """Make a sender on a Lawo device (see LawoManager.create_sender); it
        is then read back from the device, SDP included. Returns (ok, msg)."""
        from . import ember
        from .lawo import stream_key
        with self.lock:
            entry = next((d for d in self.config["lawo_devices"]
                          if d["host"] == host and int(d["port"]) == int(port or 9000)), None)
        if entry is None:
            return False, "no such Lawo device"
        name = (name or "").strip()
        try:
            first, channels, rtp_port = int(first), int(channels), int(rtp_port or 5004)
        except (TypeError, ValueError):
            return False, "channels, first channel and port must be numbers"
        parts = str(multicast or "").split(".")
        if not name or not source:
            return False, "a name and a source are needed"
        if not 1 <= channels <= 64 or first < 1:
            return False, "1 to 64 channels, counted from 1"
        if len(parts) != 4 or not parts[0].isdigit() or not 224 <= int(parts[0]) <= 239:
            return False, "the address must be a multicast address"
        if not 1024 <= rtp_port <= 65535:
            return False, "the port must be 1024..65535"
        try:
            io = self.lawo.io(host, entry["port"])
            # the device takes a channel it does not have without a word
            have = next((x["channels"] for x in io["sources"] if x["name"] == source), 0)
            if not have:
                return False, f"the device has no input {source}"
            if first + channels - 1 > have:
                return False, f"{source} has {have} channels"
            if not interface:
                if not io["interfaces"]:
                    return False, "the device has no streaming interface"
                interface = io["interfaces"][0]
            ok, msg = self.lawo.create_sender(host, entry["port"], interface, stream_key(name),
                                              source, first, channels, multicast, rtp_port, name)
        except (OSError, ember.EmberError) as e:
            ok, msg = False, str(e)
        if not ok:
            self._log(f"Lawo {host}: sender {name} not created — {msg}")
            return False, msg
        self.suppressed.discard((multicast, rtp_port))
        self._log(f"Lawo {host}: sender {name} created, {source} {first}"
                  f"–{first + channels - 1} -> {multicast}:{rtp_port}")
        self._scan_lawo(only=(host, int(entry["port"])))
        return True, "created and registered as an NMOS sender"

    def _delete_dante_flow(self, s):
        """Delete the multicast TX flow behind stream `s` on its Dante device and
        log the device's acknowledgement. No-op for non-Dante flows."""
        ip = s.get("src_ip")
        if not ip:
            return
        dante_ips = {d.ip for d in self.receivers.devices}
        if ip not in dante_ips and s["origin"] != "dante-tx":
            return   # not one of our Dante devices — leave it alone
        from . import dante
        flow_id = None
        try:
            with self._flow_lock:
                # Ask the device which flow serves this multicast. The id in
                # the stream's name is only a fallback: after a move the flow
                # has a new id while the name still shows the old one, and
                # deleting by name would then hit another flow.
                flow_id = dante.find_flow_id(ip, s.get("mcast", ""))
                if flow_id is None:
                    flow_id = dante.flow_id_from_name(s.get("name", ""))
                if flow_id is None:
                    self._log(f"Delete flow on {ip}: no flow id for {s.get('mcast')} "
                              f"— device not asked, UI hidden only")
                    return
                ok = dante.delete_tx_flow(ip, flow_id)
        except OSError as e:
            self._log(f"Delete flow {flow_id} on {ip} failed: {e}")
            return
        self._log(f"Delete flow {flow_id} on {ip}: "
                  f"{'device confirmed' if ok else 'NO ack from device'}")

    # ------------------------------------------------------------------
    # NMOS node API data (served by httpd)

    def _node_devices(self):
        """The devices as the Node API shows them — also without a registry,
        where nothing has been posted yet."""
        devices = [self._device]
        for did, m in self._device_members().items():
            if did != self.config["device_id"]:
                devices.append(self._devices.get(did) or self._build_dante_device(
                    did, m["ip"], m["senders"], m["receivers"]))
        return devices

    def node_resources(self):
        devices = self._node_devices()
        with self.lock:
            return {
                "node": self._node,
                "devices": devices,
                "sources": list(self._sources.values()),
                "flows": list(self._flows.values()),
                "senders": list(self._senders.values()),
                "receivers": [self._build_receiver(rx)
                              for rx in self.receivers.receivers.values()
                              if rx.dante_device_ip not in self._offline],
            }

    def sender_sdp(self, sender_id):
        with self.lock:
            for s in self.streams.values():
                if s["sender_id"] == sender_id:
                    return without_dante_keyword(s["sdp"])
        return None

    def connection_active(self, sender_id):
        with self.lock:
            stream = next((s for s in self.streams.values() if s["sender_id"] == sender_id), None)
        if not stream:
            return None
        return {
            "activation": {"activation_time": now_ts(), "mode": None, "requested_time": None},
            "master_enable": True,
            "receiver_id": None,
            "transport_params": [{
                "destination_port": stream["port"] or 5004,
                "source_port": stream["port"] or 5004,
                "source_ip": stream["src_ip"] or self._ip(),
                "destination_ip": stream["mcast"],
                "rtp_enabled": True,
            }],
        }

    # ------------------------------------------------------------------
    # internals

    def _log(self, msg):
        line = f"{time.strftime('%H:%M:%S')}  {msg}"
        with self.lock:
            self.log.append(line)
        print(line, flush=True)

    def _ip(self):
        # The IP that goes into every advertised href (node/device/sender/control
        # and the sender manifest). It MUST be identical across all of them and
        # stable for the whole run: Crosspoint builds the IS-05 /active URL from
        # the device control href and expects to reach it. On a multi-homed host
        # `_default_ip()` can resolve to a different NIC on each call (route/VPN
        # changes), which previously left the device href and the sender manifest
        # on different IPs — so /active was unreachable and the multicast never
        # showed. Pin the configured interface, else resolve once and cache.
        if self.config["interface_ip"]:
            return self.config["interface_ip"]
        if not self._cached_ip:
            self._cached_ip = _default_ip()
        return self._cached_ip

    def _mac(self):
        # MAC of the interface behind `_ip()`, for the Node's `interfaces`.
        # Controllers may sort nodes by chassis id or drop an all-zero one.
        ip = self._ip()
        if self._cached_mac[0] != ip:
            from . import dante
            mac = dante._iface_mac_for(ip)
            if not mac:
                node = uuid.getnode()
                # getnode() makes up a random number (multicast bit set) when
                # it finds no hardware address
                mac = None if node >> 40 & 1 else node.to_bytes(6, "big")
            text = "-".join(f"{b:02x}" for b in mac) if mac else "00-00-00-00-00-00"
            self._cached_mac = (ip, text)
        return self._cached_mac[1]

    def _registrar(self):
        # A manually configured URL always wins over the discovered one.
        return (self.config["registrar"] or self.discovered_registrar).rstrip("/")

    # -- SAP listener ---------------------------------------------------

    def _sap_loop(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except (AttributeError, OSError):
                pass
            sock.bind(("0.0.0.0", self.config["sap_port"]))
            group = socket.inet_aton(self.config["sap_group"])
            # Join the SAP group on EVERY local interface, not just the default
            # route — a multi-homed gateway must catch announcements on all
            # subnets (e.g. Dante devices in another VLAN).
            if self.config["interface_ip"]:
                ifaces = [self.config["interface_ip"]]
            else:
                ifaces = [i["ip"] for i in list_interfaces()
                          if not i["ip"].startswith("127.")] or [None]
            joined = []
            for ip in ifaces:
                iface = socket.inet_aton(ip) if ip else struct.pack("=I", socket.INADDR_ANY)
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                    group + iface)
                    joined.append(ip or "default")
                except OSError:
                    pass
            sock.settimeout(1.0)
        except OSError as e:
            self._log(f"SAP listener failed to start: {e}")
            return

        self._log(f"SAP listening on {self.config['sap_group']}:{self.config['sap_port']}"
                  f" via {', '.join(joined) or 'default'}")

        while self.running:
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.sap_packets += 1
            sdp, deletion = parse_sap(data)
            if not sdp:
                continue
            if deletion:
                self._handle_deletion(sdp)
            else:
                self._ingest(sdp, origin="sap")
        sock.close()

    def _handle_deletion(self, sdp):
        h = sdp_hash(sdp)
        with self.lock:
            s = self.streams.get(h)
            if not s:
                # Deletion packets sometimes only carry the o= line; match on it.
                origin_line = next((l for l in sdp.splitlines() if l.startswith("o=")), None)
                if origin_line:
                    s = next((x for x in self.streams.values()
                              if x["origin"] == "sap" and origin_line in x["sdp"]), None)
        if s and s.get("moving"):
            return           # the flow is being re-created on a new address
        if s and s["origin"] == "sap":
            self._log(f"SAP deletion for {s['name'] or s['hash'][:8]}")
            self.remove_stream(s["hash"])

    # -- stream ingest / registration ------------------------------------

    def _ingest(self, sdp, origin):
        """Take in a stream. Origins: "sap" (announcement), "manual" (pasted
        SDP), "dante" (flow read from the Dante device itself — authoritative)
        and "dante-tx" (flow the gateway just created, until the device or SAP
        confirms it), "lawo" (sender read from a Lawo device over Ember+),
        "cymatic" (sender read from a Cymatic / Archwave device)."""
        if "c=IN IP4 0.0.0.0" in sdp:
            from .lawo import primary_sdp
            sdp = primary_sdp(sdp)      # a second leg that is not in use
        h = sdp_hash(sdp)
        with self.lock:
            existing = self.streams.get(h)
            if existing:
                existing["last_seen"] = time.time()
                existing["stale"] = False
                moved = origin in ("dante", "lawo", "cymatic") and existing["origin"] != origin
                if moved:
                    existing["origin"] = origin
                    existing.pop("device_id", None) if origin in ("lawo", "cymatic") else None
        if existing:
            if moved and existing.get("external"):
                self._take_over(existing)             # no longer SAP-only knowledge
            elif moved and existing.get("device_id") == self.config["device_id"]:
                self._reregister_labels(existing)     # now under its Dante device
            return h

        parsed = parse_sdp(sdp)
        flow_key = (parsed.get("ip"), parsed.get("port"))
        if origin in ("dante", "lawo", "cymatic"):
            # The device says the flow exists — that outranks an earlier delete.
            self.suppressed.discard(flow_key)
        elif flow_key in self.suppressed:
            # A flow the user deleted stays gone despite SAP re-announcing it.
            return None
        if self._moved_away.get(flow_key, 0) > time.time():
            return None      # stale report of an address the flow just left
        # The same flow (multicast:port from the same source) seen again with a
        # different SDP: renamed in Dante Controller, or reported by another
        # origin. Update the existing stream in place so the NMOS sender keeps
        # its id (and its connections).
        old = None
        if origin in ("sap", "dante", "lawo", "cymatic") and flow_key[0]:
            with self.lock:
                old = next((s for s in self.streams.values()
                            if s["origin"] in ("sap", "dante-tx", "dante", "lawo", "cymatic")
                            and (s["mcast"], s["port"]) == flow_key
                            and s["src_ip"] == parsed.get("src_ip", "")), None)
                if old and origin == "sap" and old["origin"] in ("dante", "lawo", "cymatic"):
                    # Read from the device already; SAP only confirms it is alive.
                    old["last_seen"] = time.time()
                    old["stale"] = False
                    return old["hash"]
                if old:
                    self.streams.pop(old["hash"], None)
                    old_name = old["name"]
                    old.update(hash=h, sdp=sdp, format=format_string(parsed),
                               origin=origin,
                               name=self._flow_name(flow_key[0], flow_key[1])
                               or parsed.get("name", ""),
                               last_seen=time.time(), stale=False)
                    self.streams[h] = old
            if old:
                if old_name != old["name"]:
                    self._log(f"Flow {flow_key[0]} updated in place "
                              f"({old_name} -> {old['name']})")
                if old.get("external") and not self._defers_to_registry(old):
                    self._take_over(old)
                else:
                    self._reregister_labels(old)
                return h
        if flow_key[0]:
            with self.lock:
                dupes = [s for s in self.streams.values()
                         if (s["mcast"], s["port"]) == flow_key]
            for dup in dupes:
                if origin == "dante-tx" and dup["origin"] in ("sap", "dante-tx", "dante"):
                    return dup["hash"]   # already known, don't duplicate
        stream = {
            "hash": h,
            "sdp": sdp,
            "origin": origin,
            # A user-assigned name (per multicast:port) wins over the SDP session
            # name, so it survives a SAP announcement superseding a created flow.
            "name": self._flow_name(parsed.get("ip", ""), parsed.get("port"))
                    or parsed.get("name", ""),
            "mcast": parsed.get("ip", ""),
            "port": parsed.get("port"),
            "src_ip": parsed.get("src_ip", ""),
            "format": format_string(parsed),
            "first_seen": time.time(),
            "last_seen": time.time(),
            "activated_at": time.time(),      # for the sender's status monitor
            "stale": False,
            "registered": False,
            "external": False,
            "sender_id": None,
            "source_id": None,
            "flow_id": None,
        }
        with self.lock:
            self.streams[h] = stream
        self._log(f"Discovered {origin} stream: {stream['name'] or stream['mcast']}"
                  f" ({stream['mcast']}:{stream['port']})")
        self._try_register(stream)
        return h

    @staticmethod
    def _defers_to_registry(stream):
        """Only a stream the gateway knows from a SAP announcement steps back
        when the registry already has a sender for it — SAP is the lowest
        source. What a Dante device reports itself, what the gateway created
        there and what the user entered by hand is always registered."""
        return stream.get("origin") == "sap"

    def _take_over(self, stream):
        """A stream left to a sender of another node is ours after all (the
        Dante device reports the flow): register it ourselves."""
        with self.lock:
            if not stream.get("external"):
                return
            other = stream.get("sender_id") or ""
            stream.update(external=False, registered=False, sender_id=None,
                          source_id=None, flow_id=None)
        self._log(f"{stream['name'] or stream['mcast']} comes from a Dante device — "
                  f"registering it here instead of using sender {other[:8]}… of another node")
        self._try_register(stream)

    def _try_register(self, stream):
        if not self._registrar():
            return
        existing = None
        if self._defers_to_registry(stream):
            try:
                existing = self._find_existing_sender(stream["sdp"])
            except requests.RequestException:
                existing = None
        if existing:
            with self.lock:
                stream["sender_id"] = existing["id"]
                stream["external"] = True
                stream["registered"] = True
            self._log(f"Sender already in registry, reusing {existing['id'][:8]}…")
            return

        with self._reg_lock:
            if stream.get("registered"):
                return                      # another thread was faster
            if not self._ensure_node_registered():
                return
            # The NMOS device has to exist before anything that belongs to it.
            if not self._ensure_device_registered(self._stream_device_id(stream),
                                                  stream.get("src_ip")):
                return

            sid, fid, seid = self._stream_ids(stream)
            source = self._build_source(sid, stream)
            flow = self._build_flow(fid, sid, stream)
            sender = self._build_sender(seid, fid, stream)

            ok = (self._post("source", source)
                  and self._post("flow", flow)
                  and self._post("sender", sender))
            if not ok:
                return

            with self.lock:
                self._sources[sid] = source
                self._flows[fid] = flow
                self._senders[seid] = sender
                stream["source_id"] = sid
                stream["flow_id"] = fid
                stream["sender_id"] = seid
                stream["registered"] = True
            self._sync_devices()
        self._log(f"Registered sender for {stream['name'] or stream['mcast']}")

    def _stream_ids(self, stream):
        """(source, flow, sender) ids of a stream, derived so that a sender
        has the same id every time it is registered — after its device was
        offline, on a new address, after a restart of the gateway — and
        controllers keep showing the connections made to it.

        A flow of a Dante device is known by the device (its NMOS device id,
        which follows it to a new address) and the TX channels it carries.
        Not by its multicast address: a controller that hands out addresses
        moves a flow, and the next time the flow is read it sits somewhere
        else. Other streams are known by source and multicast address."""
        did = self._stream_device_id(stream)
        where = f"{stream.get('mcast')}:{stream.get('port')}"
        if did == self.config["device_id"]:
            key = f"{stream.get('src_ip') or ''}/{where}"
        else:
            key = f"{did}/{self._stream_channels(stream) or where}"
            # a sender whose channels were changed keeps the id it had
            key = self.config["sender_keys"].get(key, key)
        node = self._id_namespace(did, stream.get("src_ip"))
        with self.lock:
            taken = {s.get("sender_id") for s in self.streams.values() if s is not stream}
        # a second flow with the same channels (or address) is "#2", "#3", ...
        for n in range(1, 65):
            ids = tuple(str(uuid.uuid5(node, f"{kind}/{key}" + (f"#{n}" if n > 1 else "")))
                        for kind in ("source", "flow", "sender"))
            if ids[2] not in taken:
                return ids
        return gen_id(), gen_id(), gen_id()

    def _stream_channels(self, stream):
        """'tx1,2': the TX channels a Dante flow carries, or '' when they are
        not known. From the channel names in the flow's SDP and the names the
        device reported at the last scan — nothing is asked here."""
        from . import dante
        ip = stream.get("src_ip") or ""
        held = stream.get("channels_set")
        if held and held[1] > time.time():      # just set here, not yet read back
            return "tx" + ",".join(str(c) for c in held[0])
        names = dante.flow_channel_names(stream.get("sdp") or "")
        with self.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
            by_name = {name: number for number, name in
                       sorted((dev.tx_names if dev else {}).items(), reverse=True)}
            channels = [by_name.get(n) for n in names]
            if not names or not all(channels):
                channels = self.config["flow_channels"].get(
                    f"{ip}|{stream.get('mcast')}:{stream.get('port')}")
        if channels:
            return "tx" + ",".join(str(c) for c in channels)
        return "names:" + ",".join(names) if names else ""

    def _unregister_stream(self, stream):
        if stream["external"] or not stream["registered"] or not self._registrar():
            return
        base = self._registrar()
        for rtype, rid in (("senders", stream["sender_id"]),
                           ("flows", stream["flow_id"]),
                           ("sources", stream["source_id"])):
            if not rid:
                continue
            try:
                requests.delete(f"{base}/resource/{rtype}/{rid}", timeout=2)
            except requests.RequestException:
                pass
        with self._reg_lock:
            with self.lock:
                self._sources.pop(stream["source_id"], None)
                self._flows.pop(stream["flow_id"], None)
                self._senders.pop(stream["sender_id"], None)
                stream["registered"] = False
            if self._node_registered:
                self._sync_devices()        # drops a Dante device left empty

    # -- registry client --------------------------------------------------

    def _post(self, rtype, data, moved=False):
        try:
            r = requests.post(f"{self._registrar()}/resource",
                              json={"type": rtype, "data": data}, timeout=2)
            if r.status_code in (200, 201):
                return True
            # A registry does not let a resource change its device (nmos-cpp:
            # 400 "… on parent device … conflicts …"). That happens once per
            # receiver when a gateway before 1.17 is updated, and when a stream
            # heard over SAP turns out to belong to a Dante device. Take the
            # old registration out and register the resource anew, same id.
            if (r.status_code == 400 and not moved and "parent" in r.text
                    and rtype in ("source", "flow", "sender", "receiver")):
                requests.delete(f"{self._registrar()}/resource/{rtype}s/{data['id']}",
                                timeout=2)
                if self._post(rtype, data, moved=True):
                    self._log(f"{rtype.capitalize()} {data.get('label') or data['id'][:8]} "
                              f"moved to its own NMOS device")
                    return True
                return False
            self._log(f"Registry rejected {rtype}: {r.status_code} {r.text[:120]}")
        except requests.RequestException as e:
            self._log(f"Registry unreachable ({e.__class__.__name__})")
            self.registry_ok = False
        return False

    def _ensure_node_registered(self):
        if self._node_registered:
            return True
        if not self._registrar():
            return False
        with self._reg_lock:
            if self._node_registered:
                return True
            if not (self._post("node", self._node) and self._post("device", self._device)):
                return False
            # A registry that lost the node lost its devices too.
            for device in list(self._devices.values()):
                self._post("device", device)
            self._node_registered = True
            self._sync_receivers()
            return True

    def _sync_receivers(self):
        """(Re-)register all configured Dante receivers with the registry, each
        under the NMOS device of its Dante device."""
        with self._reg_lock:
            with self.lock:
                receivers = [rx for rx in self.receivers.receivers.values()
                             if rx.dante_device_ip not in self._offline]
            ok = True
            for rx in receivers:
                ok = self._ensure_device_registered(
                    self._receiver_device_id(rx), self._receiver_ip(rx)) and ok
                ok = self._post("receiver", self._build_receiver(rx)) and ok
            ok = self._sync_devices() and ok
            self._receivers_synced = ok
            return ok

    # -- one NMOS device per Dante device ----------------------------------

    def _receiver_device_id(self, rx):
        """The NMOS device a receiver belongs to: that of its Dante device —
        or, for a virtual receiver, a device of its own."""
        if rx.members:
            return str(uuid.uuid5(uuid.UUID(self.config["node_id"]),
                                  "virtual-device/" + rx.nmos_id))
        if rx.lawo:
            return self._lawo_device_id(rx.lawo)
        if rx.cymatic:
            return self._cymatic_device_id(rx.cymatic)
        return self._dante_device_id(rx.dante_device_ip)

    def _virtual_device(self, did):
        """The virtual receiver whose NMOS device this is, or None."""
        return next((rx for rx in list(self.receivers.receivers.values())
                     if rx.members and self._receiver_device_id(rx) == did), None)

    def _dante_device_id(self, ip):
        """NMOS device id of a Dante device: derived from its MAC (see
        MAC_NAMESPACE), so it is the same after every restart, on every address
        and in every installation. In this order:

        - the id kept for this address: a device that was known before
          MAC-derived ids existed, or that moved here, keeps the id it had;
        - the id already handed out in this run (an id never changes while the
          gateway runs);
        - derived from the MAC the device reports;
        - while no MAC is known: derived from the node id and the address, as
          it always was. Once such an id is in use it is kept for good (see
          _remember_device_names), so a MAC that turns up later changes nothing."""
        kept = self.config["device_ids"].get(ip)
        if kept:
            return kept
        used = self._dids.get(ip)
        if used:
            return used
        mac = self._device_mac(ip)
        did = mac_device_id(mac) if mac else self._address_device_id(ip)
        self._dids[ip] = did
        return did

    def _address_device_id(self, ip):
        """The id a device had before MAC-derived ids: from node id and address."""
        return str(uuid.uuid5(uuid.UUID(self.config["node_id"]), "dante-device/" + ip))

    def _device_mac(self, ip):
        """MAC of the Dante device on this address: the one remembered for it,
        else the one it reports right now; "" when it never told us."""
        from . import dante
        return self.config["device_macs"].get(ip) or dante.device_mac(ip)

    def _id_namespace(self, did, ip):
        """Namespace for the ids of a device's senders: the fixed one when the
        device id itself comes from the MAC, else the node id as before (so the
        senders of a device that kept its old id keep theirs)."""
        mac = self._device_mac(ip) if ip else ""
        if mac and did == mac_device_id(mac):
            return MAC_NAMESPACE
        return uuid.UUID(self.config["node_id"])

    def _keep_existing_device_ids(self):
        """Once, when MAC-derived ids arrive in an installation: every Dante
        device known so far keeps the id it has (controllers hold connections
        and annotations under it). Only devices that are new get MAC ids."""
        if self.config["mac_ids"]:
            return
        known = set(self.config["device_names"])
        known |= {r.get("dante_device_ip") for r in self.config["receivers"]}
        for ip in sorted(ip for ip in known if ip):
            self.config["device_ids"].setdefault(ip, self._address_device_id(ip))
        self.config["mac_ids"] = True
        self.config.save()

    def _identity_settled(self, ip):
        """May this device get NMOS resources yet? A device seen for the first
        time is held back until it told us its MAC (seconds, over the status
        channel) — otherwise it would start with an address-derived id. After
        IDENTITY_GRACE it goes ahead without one."""
        if (ip in self.config["device_ids"] or ip in self._dids or self._device_mac(ip)
                or not getattr(getattr(self, "status", None), "_running", False)):
            self._held.discard(ip)
            return True
        first = self._first_seen.setdefault(ip, time.time())
        if time.time() - first > IDENTITY_GRACE:
            self._held.discard(ip)
            return True
        self._held.add(ip)
        return False

    def _stream_device_id(self, stream):
        """The NMOS device a stream's sender belongs to: the Dante device that
        sends it, else the gateway's own device (SAP streams of other
        equipment, manual SDPs). Once a stream belongs to a Dante device it
        stays there."""
        own = self.config["device_id"]
        if stream.get("device_id") not in (None, own):
            return stream["device_id"]
        ip = stream.get("src_ip") or ""
        if ip and (stream.get("origin") in ("dante", "dante-tx") or self._known_dante_ip(ip)):
            stream["device_id"] = self._dante_device_id(ip)
        elif stream.get("origin") == "lawo" and self.lawo.device_for_ip(ip):
            # only what the gateway made over Ember+; SAP plays no part for Lawo
            stream["device_id"] = self._lawo_device_id(self.lawo.device_for_ip(ip))
        elif stream.get("origin") == "cymatic" and self.cymatic.device_for_ip(ip):
            stream["device_id"] = self._cymatic_device_id(self.cymatic.device_for_ip(ip))
        else:
            stream["device_id"] = own
        return stream["device_id"]

    def _device_members(self):
        """NMOS device id -> {"ip", "senders", "receivers"} as it should be now."""
        members = {}
        with self.lock:
            for s in self.streams.values():
                if s.get("registered") and not s.get("external") and s.get("sender_id"):
                    did = s.get("device_id") or self.config["device_id"]
                    members.setdefault(did, {"ip": s.get("src_ip"), "senders": [],
                                             "receivers": []})["senders"].append(s["sender_id"])
            for rx in self.receivers.receivers.values():
                if rx.dante_device_ip in self._offline:
                    continue                    # an offline device is not in the registry
                did = self._receiver_device_id(rx)
                members.setdefault(did, {"ip": self._receiver_ip(rx), "senders": [],
                                         "receivers": []})["receivers"].append(rx.nmos_id)
        return members

    # -- offline Dante devices are not in the registry ----------------------

    def _update_presence(self, only_ip=None):
        """After a device scan: a Dante device that has receivers or flows here
        and does not answer is taken out of the registry — its NMOS device, its
        receivers and its senders. When it answers again they come back, the
        device and the receivers with the ids they had.

        A device missing from the scan is asked once more directly before it
        counts as offline, so a single lost answer does not unregister it."""
        from . import dante
        if not self.receivers.devices_updated:
            return                              # no scan yet: nothing is known
        self._remember_device_names()
        with self.lock:
            present = {d.ip for d in self.receivers.devices if d.reachable}
            wanted = {rx.dante_device_ip for rx in self.receivers.receivers.values()
                      if not rx.members and not rx.foreign}   # only Dante devices
            wanted |= {s["src_ip"] for s in self.streams.values()
                       if s["origin"] in ("dante", "dante-tx") and s.get("src_ip")}
            # A device that went offline stays known under the name it had,
            # also when only flows tied it to us (they left the registry with
            # it): that is how it is recognised on a new address later.
            wanted |= {ip for ip in self._offline if ip in self.config["device_names"]}
            # ... and one remembered for its flows from before a restart
            wanted |= set(self.config["flow_devices"])
        moved = False
        if only_ip is not None:
            wanted &= {only_ip}
        else:
            # ... and an address where another device answers now (its MAC is
            # not the one remembered there): ours may be somewhere else
            replaced = self._replaced_devices(wanted & present)
            for old in sorted((wanted - present) | replaced):
                new = self._moved_to(old)
                if new:
                    self._device_moved(old, new)
                    wanted.discard(old)
                    moved = True
                elif old in replaced:
                    self._device_replaced(old)
        offline = set(self._offline) if only_ip is not None else set()
        offline -= present
        for ip in wanted - present:
            # a device found by its announcement that stopped answering is not
            # asked again (it may belong to another gateway now)
            if (ip in self._offline or ip in self.receivers.gave_up
                    or dante.control_port_state(ip) != "open"):
                offline.add(ip)
        gone, back = offline - self._offline, self._offline - offline
        self._offline = offline
        for ip in gone:
            name = self.config["device_names"].get(ip)
            self._log(f"Dante device {name + ' (' + ip + ')' if name else ip} does not "
                      f"answer — taken out of the registry until it is back")
            self._unregister_device(ip)
        if back:
            for ip in back & present:
                self._log(f"Dante device {ip} answers again — back in the registry")
        if (back or moved) and self._node_registered:
            self._sync_receivers()

    def _sender_device_ips(self):
        """Addresses of the Dante devices that have a sender here: the flows
        seen in this run, and — known after a restart — the devices that had a
        flow when last asked and the flows made or mapped here. The scan asks
        them also when they do not announce themselves."""
        with self.lock:
            ips = {s["src_ip"] for s in self.streams.values()
                   if s["origin"] in ("dante", "dante-tx") and s.get("src_ip")}
            ips |= {key.split("|")[0] for key in self.config["flow_channels"]}
            ips |= set(self.config["flow_devices"])
        return ips

    def _replaced_devices(self, ips):
        """Of these addresses, the ones where a device with another MAC than
        the one remembered there has answered in the last seconds."""
        from . import dante
        with self.lock:
            macs = dict(self.config["device_macs"])
        return {ip for ip in ips
                if macs.get(ip) and dante.device_mac(ip, 30) not in ("", macs[ip])}

    def _device_replaced(self, ip):
        """Another device answers on the address of one we know, and ours was
        not found anywhere else: what is configured for the address stays
        there and now acts on the new device. Said once, the new MAC is taken."""
        from . import dante
        live = dante.device_mac(ip, 30)
        if not live:
            return
        with self.lock:
            old = self.config["device_macs"].get(ip)
            self.config["device_macs"][ip] = live
            self.config.save()
            name = self.config["device_names"].get(ip)
        if (ip, live) not in self._replaced_logged:
            self._replaced_logged.add((ip, live))
            self._log(f"Another Dante device answers on {ip} now (MAC {live}, was {old}"
                      f"{', ' + name if name else ''}) — receivers and settings kept "
                      f"for this address act on it")

    def _moved_to(self, old):
        """The address a device we know under `old` answers on now, or None.

        A device is recognised by its MAC: it moved when the MAC remembered
        for `old` is reported from another address and no longer from `old`
        (a redundant device reports it from both ports — that is not a move).

        Without a MAC it is recognised by the name it reports, as before: it
        counts as moved when that name shows up on an address we have nothing
        for yet (no receivers, no remembered name) and the old address is not
        the same device any more — so a second device with the same name, or
        the other port of a redundant device, is not taken for it. A device
        whose MAC is known to be another one is never taken for it by name."""
        from . import dante
        from .dante_devices import query_manual_device
        with self.lock:
            name = self.config["device_names"].get(old)
            mac = self.config["device_macs"].get(old)
            taken = {rx.dante_device_ip for rx in self.receivers.receivers.values()}
            taken |= set(self.config["device_names"])
            free = [d for d in self.receivers.devices
                    if d.reachable and d.ip != old and d.ip not in taken]
        if mac:
            new = next((d.ip for d in free if dante.device_mac(d.ip) == mac), None)
            if new:
                # heard from the old address in the last seconds as well: the
                # two ports of one device
                return None if dante.device_mac(old, 30) == mac else new
        new = next((d.ip for d in free if name and d.name == name
                    and not (mac and dante.device_mac(d.ip) not in ("", mac))), None)
        if not new:
            return None
        if old not in self._offline and old not in self.receivers.gave_up:
            try:
                there = query_manual_device(old)
            except Exception:  # noqa: BLE001
                there = None
            if there is not None and there.reachable and there.name == name:
                return None                 # still there: two ports of one device
        return new

    def _device_moved(self, old, new):
        """A Dante device has a new address: everything kept under the old one
        follows it — receivers, its NMOS device id (and so its annotations),
        names, the channels of its flows, "defaults already made". The old
        address is not asked again."""
        from . import dante
        did = self._dante_device_id(old)
        with self.lock:
            name = self.config["device_names"].pop(old, None)
            if name:
                self.config["device_names"][new] = name
            for rx in self.receivers.receivers.values():
                if rx.dante_device_ip == old:
                    rx.dante_device_ip = new
            for r in self.config["receivers"]:
                if r.get("dante_device_ip") == old:
                    r["dante_device_ip"] = new
            self.config["device_ids"].pop(old, None)
            self.config["device_ids"][new] = did
            self._dids.pop(old, None)
            self._dids.pop(new, None)
            mac = self.config["device_macs"].pop(old, None) or dante.device_mac(new)
            if mac:
                self.config["device_macs"][new] = mac
            if old in self.config["manual_devices"]:
                self.config["manual_devices"].remove(old)   # it was found without it
            chans = self.config["flow_channels"]
            for key in [k for k in chans if k.startswith(old + "|")]:
                chans[new + key[len(old):]] = chans.pop(key)
            self.config["flow_devices"] = sorted(
                {new if k == old else k for k in self.config["flow_devices"]})
            for done in ("auto_done_rx", "auto_done_tx"):
                self.config[done] = [new if k == old else k for k in self.config[done]]
            latency = self.config["auto_done_latency"]
            if old in latency:
                latency[new] = latency.pop(old)
            self.config.save()
            self.receivers.devices = [d for d in self.receivers.devices if d.ip != old]
            self.receivers._reachable.pop(old, None)
            # its flows are read again from the new address
            streams = [s["hash"] for s in self.streams.values()
                       if s["origin"] in ("dante", "dante-tx") and s.get("src_ip") == old]
            self._offline.discard(old)
        dante.forget_announced(old)
        dante.DEVICE_MAC.pop(old, None)
        for h in streams:
            self.remove_stream(h)
        self._log(f"Dante device {name or old} moved from {old} to {new} — its "
                  f"receivers and settings follow, {old} is no longer asked")

    def _remember_device_names(self):
        """Keep the name each device with receivers here (or added by hand)
        reports, so that its card can still say which device it is while it does
        not answer. For display only: nothing is found or asked through it."""
        from . import dante
        with self.lock:
            keep = {rx.dante_device_ip for rx in self.receivers.receivers.values()}
            keep |= set(self.config["manual_devices"])
            # ... and of the ones with flows here: the name is also how a
            # device is recognised on a new address (see _moved_to)
            keep |= {s["src_ip"] for s in self.streams.values()
                     if s["origin"] in ("dante", "dante-tx") and s.get("src_ip")}
            keep |= self._offline
            names = {ip: n for ip, n in self.config["device_names"].items() if ip in keep}
            for d in self.receivers.devices:
                if d.reachable and d.ip in keep and d.name and d.name != d.ip:
                    names[d.ip] = d.name
            # the MAC of each of them: what it is recognised by from now on
            # (one remembered for an address is not overwritten here — see
            # _device_replaced)
            macs = {ip: m for ip, m in self.config["device_macs"].items() if ip in keep}
            for d in self.receivers.devices:
                if d.reachable and d.ip in keep and d.ip not in macs:
                    mac = dante.device_mac(d.ip)
                    if mac:
                        macs[d.ip] = mac
            # An id that is in use and does not come from the MAC stays: the
            # device answered without ever telling its MAC, or tells it only
            # now. Written down, so that it is the same after a restart.
            ids = dict(self.config["device_ids"])
            used = keep | {s.get("src_ip") for s in self.streams.values()}
            for ip, did in self._dids.items():
                if ip in used and ip not in ids and not (
                        macs.get(ip) and did == mac_device_id(macs[ip])):
                    ids[ip] = did
            if (names != self.config["device_names"] or macs != self.config["device_macs"]
                    or ids != self.config["device_ids"]):
                self.config["device_names"] = names
                self.config["device_macs"] = macs
                self.config["device_ids"] = ids
                self.config.save()

    def _unregister_device(self, ip):
        """Remove everything of one Dante device from the registry. Receivers
        stay configured; flows are read from the device again when it is back."""
        with self.lock:
            streams = [s for s in self.streams.values()
                       if s["origin"] in ("dante", "dante-tx") and s.get("src_ip") == ip]
            receivers = [rx.nmos_id for rx in self.receivers.receivers.values()
                         if rx.dante_device_ip == ip]
        for s in streams:
            self.remove_stream(s["hash"])
        if not (self._node_registered and self._registrar()):
            return
        did = self._dante_device_id(ip)
        with self._reg_lock:
            for rtype, rid in [("receivers", r) for r in receivers] + [("devices", did)]:
                try:
                    requests.delete(f"{self._registrar()}/resource/{rtype}/{rid}", timeout=2)
                except requests.RequestException:
                    self._orphans_cleaned = False     # the next heartbeat cleans up
            self._devices.pop(did, None)
            self._sync_devices()

    @staticmethod
    def _asset_tags(manufacturer, product, instance, function=None):
        """BCP-002-02 Asset Distinguishing Information: what a controller lists
        as manufacturer, product name, instance identifier and function."""
        tags = {ASSET_TAG + "manufacturer/v1.0": [manufacturer],
                ASSET_TAG + "product/v1.0": [product],
                ASSET_TAG + "instance-id/v1.0": [instance]}
        if function:
            tags[ASSET_TAG + "function/v1.0"] = [function]
        return tags

    def _lawo_device_id(self, entry):
        """NMOS device id of a Lawo device: derived from the node id and the
        device's host and port, so it is the same after every restart."""
        return str(uuid.uuid5(uuid.UUID(self.config["node_id"]),
                              f"lawo:{entry['host']}:{entry['port']}"))

    def _build_lawo_device(self, did, entry, senders=(), receivers=()):
        """The NMOS device of a Lawo device: its senders and receivers, named
        as in the Lawo tab, with what the device says about itself (/identity)
        as asset tags."""
        ident = entry.get("identity") or {}
        kind = " ".join(x for x in (ident.get("company"), ident.get("product")) if x)
        resource = {
            "id": did,
            "version": now_ts(),
            # the name given in the Lawo tab; none given: the device's own
            "label": (entry.get("label") if entry.get("label") != entry["host"] else "")
                     or ident.get("role") or entry["host"],
            "description": f"Lawo device {entry['host']}" + (f" — {kind}" if kind else ""),
            "tags": self._asset_tags(ident.get("company") or "Lawo",
                                     ident.get("product") or "Lawo device",
                                     ident.get("serial") or entry.get("ip") or entry["host"],
                                     "Lawo device"),
            "type": "urn:x-nmos:device:generic",
            "node_id": self.config["node_id"],
            "senders": sorted(senders),
            "receivers": sorted(receivers),
            "controls": [{
                "href": f"http://{self._ip()}:{self.config['http_port']}/x-nmos/connection/v1.1/",
                "type": "urn:x-nmos:control:sr-ctrl/v1.1",
            }, {
                "href": f"ws://{self._ip()}:{self.config['ncp_port']}/x-nmos/ncp/v1.0/{did}",
                "type": "urn:x-nmos:control:ncp/v1.0",
            }],
        }
        return self._annotate("device:" + did, resource)

    def _build_dante_device(self, did, ip, senders=(), receivers=()):
        lawo = self.lawo.device_for_ip(ip)
        if lawo and did == self._lawo_device_id(lawo):
            return self._build_lawo_device(did, lawo, senders, receivers)
        cymatic = self.cymatic.device_for_ip(ip)
        if cymatic and did == self._cymatic_device_id(cymatic):
            return self._build_cymatic_device(did, cymatic, senders, receivers)
        host = self._ip()
        dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        known = self._devices.get(did)
        # the Dante device's own name; while it is offline, the last one seen
        label = (dev.name if dev and dev.reachable and dev.name
                 else known["label"] if known
                 else self.config["device_names"].get(ip) or ip)
        kind = " ".join(x for x in ((dev.manufacturer, dev.product) if dev else ()) if x)
        description = f"Dante device {ip}" + (f" — {kind}" if kind else "")
        # Asset tags: what the Dante device reports about itself and its MAC.
        # While it does not answer, what was registered last stays.
        asset = dict((known or {}).get("tags") or {})
        asset = {k: v for k, v in asset.items() if k.startswith(ASSET_TAG)}
        if dev and dev.reachable or not asset:
            asset = self._asset_tags(
                (dev.manufacturer if dev else "") or "Unknown",
                (dev.product if dev else "") or (dev.model if dev else "") or "Dante device",
                self._device_mac(ip) or ip, "Dante device")
        virtual = self._virtual_device(did)
        if virtual:
            label = virtual.label
            description = "Virtual device: " + ", ".join(
                m.label for m in self.receivers._members_of(virtual))
            asset = self._asset_tags("Gemini2350", "Legacy2NMOS", did, "Virtual device")
        # IS-08: this device's own instance — the channels of its receivers and senders
        mapping = [] if virtual or not (receivers or senders) else [{
            "href": f"http://{host}:{self.config['http_port']}"
                    f"/x-nmos/channelmapping/v1.0/{did}/",
            "type": "urn:x-nmos:control:cm-ctrl/v1.0",
        }]
        resource = {
            "id": did,
            "version": now_ts(),
            "label": label,
            "description": description,
            "tags": asset,
            "type": "urn:x-nmos:device:generic",
            "node_id": self.config["node_id"],
            "senders": sorted(senders),
            "receivers": sorted(receivers),
            "controls": [{
                "href": f"http://{host}:{self.config['http_port']}/x-nmos/connection/v1.1/",
                "type": "urn:x-nmos:control:sr-ctrl/v1.1",
            }, {
                # its own IS-12 address: this device's monitors only
                "href": f"ws://{host}:{self.config['ncp_port']}/x-nmos/ncp/v1.0/{did}",
                "type": "urn:x-nmos:control:ncp/v1.0",
            }] + mapping,
        }
        return self._annotate("device:" + did, resource)

    def _ensure_device_registered(self, did, ip):
        """Make sure the NMOS device exists in the registry before a sender or
        receiver that belongs to it is posted."""
        if did == self.config["device_id"] or did in self._devices:
            return True
        m = self._device_members().get(did, {})
        device = self._build_dante_device(did, ip, m.get("senders", ()), m.get("receivers", ()))
        if not self._post("device", device):
            return False
        self._devices[did] = device
        return True

    def _sync_devices(self):
        """Bring the NMOS devices in line with what exists: every Dante device
        that has a sender or a receiver is one NMOS device with exactly those,
        named like the Dante device; one that has neither is removed. Called
        after every change and after every device scan (names change)."""
        if not (self._node_registered and self._registrar()):
            return False
        ok = True
        with self._reg_lock:
            members = self._device_members()
            own = self.config["device_id"]
            senders = sorted(members.pop(own, {}).get("senders", []))
            if senders != self._device["senders"]:
                self._device["senders"] = senders
                self._device["version"] = now_ts()
                ok = self._post("device", self._device) and ok
            for did, m in members.items():
                device = self._build_dante_device(did, m["ip"], m["senders"], m["receivers"])
                known = self._devices.get(did)
                if known and {**known, "version": 0} == {**device, "version": 0}:
                    continue
                if self._post("device", device):
                    self._devices[did] = device
                else:
                    ok = False
            for did in [d for d in self._devices if d not in members]:
                try:
                    requests.delete(f"{self._registrar()}/resource/devices/{did}", timeout=2)
                except requests.RequestException:
                    ok = False
                    continue
                gone = self._devices.pop(did)
                self._log(f"NMOS device {gone['label']} removed (no senders or receivers left)")
        return ok

    def add_manual_device(self, ip):
        import socket as _s
        try:
            _s.inet_aton(ip)
        except OSError:
            return False, "invalid IP address"
        dev = self.receivers.add_manual_device(ip)
        threading.Thread(target=self.receivers.refresh_devices, daemon=True).start()
        if not dev.reachable:
            return True, ("added, but the device did not answer on UDP 4440 — "
                          "check routing to its subnet")
        return True, f"added — AES67 range 239.{dev.mcast_prefix}.x.x"

    def remove_manual_device(self, ip):
        return self.receivers.remove_manual_device(ip)

    def remove_device(self, ip):
        """Forget a Dante device that does not answer: its receivers, a manual
        entry and what is kept under its address. -> (ok, message).

        Refused while the device answers — it would only be found again."""
        with self.lock:
            if any(d.ip == ip and d.reachable for d in self.receivers.devices):
                return False, "the device is answering — only an offline device can be removed"
            receivers = [rx.nmos_id for rx in self.receivers.receivers.values()
                         if rx.dante_device_ip == ip]
            if not (receivers or ip in self.config["manual_devices"] or ip in self._offline):
                return False, "no such device"
        for rid in receivers:
            self.remove_receiver(rid)
        self.receivers.remove_manual_device(ip)
        with self.lock:
            self._offline.discard(ip)
            chans = self.config["flow_channels"]
            for key in [k for k in chans if k.startswith(ip + "|")]:
                del chans[key]
            if ip in self.config["flow_devices"]:
                self.config["flow_devices"].remove(ip)
            self.config["annotations"].pop("device:" + self._dante_device_id(ip), None)
            self.config["device_ids"].pop(ip, None)
            self.config["device_macs"].pop(ip, None)
            self._dids.pop(ip, None)
            # removed for good: should it ever come back it is a new device
            self._forget_defaults(ip)
            name = self.config["device_names"].pop(ip, None)
            self.config.save()
        self._log(f"Dante device {name + ' (' + ip + ')' if name else ip} removed"
                  + (f" with {len(receivers)} receiver(s)" if receivers else ""))
        return True, "removed"

    def set_device_latency(self, ip, latency_us):
        """Write a device's AES67 receive latency (microseconds). The device
        ignores a value outside its limits and says what is in force; only
        that answer counts."""
        with self.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        if dev is None or not dev.reachable:
            return False, "no such device, or it does not answer"
        if not 0 < latency_us <= 4_000_000:
            return False, "latency must be a positive number of microseconds"
        from . import dante
        asked = latency_us * 1000
        try:
            got = dante.set_aes67_latency(ip, asked)
        except OSError as e:
            return False, str(e)
        who = f"{dev.name} ({ip})"
        if got is None:
            self._log(f"Set AES67 latency of {who} to {asked / 1e6:g} ms: "
                      "not confirmed by the device")
            return False, "no acknowledgement from device"
        if got != asked:
            limits = (f" — it takes {dev.aes67_latency_min_us / 1000:g} to "
                      f"{dev.aes67_latency_max_us / 1000:g} ms"
                      if dev.aes67_latency_min_us and dev.aes67_latency_max_us else "")
            self._log(f"AES67 latency of {who}: the device did not take {asked / 1e6:g} ms, "
                      f"it stays at {got / 1e6:g} ms")
            return False, (f"the device did not take {asked / 1e6:g} ms{limits}. "
                           f"It stays at {got / 1e6:g} ms.")
        self._log(f"Set AES67 latency of {who} to {got / 1e6:g} ms")
        self.receivers.clear_staged_link_offset(ip)
        # a running stream keeps the latency it was connected with: connect the
        # receivers of this device again — unless the value is what it had
        again = (self.receivers.reconnect_device(ip)
                 if dev.aes67_latency_us != latency_us else [])
        for nmos_id, rx in list(self.receivers.receivers.items()):
            if rx.dante_device_ip == ip and rx.label in again:
                self._on_receiver_status(nmos_id)
        if again:
            self._log(f"{who}: connected again with the new latency: {', '.join(again)}")
        threading.Thread(target=self.receivers.refresh_devices, daemon=True).start()
        return True, (f"{got / 1e6:g} ms — " + (
            f"{len(again)} running receiver{'' if len(again) == 1 else 's'} connected again"
            if again else "nothing to connect again"))

    def set_device_ptpv1(self, ip, enabled):
        """Enable or disable PTPv1 (the Dante-native clock) on one device.
        WARNING: disabling PTPv1 stops the Dante clock on that device — only for
        pure AES67/ST-2110 setups. PTPv2 is left on. Returns (ok, message)."""
        with self.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        if dev is None or not dev.reachable:
            return False, "no such device, or it does not answer"
        from . import dante
        try:
            ok = dante.set_ptp_version(ip, ptpv1=bool(enabled))
        except OSError as e:
            return False, str(e)
        self._log(f"PTPv1 {'enabled' if enabled else 'DISABLED'} on {dev.name} ({ip})"
                  + ("" if enabled else " — its Dante clock is now off"))
        threading.Thread(target=self.receivers.refresh_devices, daemon=True).start()
        # the device does not ACK this on the settings socket
        return True, (f"PTPv1 {'enabled' if enabled else 'disabled'} (sent; no device ACK). "
                      + ("" if enabled else "The device's Dante clock is now off."))

    def set_device_identify(self, ip):
        """Flash a device's identify LED (Dante Controller's "Identify"). The
        LED flashes for a few seconds; there is no device ACK. Returns (ok, msg)."""
        with self.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        if dev is None or not dev.reachable:
            return False, "no such device, or it does not answer"
        from . import dante
        try:
            dante.identify(ip)
        except OSError as e:
            return False, str(e)
        self._log(f"Identify sent to {dev.name} ({ip}) — its LED should flash")
        return True, "Identify sent — the device's LED flashes for a few seconds."

    def preamp_key(self, ip):
        """Under which key config["preamps"] holds this device."""
        from . import dante_defaults
        dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        return self._device_mac(ip) or (dante_defaults.device_key(dev) if dev else ip)

    def set_preamp_address(self, ip, address):
        """Where the preamp of a Neutrik NA2 is controlled (host name or IP; the
        port is always 49280; "" forgets it). The device has a second address for
        that, which Dante does not tell. Returns (ok, msg)."""
        from . import neutrik
        if not self._known_dante_ip(ip):
            return False, "no such device"
        address = (address or "").strip()
        if address:
            try:
                host, port = neutrik.parse_address(address)
            except ValueError as e:
                return False, str(e)
            # the port is the same on every NA2 and is not said
            address = host if port == neutrik.DEFAULT_PORT else f"{host}:{port}"
        with self.lock:
            entry = self.config["preamps"].setdefault(self.preamp_key(ip), {})
            entry["address"] = address
            self.config.save()
        return True, f"Preamp control address is {address}." if address else "Address removed."

    def set_preamp(self, ip, channel, what, value):
        """Set the gain (dB, 0..67), the 80 Hz high-pass, +48 V phantom power
        or LINE instead of MIC on an input of a Neutrik NA2 and remember it — the value a device has cannot be read
        yet. Returns (ok, msg)."""
        from . import neutrik
        with self.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
            entry = dict(self.config["preamps"].get(self.preamp_key(ip)) or {})
        if dev is None:
            return False, "no such device"
        if not entry.get("address"):
            return False, "enter the preamp control address of this device first"
        parameter = {"gain": neutrik.GAIN, "highpass": neutrik.HIGHPASS, "pad": neutrik.PAD,
                     "phantom": neutrik.PHANTOM, "line": neutrik.LINE,
                     "mute": neutrik.MUTE, "level": neutrik.OUT_LEVEL}.get(what)
        if parameter is None:
            return False, "no such preamp setting"
        output = what in ("mute", "level")        # these two are on an output
        number = what in ("gain", "level")
        try:
            channel = int(channel)
            value = int(value) if number else int(bool(value))
            host, port = neutrik.parse_address(entry["address"])
            neutrik.build_set(channel, parameter, value)
        except (TypeError, ValueError) as e:
            return False, str(e)
        ok, msg = neutrik.set_value(host, port, channel, parameter, value)
        text = {"gain": f"{value} dB gain",
                "highpass": f"80 Hz high-pass {'on' if value else 'off'}",
                "pad": f"pad {'in' if value else 'out'}",
                "phantom": f"+48 V {'on' if value else 'off'}",
                "line": "LINE" if value else "MIC",
                "mute": "muted" if value else "unmuted",
                "level": f"level {value} of 255"}[what]
        where = f"{'output' if output else 'input'} {channel}"
        if not ok:
            self._log(f"{dev.name} {where}: {text} not set — {msg}")
            return False, msg
        with self.lock:
            entry = self.config["preamps"].setdefault(self.preamp_key(ip), {})
            entry.setdefault("outputs" if output else "channels", {}).setdefault(
                str(channel), {})[what] = value if number else bool(value)
            self.config.save()
        self._log(f"{dev.name} {where}: {text}")
        return True, "ok"

    def ask_avio_level(self, ip):
        """Ask an AVIO analog adapter for its level; the answer arrives as a
        status message and shows in the next /api/state. Returns (ok, msg)."""
        from . import dante
        with self.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        if dev is None or not dev.reachable:
            return False, "no such device, or it does not answer"
        if not dante.avio_direction(dev.product):
            return False, "this device is not an AVIO analog adapter"
        try:
            dante.ask_avio_level(ip)
        except OSError as e:
            return False, str(e)
        return True, "ok"

    def set_avio_level(self, ip, channel, level):
        """Set the analog level (1..5, dante.AVIO_LEVELS) of a channel of an
        AVIO analog adapter. The device announces the level it then has about
        a second later (dante.AVIO_LEVEL); until that is heard, what was sent
        is remembered. Returns (ok, msg)."""
        from . import dante
        with self.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        if dev is None or not dev.reachable:
            return False, "no such device, or it does not answer"
        direction = dante.avio_direction(dev.product)
        if not direction:
            return False, "this device is not an AVIO analog adapter"
        count = dev.tx_channels if direction == "in" else dev.rx_channels
        try:
            channel, level = int(channel), int(level)
            if not 1 <= channel <= count:
                raise ValueError(f"channel must be 1..{count}")
            dante.set_avio_level(ip, direction, channel, level)
        except (TypeError, ValueError, OSError) as e:
            return False, str(e)
        with self.lock:
            self.config["avio_levels"].setdefault(self.preamp_key(ip), {})[str(channel)] = level
            self.config.save()
        text = dante.AVIO_LEVELS[direction][level]
        self._log(f"{dev.name} ({ip}): analog {'input' if direction == 'in' else 'output'} "
                  f"{channel}: {text} sent")
        return True, f"{text} sent."

    def _known_dante_ip(self, ip):
        return any(d.ip == ip for d in self.receivers.devices)

    def set_device_aes67(self, ip, enabled, refresh=True):
        """Switch a Dante device's AES67 mode. Takes effect after a reboot."""
        if not self._known_dante_ip(ip):
            return False, "unknown Dante device"
        from . import dante
        try:
            dante.set_aes67_mode(ip, bool(enabled))
        except OSError as e:
            return False, str(e)
        self._log(f"AES67 mode {'ON' if enabled else 'OFF'} sent to {ip} "
                  f"(effective after device reboot)")
        # The device's own "reboot pending" state only reaches us by multicast.
        # Remember it ourselves so it also shows for devices in other subnets.
        if enabled:
            self._aes67_pending[ip] = time.time()
        else:
            self._aes67_pending.pop(ip, None)
        if refresh:
            threading.Thread(target=self.receivers.refresh_devices, daemon=True).start()
        return True, "sent — reboot the device to apply"

    def reboot_device(self, ip):
        if not self._known_dante_ip(ip):
            return False, "unknown Dante device"
        from . import dante
        try:
            dante.reboot_device(ip)
        except OSError as e:
            return False, str(e)
        self._log(f"Reboot sent to Dante device {ip}")
        return True, "reboot sent"

    def rename_device(self, ip, name, refresh=True):
        """Rename a Dante device (confirmed by the device's ARC ack)."""
        if not self._known_dante_ip(ip):
            return False, "unknown Dante device"
        from . import dante
        name = (name or "").strip()
        if not dante.valid_device_name(name):
            return False, ("invalid name: 1-31 characters, A-Z a-z 0-9 and '-', "
                           "no leading or trailing hyphen")
        try:
            ok = dante.set_device_name(ip, name)
        except OSError as e:
            return False, str(e)
        self._log(f"Rename Dante device {ip} -> {name} "
                  f"({'device confirmed' if ok else 'NO ack'})")
        if refresh:
            threading.Thread(target=self.receivers.refresh_devices, daemon=True).start()
        else:
            self._changed.add(ip)        # the scan loop asks this device again
            self._rescan.set()
        return ok, ("device acknowledged" if ok else "no acknowledgement from device")

    def create_tx_flow(self, ip, channels, multicast, port=5004, name=""):
        """Create a multicast TX flow on a Dante device and register it as an
        NMOS sender directly from the device's ARC acknowledgement (no SAP).
        An optional `name` becomes the sender's NMOS label (persisted per
        multicast:port, so it also survives the later SAP announcement)."""
        from . import dante
        if not channels or len(channels) > dante.MAX_FLOW_CHANNELS:
            return False, f"select 1 to {dante.MAX_FLOW_CHANNELS} channels"
        if len(set(channels)) != len(channels):
            twice = next(c for c in channels if channels.count(c) > 1)
            return False, f"TX channel {twice} is selected twice"
        with self.receivers.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        if dev is not None and dev.tx_channels and max(channels) > dev.tx_channels:
            return False, (f"{dev.name or ip} has {dev.tx_channels} TX channels — "
                           f"there is no channel {max(channels)}")
        blocked = self._aes67_block(ip)
        if blocked:
            return False, blocked
        try:
            import socket as _s
            _s.inet_aton(multicast)
        except OSError:
            return False, "invalid multicast address"
        # Two flows cannot share a multicast address: the second would silently
        # take the place of the first (same stream for every receiver).
        with self.lock:
            taken = next((s for s in self.streams.values()
                          if s["mcast"] == multicast and s["port"] == port
                          and not s.get("stale")), None)
        if taken:
            return False, (f"{multicast}:{port} is already used by "
                           f"{taken['name'] or 'another stream'} — "
                           f"choose another multicast address")
        # An address a flow was moved away from a moment ago is free again when
        # a flow is created there on purpose.
        self._moved_away.pop((multicast, port), None)
        from . import dante
        try:
            with self._flow_lock:
                ok, variant = dante.create_tx_flow(ip, channels, multicast, port)
        except (OSError, ValueError) as e:
            return False, str(e)
        self._log(f"Create TX flow on {ip}: ch{'+'.join(map(str, channels))} "
                  f"-> {multicast}:{port} "
                  + (f"({variant} ACK)" if ok
                     else "— not sent: " + dante.CREATE_REFUSED[variant]
                     if variant in dante.CREATE_REFUSED else "(no ACK)"))
        if not ok:
            return False, dante.CREATE_REFUSED.get(
                variant, "no acknowledgement from device (neither AES67 nor "
                         "classic flow create was accepted)")
        # The device confirmed the flow over ARC — register it as an NMOS sender
        # straight away, no waiting for a SAP announcement. Lift any tombstone
        # from a prior delete of the same multicast so it shows again.
        self.suppressed.discard((multicast, port))
        name = (name or "").strip()
        if name:
            with self.lock:
                self.config["flow_names"][self._flow_key(multicast, port)] = name
                self.config.save()
        with self.lock:
            self.config["flow_channels"][f"{ip}|{multicast}:{port}"] = list(channels)
            self.config.save()
        sdp = self._dante_tx_sdp(ip, multicast, port, len(channels))
        self._ingest(sdp, origin="dante-tx")
        return True, f"created ({variant} flow) and registered as an NMOS sender"

    # -- IS-05 sender: change the multicast of a Dante TX flow ------------

    def patch_sender_staged(self, sender_id, body):
        """IS-05 PATCH on a sender. Supported: a new destination_ip / port with
        activate_immediate on a Dante TX flow the gateway controls. Returns
        (http_status, payload)."""
        with self.lock:
            stream = next((s for s in self.streams.values()
                           if s.get("sender_id") == sender_id), None)
        if not stream:
            return 404, {"error": "unknown sender"}
        legs = body.get("transport_params") or [{}]
        leg = legs[0] if isinstance(legs[0], dict) else {}
        new_ip = leg.get("destination_ip")
        new_port = leg.get("destination_port")
        if new_ip in (None, "auto"):
            new_ip = stream["mcast"]
        if new_port in (None, "auto"):
            new_port = stream["port"] or 5004
        try:
            new_port = int(new_port)
            first = int(str(new_ip).split(".")[0])
            socket.inet_aton(new_ip)
            if not 224 <= first <= 239:
                raise ValueError
        except (ValueError, OSError, TypeError):
            return 400, {"error": "destination_ip must be an IPv4 multicast address "
                                  "and destination_port a number"}
        changed = (new_ip, new_port) != (stream["mcast"], stream["port"] or 5004)
        activate = (body.get("activation") or {}).get("mode") == "activate_immediate"
        if changed and activate:
            ok, msg = self._move_dante_flow(stream, new_ip, new_port)
            if not ok:
                self._log(f"IS-05 sender {stream['name'] or sender_id[:8]}: "
                          f"change to {new_ip}:{new_port} failed — {msg}")
                return 500, {"error": msg}
        return 200, self.connection_active(sender_id)

    def _flow_channels(self, device_ip, flow_sdp, mcast, port):
        """TX channels of a flow: recorded when the gateway created it, else
        resolved from the channel names in the device's own SDP."""
        from . import dante
        # What the device says the flow carries comes first. The record of
        # what the gateway once created at this address is only a fallback: a
        # controller that hands out addresses from a pool reuses them, and the
        # record of an earlier flow there would then name the wrong channels.
        names = dante.flow_channel_names(flow_sdp)
        channels = dante.tx_channel_numbers(device_ip, names) if names else None
        if channels:
            return channels
        known = self.config["flow_channels"].get(f"{device_ip}|{mcast}:{port}")
        return list(known) if known else None

    def _move_dante_flow(self, stream, new_ip, new_port):
        """Give a Dante TX flow a new multicast address. Dante has no 'edit
        flow' we know of, so the flow is deleted and created again on the device
        — the NMOS sender (id, label) stays the same."""
        # One at a time: a controller that re-addresses two new senders at once
        # would otherwise have two delete-and-create sequences running into
        # each other on the same device.
        with self._flow_lock:
            return self._move_dante_flow_locked(stream, new_ip, new_port)

    def _move_dante_flow_locked(self, stream, new_ip, new_port):
        from . import dante
        ip = stream["src_ip"]
        old_ip, old_port = stream["mcast"], stream["port"] or 5004
        if stream["external"]:
            return False, "this sender belongs to another NMOS node"
        if not self._known_dante_ip(ip):
            return False, "not a Dante flow this gateway controls"
        try:
            flow_id, flow_sdp = dante.find_flow(ip, old_ip)
            if flow_id is None:
                return False, f"flow {old_ip} not found on the device"
            channels = self._flow_channels(ip, flow_sdp, old_ip, old_port)
            if not channels:
                return False, "cannot tell which TX channels the flow carries"
            if len(channels) > dante.MAX_FLOW_CHANNELS:
                return False, "flows with more than 8 channels cannot be re-created"
            # While set, a SAP deletion of the old flow must not drop the stream.
            stream["moving"] = True
            if not dante.delete_tx_flow(ip, flow_id):
                stream.pop("moving", None)
                return False, "device did not confirm removing the old flow"
            ok, variant = dante.create_tx_flow(ip, channels, new_ip, new_port)
            if not ok:
                back, _ = dante.create_tx_flow(ip, channels, old_ip, old_port)
                stream.pop("moving", None)
                return False, ("device rejected the new flow; old flow "
                               + ("restored" if back else "could NOT be restored"))
        except (OSError, ValueError) as e:
            stream.pop("moving", None)
            return False, str(e)

        # Carry the stream over to the new address so the NMOS sender keeps its
        # id. The session line is neutralised; the device's SAP announcement of
        # the new flow replaces the SDP in place a moment later.
        sdp = stream["sdp"].replace(old_ip, new_ip)
        sdp = re.sub(r"(?m)^m=audio \d+ ", f"m=audio {new_port} ", sdp)
        sdp = re.sub(r"(?m)^o=.*$", f"o=- 0 0 IN IP4 {ip}", sdp)
        with self.lock:
            self.streams.pop(stream["hash"], None)
            names, chans = self.config["flow_names"], self.config["flow_channels"]
            old_key, new_key = self._flow_key(old_ip, old_port), self._flow_key(new_ip, new_port)
            if old_key in names:
                names[new_key] = names.pop(old_key)
            notes = self.config["annotations"]
            if "sender:" + old_key in notes:         # IS-13 notes move with the flow
                notes["sender:" + new_key] = notes.pop("sender:" + old_key)
            chans.pop(f"{ip}|{old_ip}:{old_port}", None)
            chans[f"{ip}|{new_ip}:{new_port}"] = list(channels)
            self.config.save()
            stream.update(hash=sdp_hash(sdp), sdp=sdp, mcast=new_ip, port=new_port,
                          last_seen=time.time(), stale=False, activated_at=time.time())
            self.streams[stream["hash"]] = stream
            self.suppressed.discard((new_ip, new_port))
            self._moved_away[(old_ip, old_port)] = time.time() + 90
            stream.pop("moving", None)
        self._reregister_labels(stream)
        self._log(f"IS-05: {stream['name'] or 'flow'} moved {old_ip}:{old_port} -> "
                  f"{new_ip}:{new_port} (flow re-created on {ip}, {variant}, "
                  f"channels {channels})")
        return True, "ok"

    # -- which TX channels of the device a flow carries --------------------

    def sender_channels(self, stream):
        """The TX channels of its Dante device a flow carries, one per channel
        of the stream — None when they are not known or the flow is not one
        this gateway can re-create."""
        if (stream.get("external") or stream.get("stale")
                or not self._known_dante_ip(stream.get("src_ip"))):
            return None
        text = self._stream_channels(stream)
        if not text.startswith("tx"):
            return None
        return [int(c) for c in text[2:].split(",")]

    def set_sender_channels(self, ref, channels):
        """Give a Dante TX flow other TX channels of its device. `ref` is the
        stream's hash or its NMOS sender id. Dante has no 'edit flow' we know
        of: the flow is deleted and created again at the same address — audio
        stops for a moment, the NMOS sender (id, label) stays.
        -> (ok, message), or None for a stream that does not exist."""
        from . import dante
        with self.lock:
            stream = self.streams.get(ref) or next(
                (s for s in self.streams.values() if ref and s.get("sender_id") == ref), None)
        if stream is None:
            return None
        current = self.sender_channels(stream)
        if current is None:
            return False, ("the channels of this sender cannot be changed: it is not "
                           "a flow on a Dante device this gateway controls")
        try:
            channels = [int(c) for c in channels]
        except (TypeError, ValueError):
            return False, "give one TX channel number per channel of the stream"
        if len(channels) != len(current):
            return False, (f"the stream has {len(current)} channels — give "
                           f"{len(current)} TX channels")
        if len(set(channels)) != len(channels):
            twice = next(c for c in channels if channels.count(c) > 1)
            return False, f"TX channel {twice} is used twice"
        ip, mcast, port = stream["src_ip"], stream["mcast"], stream["port"] or 5004
        with self.receivers.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        top = dev.tx_channels if dev is not None and dev.tx_channels else 64
        if min(channels) < 1 or max(channels) > top:
            return False, f"{dev.name if dev else ip} has TX channels 1 to {top}"
        if channels == current:
            return True, "unchanged"
        with self._flow_lock:
            try:
                flow_id, _ = dante.find_flow(ip, mcast)
                if flow_id is None:
                    return False, f"flow {mcast} not found on the device"
                # While set, a SAP deletion of the old flow must not drop the stream.
                stream["moving"] = True
                if not dante.delete_tx_flow(ip, flow_id):
                    return False, "device did not confirm removing the old flow"
                ok, variant = dante.create_tx_flow(ip, channels, mcast, port)
                if not ok:
                    back, _ = dante.create_tx_flow(ip, current, mcast, port)
                    return False, ("device rejected the flow with the new channels; "
                                   "old flow " + ("restored" if back
                                                  else "could NOT be restored"))
            except (OSError, ValueError) as e:
                return False, str(e)
            finally:
                stream.pop("moving", None)
        # The device announces the new flow a moment later and its SDP then
        # replaces this one in place; until then the channels set here count.
        sdp = self._dante_tx_sdp(ip, mcast, port, len(channels))
        did = self._stream_device_id(stream)
        now = time.time()
        with self.lock:
            self.streams.pop(stream["hash"], None)
            self.config["flow_channels"][f"{ip}|{mcast}:{port}"] = list(channels)
            keys = self.config["sender_keys"]
            old_key = f"{did}/tx" + ",".join(map(str, current))
            new_key = f"{did}/tx" + ",".join(map(str, channels))
            first = keys.pop(old_key, old_key)
            if first != new_key:
                keys[new_key] = first
            self.config.save()
            stream.update(hash=sdp_hash(sdp), sdp=sdp, last_seen=now, stale=False,
                          activated_at=now, channels_set=(list(channels), now + 90))
            self.streams[stream["hash"]] = stream
        self._reregister_labels(stream)
        self._log(f"{stream['name'] or 'flow'} {mcast}:{port}: TX channels {current} -> "
                  f"{channels} (flow re-created on {ip}, {variant})")
        return True, "ok"

    def _dante_tx_sdp(self, device_ip, multicast, port, channels):
        return (
            f"v=0\r\no=- 1 1 IN IP4 {device_ip}\r\n"
            f"s=Dante TX {multicast}\r\n"
            f"c=IN IP4 {multicast}/64\r\n"          # /64 = multicast TTL 64
            f"t=0 0\r\nm=audio {port} RTP/AVP 96\r\n"
            f"a=rtpmap:96 L24/48000/{channels}\r\n"
            f"a=source-filter: incl IN IP4 {multicast} {device_ip}\r\n"
            f"a=ptime:1\r\n")

    def _on_receiver_status(self, nmos_id):
        """A receiver's connection changed — update its IS-04 subscription
        (sender_id / active) in the registry so controllers see the link."""
        rx = self.receivers.get(nmos_id)
        if not rx or not self._registrar() or rx.dante_device_ip in self._offline:
            return
        if not (self._node_registered
                and self._post("receiver", self._build_receiver(rx))):
            self._receivers_synced = False   # maintenance loop posts it again

    def _aes67_block(self, ip):
        """Why no sender/receiver may be created on this device: it is known
        and not in AES67 mode, so it can neither send nor receive an AES67
        flow. Empty when it is fine — or when the device is not in the scan
        and cannot be judged."""
        with self.receivers.lock:
            dev = next((d for d in self.receivers.devices if d.ip == ip), None)
        if dev is not None and not dev.aes67_enabled:
            return (f"{dev.name or ip} is not in AES67 mode — senders and "
                    f"receivers need AES67")
        return ""

    def add_receiver(self, label, dante_device_ip, dante_base_channel, channels=2):
        blocked = self._aes67_block(dante_device_ip)
        if blocked:
            raise ValueError(blocked)
        # Same device, same channels -> same receiver id, whenever and wherever
        # it is made (a controller's connection to it survives making it again).
        mac = self._device_mac(dante_device_ip)
        rid = mac_receiver_id(mac, dante_base_channel, channels) if mac else None
        rx = self.receivers.add(label, dante_device_ip, dante_base_channel, channels,
                                nmos_id=rid)
        if self._node_registered:
            self._sync_receivers()
        if self.on_receivers_changed:
            self.on_receivers_changed()
        return rx

    def rename_receiver(self, nmos_id, label):
        """Rename an NMOS receiver: persisted, sent to the registry, and the
        BCP-008 monitor of the receiver follows."""
        was = self.receivers.get(nmos_id)
        if was is not None and was.lawo and (label or "").strip():
            from . import ember                 # the name is the label on the device
            at = was.lawo
            try:
                self.lawo.rename_receiver(at["host"], at["port"], at["interface"],
                                          at["stream"], label.strip())
                self.lawo._invoke_func(at["host"], at["port"], "saveRouting", [])
            except (OSError, ember.EmberError) as e:
                self._log(f"Lawo {at['host']}: receiver not renamed on the device — {e}")
                return False
        if was is not None and was.cymatic:
            # the device has no name for a group of channels: kept here
            entry = self._cymatic_entry(was)
            if entry is None:
                return False
            with self.lock:
                names = entry.setdefault("rx_labels", {})
                if (label or "").strip():
                    names[str(was.cymatic["first"])] = label.strip()
                else:
                    names.pop(str(was.cymatic["first"]), None)
                self.config.save()
            self._scan_cymatic()
            return True
        rx = self.receivers.rename(nmos_id, label)
        if not rx:
            return False
        self._on_receiver_status(nmos_id)        # re-post the receiver resource
        for member in rx.members:                # their group is named like it
            self._on_receiver_status(member)
        monitor = getattr(self, "is12", None)
        if monitor is not None:
            monitor.receiver_renamed(nmos_id, rx.label)
        return True

    def add_virtual_device(self, label, members, channels=None):
        """A virtual device: one NMOS device with one receiver that connects
        several receivers on real Dante devices together. ValueError when the
        name or the members do not fit."""
        rx = self.receivers.add_virtual(label, members, channels)
        if self._node_registered:
            self._sync_receivers()
        if self.on_receivers_changed:
            self.on_receivers_changed()
        return rx

    def set_receiver_channels(self, nmos_id, stream_channels):
        """Which stream channel each Dante channel of a receiver takes; a
        running connection is made again with it. ValueError for a bad map."""
        rx = self.receivers.set_stream_channels(nmos_id, stream_channels)
        if not rx:
            return False
        self._on_receiver_status(nmos_id)
        self._sync_receiver_caps()            # a virtual device it belongs to
        return True

    def remove_receiver(self, nmos_id):
        was = self.receivers.get(nmos_id)
        if was is not None and was.cymatic:
            return False                        # the device's channels: nothing to remove
        if was is not None and was.lawo:        # it lives on the device: remove it there
            at = was.lawo
            ok, msg = self.lawo.delete_receiver(at["host"], at["port"], at["interface"],
                                                at["stream"])
            self._log(f"Lawo {at['host']}: receiver {was.label} "
                      + ("removed" if ok else f"not removed on the device — {msg}"))
            if not ok:
                return False
        rx = self.receivers.remove(nmos_id)
        if not rx:
            return False
        self._forget_receiver(nmos_id)
        if self._node_registered and self._registrar():
            self._sync_receivers()
        if self.on_receivers_changed:
            self.on_receivers_changed()
        return True

    def _forget_receiver(self, nmos_id):
        """Take a receiver that is gone out of the registry, notes included."""
        if self.config["annotations"].pop("receiver:" + nmos_id, None) is not None:
            self.config.save()                # its IS-13 notes go with it
        deleted = False
        if self._node_registered and self._registrar():
            try:
                r = requests.delete(f"{self._registrar()}/resource/receivers/{nmos_id}",
                                    timeout=2)
                deleted = r.status_code in (200, 204, 404)
            except requests.RequestException:
                pass
        if not deleted:
            self._orphans_cleaned = False    # next heartbeat removes the leftover

    def _find_existing_sender(self, sdp):
        key = build_match_key(parse_sdp(sdp))
        if not key:
            return None
        now = time.time()
        if now - self._query_cache_ts > QUERY_CACHE_TTL:
            self._query_cache = self._fetch_sender_keys()
            self._query_cache_ts = now
        return self._query_cache.get(key)

    def _fetch_sender_keys(self):
        query = self._registrar().replace("registration", "query")
        senders, until = [], None
        while True:
            url = f"{query}/senders?paging.limit=100&paging.order=update"
            if until:
                url += f"&paging.until={until}"
            r = requests.get(url, timeout=2)
            if r.status_code != 200:
                break
            batch = r.json()
            if not batch:
                break
            senders.extend(batch)
            link = r.headers.get("Link", "")
            if 'rel="next"' not in link:
                break
            nxt = link.split(";")[0].strip("<> ")
            if "paging.until=" not in nxt:
                break
            until = nxt.split("paging.until=")[1].split("&")[0]

        keys = {}
        own = {s["id"] for s in self._senders.values()}
        for s in senders:
            if s.get("id") in own or not s.get("manifest_href"):
                continue
            try:
                r = requests.get(s["manifest_href"], timeout=2)
                if r.status_code != 200:
                    continue
                key = build_match_key(parse_sdp(r.text))
                if key:
                    keys[key] = s
            except requests.RequestException:
                continue
        return keys

    # -- maintenance -------------------------------------------------------

    def _maintenance_loop(self):
        while self.running:
            if self.config["auto_registrar"]:
                self._auto_discover()
            if self._registrar():
                self._heartbeat()
                self._retry_pending()
                if self._node_registered and not self._receivers_synced:
                    self._sync_receivers()
                self._recheck_registry()
                self._recheck_external()
            self._expire_streams()
            for _ in range(HB_INTERVAL * 2):
                if not self.running:
                    return
                time.sleep(0.5)

    def _recheck_registry(self):
        """Periodically check whether SAP streams we registered ourselves have
        meanwhile appeared natively in the registry (device gained NMOS). If so,
        step back: unregister our duplicate and defer to the real sender.
        Only for SAP streams, see _defers_to_registry."""
        interval = int(self.config["registry_recheck_interval"])
        if interval <= 0:
            return
        now = time.time()
        if now - self._last_recheck < interval:
            return
        self._last_recheck = now
        with self.lock:
            owned = [s for s in self.streams.values()
                     if s["registered"] and not s["external"]
                     and self._defers_to_registry(s)]
        if not owned:
            return
        self._query_cache_ts = 0  # force a fresh registry read
        for stream in owned:
            try:
                existing = self._find_existing_sender(stream["sdp"])
            except requests.RequestException:
                return
            if existing and existing["id"] != stream["sender_id"]:
                self._log(f"Stream now native in registry: "
                          f"{stream['name'] or stream['mcast']} -> deferring to "
                          f"{existing['id'][:8]}…, removing our duplicate")
                self._unregister_stream(stream)
                with self.lock:
                    stream["external"] = True
                    stream["sender_id"] = existing["id"]
                    stream["source_id"] = None
                    stream["flow_id"] = None

    def _recheck_external(self):
        """The other direction of _recheck_registry: a stream we left to a
        native / foreign sender ("external"). If that sender has vanished from
        the registry — its node restarted, or another gateway that had
        registered it went away — nobody represents the stream any more, so we
        register it ourselves again instead of staying 'external' forever."""
        now = time.time()
        if now - self._last_external_check < EXTERNAL_RECHECK_INTERVAL:
            return
        self._last_external_check = now
        with self.lock:
            external = [s for s in self.streams.values()
                        if s["external"] and s.get("sender_id")]
        if not external:
            return
        query = self._registrar().replace("registration", "query")
        for stream in external:
            if not self._defers_to_registry(stream):
                self._take_over(stream)     # not SAP: never left to another node
                continue
            try:
                r = requests.get(f"{query}/senders/{stream['sender_id']}", timeout=2)
            except requests.RequestException:
                return                      # registry trouble: try again later
            if r.status_code != 404:
                continue
            self._log(f"Sender {stream['sender_id'][:8]}… for "
                      f"{stream['name'] or stream['mcast']} left the registry "
                      f"— registering the stream ourselves")
            with self.lock:
                stream.update(external=False, registered=False, sender_id=None,
                              source_id=None, flow_id=None)
            self._query_cache_ts = 0        # the cached registry view is stale
            self._try_register(stream)

    def _search_domains(self):
        """The domains a registry is looked up in: the one set in Settings,
        else the DNS search domains of this host. Read again every 30 s."""
        configured = self.config["dns_sd_domain"].strip().rstrip(".")
        was, at, domains = self._domains
        if was == configured and time.time() - at < 30:
            return list(domains)
        if configured:
            domains = [configured]
        else:
            try:
                from .discovery import system_search_domains
                domains = system_search_domains()
            except ImportError:
                domains = []
        self._domains = (configured, time.time(), domains)
        return list(domains)

    def _auto_discover(self):
        """Find the registry via unicast DNS-SD when none is reachable."""
        if self.config["registrar"]:
            return  # manual override active
        if self.discovered_registrar and self.registry_ok:
            return
        now = time.time()
        if now - self._last_discovery < 30:
            return
        self._last_discovery = now
        try:
            from .discovery import discover_registries
        except ImportError:
            self._log("DNS-SD discovery needs the dnspython package")
            return
        try:
            candidates = discover_registries(self.config["dns_sd_domain"])
        except Exception as e:
            self._log(f"DNS-SD discovery failed: {e}")
            return
        if not candidates:
            return
        best = candidates[0]
        if best["url"] != self.discovered_registrar:
            self._log(f"DNS-SD discovered registry in {best['domain']}: "
                      f"{best['name']} -> {best['url']}")
            self.discovered_registrar = best["url"]
            self.discovered_domain = best["domain"]
            self._node_registered = False
            self._orphans_cleaned = False
            self._query_cache_ts = 0

    def _heartbeat(self):
        try:
            r = requests.post(f"{self._registrar()}/health/nodes/{self.config['node_id']}",
                              timeout=2)
            if r.status_code == 200:
                if not self.registry_ok:
                    self._log("Registry connection OK")
                self.registry_ok = True
                self.registry_error = ""
                # The node can outlive a restart of the gateway (the registry
                # keeps it while heartbeats continue). Registration used to
                # happen only as a side effect of registering one of our own
                # senders — with none, node / devices / receivers were never
                # posted again and every receiver update was dropped.
                if not self._node_registered:
                    self._reregister_all()
                if not self._orphans_cleaned:
                    self._cleanup_orphans()
                    self._orphans_cleaned = True
            elif r.status_code == 404:
                self._log("Registry lost our node, re-registering")
                self._node_registered = False
                self.registry_ok = self._reregister_all()
            else:
                self.registry_ok = False
                self.registry_error = f"HTTP {r.status_code}"
        except requests.RequestException as e:
            if self.registry_ok or not self.registry_error:
                self._log(f"Registry unreachable ({e.__class__.__name__})")
            self.registry_ok = False
            self.registry_error = "unreachable"

    def _reregister_all(self):
        with self._reg_lock:
            if not self._ensure_node_registered():
                return False
            with self.lock:
                resources = (list(self._sources.values()), list(self._flows.values()),
                             list(self._senders.values()))
            for rtype, items in zip(("source", "flow", "sender"), resources):
                for item in items:
                    self._post(rtype, item)
            self._sync_receivers()
            return True

    def _cleanup_orphans(self):
        """Delete registry resources of our device left over from a previous run.

        The node ID persists across restarts and we keep heartbeating, so the
        registry never garbage-collects resources we no longer know about.
        """
        base = self._registrar()
        query = base.replace("registration", "query")
        with self._reg_lock:
            with self.lock:
                known = {"senders": set(self._senders), "flows": set(self._flows),
                         "sources": set(self._sources),
                         "receivers": {rid for rid, rx in self.receivers.receivers.items()
                                       if rx.dante_device_ip not in self._offline}}
            wanted = {self.config["device_id"]} | set(self._devices) | set(self._device_members())
            try:
                r = requests.get(f"{query}/devices?node_id={self.config['node_id']}", timeout=2)
                if r.status_code != 200:
                    return
                ours = [d.get("id") for d in r.json()
                        if d.get("node_id") == self.config["node_id"] and d.get("id")]
                for device_id in ours:
                    for rtype, known_ids in known.items():
                        r = requests.get(f"{query}/{rtype}?device_id={device_id}", timeout=2)
                        if r.status_code != 200:
                            continue
                        for item in r.json():
                            rid = item.get("id")
                            if rid and rid not in known_ids \
                                    and item.get("device_id") == device_id:
                                requests.delete(f"{base}/resource/{rtype}/{rid}", timeout=2)
                                self._log(f"Removed orphaned {rtype[:-1]} {rid[:8]}… from registry")
                    # a device nothing belongs to any more — e.g. the single
                    # "Dante RX" device of versions before 1.17
                    if device_id not in wanted:
                        requests.delete(f"{base}/resource/devices/{device_id}", timeout=2)
                        self._log(f"Removed orphaned device {device_id[:8]}… from registry")
            except requests.RequestException:
                return

    def _retry_pending(self):
        with self.lock:
            pending = [s for s in self.streams.values() if not s["registered"]]
        for s in pending:
            self._try_register(s)

    def _expire_streams(self):
        timeout = self.config["stream_timeout"]
        now = time.time()
        with self.lock:
            # "dante" streams are refreshed on every device scan; one whose
            # device stopped answering goes stale and is dropped the same way.
            sap_streams = [s for s in self.streams.values()
                           if s["origin"] in ("sap", "dante")]
        for s in sap_streams:
            age = now - s["last_seen"]
            if age > timeout * 5:
                self._log(f"Stream expired: {s['name'] or s['mcast']}")
                self.remove_stream(s["hash"])
            elif age > timeout:
                s["stale"] = True

    # -- NMOS resource builders ---------------------------------------------

    # -- IS-13 annotations ---------------------------------------------------

    def _sender_notes_key(self, stream):
        """A sender's notes are kept per multicast:port like its name: sender
        ids are new after every registration, the address is what stays."""
        return "sender:" + self._flow_key(stream.get("mcast"), stream.get("port"))

    def _annotate(self, key, resource):
        """Put the label, description and tags set over IS-13 (annotation.py)
        or in the UI on an IS-04 resource. A sender or a receiver also carries
        the tags of its device; a tag of its own with the same name wins."""
        notes = self.config["annotations"].get(key) or {}
        if notes.get("label"):
            resource["label"] = notes["label"]
        if notes.get("description"):
            resource["description"] = notes["description"]
        inherited = self.device_tags(resource.get("device_id"))
        if inherited or notes.get("tags"):
            resource["tags"] = {**resource.get("tags", {}), **inherited,
                                **(notes.get("tags") or {})}
        return resource

    def set_notes(self, kind, rid, body):
        """The UI's editor: description and tags of a device, a sender or a
        receiver, stored where IS-13 stores them. -> (ok, message)."""
        from . import annotation
        try:
            annotation.set_notes(self, kind, rid, body)
        except annotation.AnnotationError as e:
            return False, str(e)
        return True, "ok"

    def device_tags(self, device_id):
        """The tags of an NMOS device, as its senders and receivers inherit them."""
        if not device_id:
            return {}
        return dict((self.config["annotations"].get("device:" + device_id) or {})
                    .get("tags") or {})

    def _republish_members(self, device_id):
        """The senders and receivers of a device again — they carry its tags."""
        own = self.config["device_id"]
        with self.lock:
            streams = [s for s in self.streams.values()
                       if s.get("registered") and not s.get("external")
                       and (s.get("device_id") or own) == device_id]
            receivers = [rx.nmos_id for rx in self.receivers.receivers.values()
                         if self._receiver_device_id(rx) == device_id]
        for stream in streams:
            self._reregister_labels(stream)
        for rid in receivers:
            self._on_receiver_status(rid)

    def republish(self, kind, rid, context=None):
        """After an IS-13 change: the IS-04 resource gets a new version and
        goes to the registry, so every controller sees it."""
        if kind == "self":
            self._node = self._build_node()
            if self._node_registered:
                self._post("node", self._node)
        elif kind == "devices" and rid == self.config["device_id"]:
            fresh = self._build_device()
            with self.lock:
                self._device.update({k: fresh[k] for k in
                                     ("label", "description", "tags", "version")})
            if self._node_registered:
                self._post("device", self._device)
            self._republish_members(rid)
        elif kind == "devices":
            self._sync_devices()
            self._republish_members(rid)
        elif kind == "senders":
            self._reregister_labels(context)
        elif kind == "receivers":
            self._on_receiver_status(rid)

    def _build_node(self):
        ip = self._ip()
        port = self.config["http_port"]
        resource = {
            "id": self.config["node_id"],
            "version": now_ts(),
            "label": "Legacy2NMOS",
            "description": "SAP-to-NMOS senders + NMOS-to-Dante receivers",
            "tags": self._asset_tags("Gemini2350", "Legacy2NMOS", self.config["node_id"]),
            # the base of the Node's APIs, as every other node gives it: a
            # controller appends "x-nmos/node/<version>/" itself
            "href": f"http://{ip}:{port}/",
            "hostname": socket.gethostname().split(".")[0] or "legacy2nmos",
            "api": {
                "versions": ["v1.3"],
                "endpoints": [{"host": ip, "port": port, "protocol": "http"}],
            },
            "caps": {},
            # IS-13: the Annotation API is advertised as a service of the Node
            "services": [{
                "href": f"http://{ip}:{port}/x-nmos/annotation/v1.0/",
                "type": "urn:x-nmos:service:annotation/v1.0",
            }],
            "clocks": [{"name": "clk0", "ref_type": "internal"}],
            "interfaces": [{
                "name": "eth0",
                "chassis_id": self._mac(),
                "port_id": self._mac(),
            }],
        }
        return self._annotate("node", resource)

    def _build_device(self):
        ip = self._ip()
        port = self.config["http_port"]
        resource = {
            "id": self.config["device_id"],
            "version": now_ts(),
            "label": "SAP Senders",
            "description": "SAP discovered streams",
            "tags": self._asset_tags("Gemini2350", "Legacy2NMOS", self.config["node_id"],
                                     "Gateway"),
            "type": "urn:x-nmos:device:generic",
            "node_id": self.config["node_id"],
            "senders": [],
            "receivers": [],
            "controls": [{
                "href": f"http://{ip}:{port}/x-nmos/connection/v1.1/",
                "type": "urn:x-nmos:control:sr-ctrl/v1.1",
            }, {
                "href": f"ws://{ip}:{self.config['ncp_port']}/x-nmos/ncp/v1.0/"
                        f"{self.config['device_id']}",
                "type": "urn:x-nmos:control:ncp/v1.0",
            }],
        }
        return self._annotate("device:" + self.config["device_id"], resource)

    # The widest AES67 stream a Dante device was seen to take (8ch.pcapng).
    MAX_STREAM_CHANNELS = 8

    def _receiver_caps(self, rx):
        """What a stream must be for this receiver to play it (BCP-004-01).

        - channel count: at least the lowest stream channel the receiver
          takes, so that the stream feeds it something — a two-channel
          receiver plays a mono stream on its first channel, a loudspeaker on
          stream channel 2 needs a stream with two channels;
        - sample rate: the one the Dante device runs at (48 kHz while the
          device has not reported one);
        - sample depth: what the two media types carry.

        A virtual device needs what all its members need. The packet time is
        left out: which ones a device takes is not verified."""
        if rx.foreign:
            # an Rx stream takes what its SDP says (an 8-channel stream was
            # taken on two outputs); the device runs at 48 kHz
            return {"media_types": ["audio/L24", "audio/L16"],
                    "constraint_sets": [{
                        "urn:x-nmos:cap:format:channel_count": {"minimum": 1, "maximum": 64},
                        "urn:x-nmos:cap:format:sample_rate": {
                            "enum": [{"numerator": 48000, "denominator": 1}]},
                        "urn:x-nmos:cap:format:sample_depth": {"enum": [16, 24]}}]}
        members = self.receivers._members_of(rx) if rx.members else [rx]
        need = max([min([c for c in m.sources() if c] or [1]) for m in members] or [1])
        rates = []
        with self.receivers.lock:
            for m in members:
                dev = self.receivers._device_of(m)
                rate = (dev.sample_rate if dev is not None else 0) or 48000
                if rate not in rates:
                    rates.append(rate)
        return {
            "media_types": ["audio/L24", "audio/L16"],
            "constraint_sets": [{
                "urn:x-nmos:cap:format:channel_count": {
                    "minimum": need, "maximum": max(self.MAX_STREAM_CHANNELS, need)},
                "urn:x-nmos:cap:format:sample_rate": {
                    "enum": [{"numerator": r, "denominator": 1}
                             for r in sorted(rates or [48000])]},
                "urn:x-nmos:cap:format:sample_depth": {"enum": [16, 24]},
            }],
        }

    def _sync_receiver_caps(self):
        """Register a receiver again when what it can take has changed — its
        device reported another sample rate, or a member of a virtual device
        got other stream channels."""
        for rx in list(self.receivers.receivers.values()):
            caps = self._receiver_caps(rx)
            if self._caps_sent.get(rx.nmos_id) not in (None, caps):
                self._on_receiver_status(rx.nmos_id)
            self._caps_sent.setdefault(rx.nmos_id, caps)

    def _group_hint(self, rx):
        """BCP-002-01: the receivers a virtual device connects together are one
        natural group, named like the virtual device — across devices, hence
        the scope "node". The role is the receiver's name (":" is reserved)."""
        virtual = self.receivers.virtual_of(rx.nmos_id)
        if virtual is None:
            return {}
        clean = lambda text: (text or "").replace(":", "-").strip()     # noqa: E731
        members = self.receivers._members_of(virtual)
        role = clean(rx.label)
        if [clean(m.label) for m in members].count(role) > 1:           # roles are unique
            role += " %d" % (1 + [m.nmos_id for m in members].index(rx.nmos_id))
        return {GROUPHINT_TAG: [f"{clean(virtual.label)}:{role}:node"]}

    def _build_receiver(self, rx):
        resource = {
            "id": rx.nmos_id,
            "version": now_ts(),
            "label": rx.label,
            "description": (f"{rx.channels}ch -> " + ", ".join(
                                m.label for m in self.receivers._members_of(rx))
                            if rx.members else
                            f"{rx.lawo['host']} {rx.lawo['interface']}/{rx.lawo['stream']}"
                            + (" -> " + ", ".join(rx.lawo["outputs"])
                               if rx.lawo.get("outputs") else "")
                            if rx.lawo else
                            f"{rx.cymatic['host']} output channels "
                            f"{rx.cymatic['first'] + 1}-{rx.cymatic['first'] + rx.channels}"
                            if rx.cymatic else
                            f"{rx.channels}ch -> {rx.dante_device_ip} "
                            f"ch{rx.dante_base_channel}"),
            "tags": self._group_hint(rx),
            "device_id": self._receiver_device_id(rx),
            "transport": "urn:x-nmos:transport:rtp.mcast",
            "format": "urn:x-nmos:format:audio",
            "caps": self._receiver_caps(rx),
            "subscription": self.receivers.subscription(rx.nmos_id),
            "interface_bindings": ["eth0"],
        }
        self._caps_sent[rx.nmos_id] = resource["caps"]
        return self._annotate("receiver:" + rx.nmos_id, resource)

    def _device_scan_loop(self):
        idle = max(10, int(self.config["device_scan_interval"]))
        active = min(idle, 10)  # poll faster while a receiver is patched
        while self.running:
            self.receivers.refresh_devices()
            try:
                self._update_presence()
                self._sync_dante_flows()
                self._sync_devices()        # device names may have changed
                self._sync_receiver_caps()  # sample rates may have changed
                self._apply_dante_defaults()
            except Exception as e:  # noqa: BLE001 - never kill the scan loop
                self._log(f"Dante defaults failed: {e}")
            any_active = any(s["summary"]["active"]
                             for s in self.receivers.state.values())
            interval = active if any_active else idle
            scan_end = time.time()
            deadline = scan_end + interval
            while self.running and time.time() < deadline:
                if not self._rescan.wait(0.5):
                    continue
                if self._changed:
                    # A device reported a change (see _on_conmon): ask just
                    # that device again, right away — a full scan of every
                    # device takes seconds and is not needed for this.
                    time.sleep(0.6)        # let the notification burst settle
                    self._rescan.clear()
                    changed, self._changed = self._changed, set()
                    try:
                        for ip in changed:
                            self.refresh_dante_device(ip)
                        self._sync_devices()
                        self._apply_dante_defaults()
                    except Exception as e:  # noqa: BLE001 - never kill the scan loop
                        self._log(f"Dante device refresh failed: {e}")
                elif time.time() - scan_end >= 5:
                    # A rescan was asked for without a device (Rescan button,
                    # a new device announced itself): never back to back.
                    self._rescan.clear()
                    break
                else:
                    time.sleep(0.25)       # asked for, not due yet

    def _other_devices_loop(self):
        """Read the Lawo and the Cymatic devices again and again — on their
        own, whether or not Dante is on."""
        idle = max(10, int(self.config["device_scan_interval"]))
        while self.running:
            try:
                if self.config["lawo_enabled"]:
                    self._scan_lawo()
                if self.config["cymatic_enabled"]:
                    self._scan_cymatic()
            except Exception as e:  # noqa: BLE001 - never kill the scan loop
                self._log(f"Reading the Lawo / Cymatic devices failed: {e}")
            with self.receivers.lock:
                busy = any(self.receivers.state[rid]["summary"]["active"]
                           for rid, rx in self.receivers.receivers.items() if rx.foreign)
            deadline = time.time() + (min(idle, 10) if busy else idle)
            while self.running and time.time() < deadline:
                time.sleep(0.5)

    def _announce_listen_loop(self):
        """Cross-subnet discovery: listen where Dante devices expect a Domain
        Manager (UDP 8000). With a DNS record
        default._dante-ddm-d._udp.<domain> SRV 0 0 8000 <this host>
        every device using that DNS domain announces itself here by unicast.
        We only note the sender and never answer."""
        from . import dante
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", dante.DDM_PORT))
            sock.settimeout(1.0)
        except OSError as e:
            self._log(f"Dante DNS discovery unavailable (UDP {dante.DDM_PORT}): {e}")
            return
        self._log(f"Dante DNS discovery: listening on UDP {dante.DDM_PORT} for "
                  f"devices that look for a Domain Manager")
        strangers = set()
        while self.running:
            try:
                data, (src, _) = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if dante.note_announcement(src, data):
                self._log(f"Dante device {src} announced itself (DNS discovery)")
                self._rescan.set()
            elif src not in dante.ANNOUNCED and (src, data[:2]) not in strangers:
                # something else arrives where devices announce themselves:
                # say so once per sender, it may be a device we do not read
                strangers.add((src, data[:2]))
                self._log(f"UDP {dante.DDM_PORT}: {len(data)} bytes from {src} are not a "
                          f"Dante announcement (start {data[:8].hex()})")
        sock.close()

    def refresh_dante_device(self, ip):
        """Per-device refresh: ask the device again and take over its flows."""
        if not self.receivers.refresh_device(ip):
            return False
        self._update_presence(ip)
        self._sync_dante_flows(ip)
        return True

    def _sync_dante_flows(self, only_ip=None):
        """Make the NMOS senders follow the TX flows the Dante devices report
        themselves (no SAP needed, works across subnets): new flows become
        streams, flows that are gone from the device are removed."""
        with self.lock:
            devices = [d for d in self.receivers.devices
                       if d.reachable and d.flows is not None
                       and (only_ip is None or d.ip == only_ip)]
        # a device seen for the first time waits for its MAC (see _identity_settled)
        devices = [d for d in devices if self._identity_settled(d.ip)]
        # Remember which devices have a flow, whoever made it: after a restart
        # they are asked without waiting for their announcement.
        with self.lock:
            remembered = set(self.config["flow_devices"])
            now = (remembered - {d.ip for d in devices if not d.flows}) \
                | {d.ip for d in devices if d.flows}
            if now != remembered:
                self.config["flow_devices"] = sorted(now)
                self.config.save()
        for d in devices:
            keys = set()
            for sdp in d.flows.values():
                parsed = parse_sdp(sdp)
                keys.add((parsed.get("ip"), parsed.get("port")))
                self._ingest(sdp, origin="dante")
            with self.lock:
                # Only streams untouched since the device was asked: one created
                # or moved after that snapshot is simply not in it yet.
                gone = [s for s in self.streams.values()
                        if s["origin"] in ("dante", "dante-tx") and s["src_ip"] == d.ip
                        and (s["mcast"], s["port"]) not in keys
                        and s["last_seen"] < d.flows_at]
            for s in gone:
                self._log(f"Flow {s['name'] or s['mcast']} is gone from {d.name} "
                          f"— removing its sender")
                self.remove_stream(s["hash"])

    def _apply_dante_defaults(self):
        """Create the default 2-channel receiver / TX flow for AES67 devices
        that do not have one yet (once per device, see dante_defaults.plan)."""
        self._apply_default_latency()
        self._apply_ptpv1_policy()
        if not (self.config["auto_rx"] or self.config["auto_tx"]
                or self.config["auto_aes67"] or self._auto_aes67_reboot):
            return
        from . import dante, dante_defaults
        with self.lock:
            devices = list(self.receivers.devices)
            receiver_ips = {r.dante_device_ip for r in self.receivers.receivers.values()}
            sender_ips = {s["src_ip"] for s in self.streams.values()}
        self._finish_auto_aes67(devices)
        # no default receiver / flow before the device's identity is settled
        devices = [d for d in devices if self._identity_settled(d.ip)]
        actions = dante_defaults.plan(
            devices, receiver_ips, sender_ips,
            set(self.config["auto_done_rx"]), set(self.config["auto_done_tx"]),
            self.config["auto_rx"], self.config["auto_tx"],
            self.config["auto_aes67"], self._auto_aes67_tried)
        changed = False
        for action in actions:
            kind, key = action[0], action[1]
            if kind == "aes67":
                d = action[2]
                self._auto_aes67_tried.add(key)       # one attempt per run
                ok, msg = self.set_device_aes67(d.ip, True, refresh=False)
                if ok:
                    self._auto_aes67_reboot[d.ip] = time.time()
                    # AES67 was off: whatever default was made there before is
                    # gone with it (a device that was reset) — make them again
                    self._forget_defaults(key)
                    self._log(f"AES67 switched on automatically for {d.name} ({d.ip}) "
                              f"— it is rebooted once it confirms the setting")
                else:
                    self._log(f"Automatic AES67 for {d.name} ({d.ip}) failed: {msg}")
                continue
            if kind == "rx":
                _, _, d, n = action
                label = f"{d.name} RX 1-{n}" if n > 1 else f"{d.name} RX 1"
                self.add_receiver(label, d.ip, 1, n)
                self._log(f"Default receiver created for {d.name} ({d.ip})")
            elif kind == "tx":
                _, _, d, channels, mcast = action
                if key in self._auto_tx_failed:
                    continue
                # SAP may not have told us yet: ask the device itself whether
                # it already sends a multicast flow before adding another one.
                # SAP may be off or late: what counts is what the device reports.
                flows = d.flows if d.flows is not None else dante.list_flows(d.ip)
                if flows is None:
                    continue                # device cannot be asked right now
                if not flows:
                    ok, msg = self.create_tx_flow(d.ip, channels, mcast,
                                                  dante_defaults.DEFAULT_PORT)
                    if not ok:
                        self._auto_tx_failed.add(key)     # retry after a restart
                        self._log(f"Default TX flow for {d.name} ({d.ip}) failed: {msg}")
                        continue
                    self._log(f"Default TX flow created for {d.name}: {mcast}")
            done = "auto_done_tx" if kind in ("tx", "done_tx") else "auto_done_rx"
            if key not in self.config[done]:
                self.config[done].append(key)
                changed = True
        if changed:
            self.config.save()

    def _forget_defaults(self, key):
        """Treat a device as new for the defaults: receiver, TX flow and
        latency are made again when it next qualifies."""
        with self.lock:
            had = (key in self.config["auto_done_rx"] or key in self.config["auto_done_tx"]
                   or key in self.config["auto_done_latency"])
            for done in ("auto_done_rx", "auto_done_tx"):
                self.config[done] = [k for k in self.config[done] if k != key]
            self.config["auto_done_latency"].pop(key, None)
            self._auto_tx_failed.discard(key)
            if had:
                self.config.save()

    def _apply_default_latency(self):
        """Write the default AES67 receive latency from the settings to every
        AES67 device that has not had it yet (see dante_defaults.plan_latency)."""
        try:
            default_us = int(self.config["default_aes67_latency_us"] or 0)
        except (TypeError, ValueError):
            default_us = 0
        if default_us <= 0:
            return
        from . import dante_defaults
        with self.lock:
            devices = list(self.receivers.devices)
        done = self.config["auto_done_latency"]
        changed = False
        for action in dante_defaults.plan_latency(devices, default_us, done):
            kind, key = action[0], action[1]
            if kind == "done_latency":
                done[key] = default_us
                changed = True
                continue
            if (key, default_us) in self._auto_latency_tried:
                continue
            d = action[2]
            if kind == "latency_range":
                self._auto_latency_tried.add((key, default_us))     # say it once
                self._log(f"Default AES67 latency {default_us / 1000:g} ms not set on "
                          f"{d.name} ({d.ip}): the device takes "
                          f"{d.aes67_latency_min_us / 1000:g} to "
                          f"{d.aes67_latency_max_us / 1000:g} ms")
                continue
            ok, msg = self.set_device_latency(d.ip, default_us)
            if ok:
                done[key] = default_us
                changed = True
                self._log(f"Default AES67 latency set on {d.name} ({d.ip})")
            else:
                self._auto_latency_tried.add((key, default_us))     # retry after a restart
                self._log(f"Default AES67 latency for {d.name} ({d.ip}) failed: {msg}")
        if changed:
            self.config.save()

    def _apply_ptpv1_policy(self):
        """When the global 'disable PTPv1' setting is on, switch PTPv1 off once
        (per device per gateway run) on every reachable device whose PTPv2 is
        on — whether it is in AES67 mode or not; PTPv2 then carries the clock.
        A device that does not report its PTPv2 state is left alone."""
        if not self.config["disable_ptpv1"]:
            return
        from . import dante_defaults
        with self.lock:
            devices = list(self.receivers.devices)
        for d in devices:
            if not d.reachable or d.clock_ptpv2 in ("", "off") or d.clock_ptpv1 == "off":
                continue
            key = dante_defaults.device_key(d)
            if key in self._ptpv1_disabled:
                continue
            self._ptpv1_disabled.add(key)
            ok, msg = self.set_device_ptpv1(d.ip, False)
            self._log(f"Global PTPv1-off applied to {d.name} ({d.ip}): {msg}")

    AUTO_AES67_CONFIRM = 90         # s to wait for the device to confirm the setting

    def _finish_auto_aes67(self, devices):
        """Second half of the automatic AES67 switch: the mode only takes
        effect after a reboot, and the device is rebooted when it reports the
        setting as stored ("reboot required") — not blindly."""
        by_ip = {d.ip: d for d in devices}
        for ip, since in list(self._auto_aes67_reboot.items()):
            d = by_ip.get(ip)
            if d is not None and d.aes67_reboot:
                del self._auto_aes67_reboot[ip]
                ok, msg = self.reboot_device(ip)
                self._log(f"{d.name} ({ip}) confirmed AES67 — "
                          + ("rebooting it to apply" if ok else f"reboot failed: {msg}"))
            elif d is not None and d.aes67_enabled:
                del self._auto_aes67_reboot[ip]           # already running
            elif time.time() - since > self.AUTO_AES67_CONFIRM:
                del self._auto_aes67_reboot[ip]
                self._log(f"Dante device {ip} did not confirm the AES67 setting — "
                          f"not rebooted. Use Enable AES67 / Reboot on its card")

    def _dante_notify_loop(self):
        """Listen for Dante conmon notifications (224.0.0.231:8702). Devices
        multicast one whenever their configuration changes — e.g. someone edits
        a flow, subscription or name in Dante Controller — so we rescan right
        away. The group also carries status answers and metering, which are
        told apart by message type."""
        from . import dante
        group, port = "224.0.0.231", 8702
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except (AttributeError, OSError):
                pass
            sock.bind(("0.0.0.0", port))
            if self.config["interface_ip"]:
                ifaces = [self.config["interface_ip"]]
            else:
                ifaces = [i["ip"] for i in list_interfaces()
                          if not i["ip"].startswith("127.")] or [None]
            joined = 0
            for ip in ifaces:
                iface = socket.inet_aton(ip) if ip else struct.pack("=I", socket.INADDR_ANY)
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                    socket.inet_aton(group) + iface)
                    joined += 1
                except OSError:
                    pass
            sock.settimeout(1.0)
        except OSError as e:
            self._log(f"Dante change notifications unavailable: {e}")
            return
        if not joined:
            self._log("Dante change notifications unavailable: could not join "
                      f"{group}")
            sock.close()
            return
        self._log(f"Listening for Dante change notifications on {group}:{port}")

        while self.running:
            try:
                data, (src, _) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self._on_conmon(src, data)
        sock.close()

    def _dante_heartbeat_loop(self):
        """Listen to the heartbeats Dante devices multicast every second
        (224.0.0.233:8708) for their late packet counts — what Dante Controller
        shows as "late packets", here the BCP-008 late packet counters. Only
        listens; the group is link-local, devices in another subnet deliver the
        same heartbeats over the unicast subscription (status.StatusChannel)."""
        from . import dante
        group, port = dante.HEARTBEAT_GROUP, dante.HEARTBEAT_PORT
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except (AttributeError, OSError):
                pass
            sock.bind(("0.0.0.0", port))
            if self.config["interface_ip"]:
                ifaces = [self.config["interface_ip"]]
            else:
                ifaces = [i["ip"] for i in list_interfaces()
                          if not i["ip"].startswith("127.")] or [None]
            joined = 0
            for ip in ifaces:
                iface = socket.inet_aton(ip) if ip else struct.pack("=I", socket.INADDR_ANY)
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                    socket.inet_aton(group) + iface)
                    joined += 1
                except OSError:
                    pass
            sock.settimeout(1.0)
        except OSError as e:
            self._log(f"Dante late packet counters unavailable: {e}")
            return
        if not joined:
            self._log(f"Dante late packet counters unavailable: could not join {group}")
            sock.close()
            return
        self._log(f"Listening for Dante heartbeats (late packets) on {group}:{port}")
        while self.running:
            try:
                data, (src, _) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            dante.note_heartbeat(src, data)
        sock.close()

    def _on_conmon(self, src, data):
        """One Dante status message — from the multicast group or, for any
        subnet, from the unicast status subscription (status.StatusChannel)."""
        from . import dante
        i = data.find(b"Audinate")
        if i < 0:
            return
        # The device's MAC is in every status message. A device that was held
        # back for it (see _identity_settled) is taken up right away.
        dante.note_device_mac(src, data)
        if src in self._held and dante.device_mac(src):
            self._held.discard(src)
            self._changed.add(src)
            self._rescan.set()
        # AES67 state messages: mostly answers to the probe every scan
        # sends, so they only count as a change when the state differs
        # from what we last saw (otherwise scan -> probe -> answer ->
        # scan would loop).
        previous = dante.AES67_STATE.get(src)
        if dante.note_conmon(src, data):
            if dante.AES67_STATE.get(src) != previous:
                self._changed.add(src)
                self._rescan.set()
            return
        # Clock status: goes straight to the device cards and the BCP-008
        # monitors, no rescan needed.
        if dante.note_clock(src, data) or dante.note_model(src, data):
            self.receivers.update_clock()
            return
        if dante.note_avio_level(src, data):      # shown by the next /api/state
            return
        # Configuration changes are announced as message types 0x0100..
        # 0x01fd (seen on AVIO and Neutrik: 0102/0105 = RX subscription,
        # 0104/010c/010d = TX flow). Everything else is status traffic —
        # model/AES67 answers to whichever controller asked, metering
        # (0x01fe) — and says nothing about a change.
        msg_type = int.from_bytes(data[i + 10:i + 12], "big")
        if not 0x0100 <= msg_type <= 0x01FD:
            return
        if src not in self._changed:
            self._log(f"Dante device {src} reported a change "
                      f"(0x{msg_type:04x}) — asking it again")
        self._changed.add(src)
        self._rescan.set()

    def _build_source(self, sid, stream):
        parsed = parse_sdp(stream["sdp"])
        ch = parsed.get("ch", 2)
        return {
            "id": sid,
            "version": now_ts(),
            "label": stream["name"] or f"SAP Source {sid[:8]}",
            "description": "SAP discovered source",
            "tags": {},
            "device_id": self._stream_device_id(stream),
            "format": "urn:x-nmos:format:audio",
            "clock_name": "clk0",
            "channels": [{"label": f"Ch{i + 1}"} for i in range(ch)],
            "parents": [],
            "caps": {},
        }

    def _build_flow(self, fid, sid, stream):
        parsed = parse_sdp(stream["sdp"])
        bit = parsed.get("bit", 24)
        return {
            "id": fid,
            "version": now_ts(),
            "label": stream["name"] or f"SAP Flow {fid[:8]}",
            "description": "SAP flow",
            "tags": {},
            "device_id": self._stream_device_id(stream),
            "source_id": sid,
            "format": "urn:x-nmos:format:audio",
            "media_type": f"audio/L{bit}",
            "bit_depth": bit,
            "sample_rate": {"numerator": parsed.get("rate", 48000), "denominator": 1},
            "parents": [],
        }

    def _build_sender(self, seid, fid, stream):
        ip = self._ip()
        port = self.config["http_port"]
        resource = {
            "id": seid,
            "version": now_ts(),
            "label": stream["name"] or f"SAP Sender {seid[:8]}",
            "description": "SAP sender",
            "tags": {},
            "device_id": self._stream_device_id(stream),
            "flow_id": fid,
            "transport": "urn:x-nmos:transport:rtp.mcast",
            "manifest_href": f"http://{ip}:{port}/x-manifest/senders/{seid}/manifest",
            "interface_bindings": ["eth0"],
            "subscription": {"active": True, "receiver_id": None},
        }
        return self._annotate(self._sender_notes_key(stream), resource)
