"""IS-12 (NMOS Control Protocol) server with BCP-008 status monitors.

One NcReceiverMonitor (BCP-008-01) per configured Dante receiver, fed from the
IS-05 activation results and the device's own status; one NcSenderMonitor
(BCP-008-02) per sender the gateway registers. Device model:

    oid 1  root NcBlock
    oid 2  NcDeviceManager
    oid 3  NcClassManager (stub)
    oid 10+  one monitor per receiver / sender

Implementation notes (verified against nmos-js / the AMWA mock in earlier work):
- NcMethodStatus is HTTP-style (OK=200).
- NcBlock.members is 2p1; NcObject 1p6 userLabel, 1p7 touchpoints.
- Receiver monitor domains 4p1/4p4/4p7/4p11 (+ messages, + transition
  counters 4p3/4p6/4p9/4p13); ResetCountersAndMessages is 4m3.
- GetLatePacketCounters (4m2) reports what the Dante device counts for the
  receiver's RX flow, one NcCounter per network interface. The device's count
  only goes up, so a reset remembers it and the method reports the difference.
  GetLostPacketCounters (4m1) is empty: Dante devices report no lost packets.
- Late packets also show in the statuses: while the device's count for the
  receiver's RX flow grows, connectionStatus is PartiallyHealthy and its
  message says how many arrived late (the message is a property, so clients
  see the number move without asking again). LATE_HOLD seconds after the last
  late packet it counts as over; the reporting delay then applies as usual.
- Status messages (BCP-008 "status messages"): a status that returns to
  Healthy from PartiallyHealthy / Unhealthy keeps what was wrong as
  "Previously: <message>"; a reset sets every message to null, and it stays
  null until that status changes again. No message is null, never "".
- Domain properties are notified BEFORE overallStatus (3p1) so clients that
  compare full state never lag a transition behind.
- NcSenderMonitor is classId [1,2,2,2] with the same property layout; only
  the meaning of two domains differs (4p4 transmissionStatus, 4p11
  essenceStatus) and it has one Get method less: 4m1
  GetTransmissionErrorCounters, 4m2 ResetCountersAndMessages.
"""

import asyncio
import json
import threading
import time
import uuid

# --- class ids ---------------------------------------------------------------
CID_BLOCK = [1, 1]
CID_DEVICE_MANAGER = [1, 3, 1]
CID_CLASS_MANAGER = [1, 3, 2]
CID_RECEIVER_MONITOR = [1, 2, 2, 1]
CID_SENDER_MONITOR = [1, 2, 2, 2]

# --- message types -----------------------------------------------------------
MT_COMMAND = 0
MT_COMMAND_RESPONSE = 1
MT_NOTIFICATION = 2
MT_SUBSCRIPTION = 3
MT_SUBSCRIPTION_RESPONSE = 4
MT_ERROR = 5

OK = 200

# --- BCP-008 status enums ----------------------------------------------------
INACTIVE, HEALTHY, PARTIALLY_HEALTHY, UNHEALTHY = 0, 1, 2, 3
LINK_ALL_UP, LINK_SOME_DOWN, LINK_ALL_DOWN = 1, 2, 3
SYNC_NOT_USED = 0
DEFAULT_REPORTING_DELAY = 3      # s, BCP-008-01
MAX_REPORTING_DELAY = 60
LATE_HOLD = 5                    # s late packets count as "now" after the last one
LATE_POLL = 1                    # s between looks at the late packet counts

DOMAIN_PROPS = {
    # domain: (status, message, counter)
    "link": ((4, 1), (4, 2), (4, 3)),
    "connection": ((4, 4), (4, 5), (4, 6)),
    "sync": ((4, 7), (4, 8), (4, 9)),
    "stream": ((4, 11), (4, 12), (4, 13)),
}


def _sync_status(rx_state):
    """synchronizationStatus from the device's Dante clock status (what Dante
    Controller shows as the Sync light). A device that does not report one is
    'not used' — grey, not a fault."""
    clock = rx_state.get("clock") or {}
    role = clock.get("role") or ""
    return {
        "locked": (HEALTHY, "PTP locked" + (f" ({role})" if role else "")),
        "leader": (HEALTHY, "PTP leader — this device is the clock"),
        "syncing": (PARTIALLY_HEALTHY, "PTP synchronising, not locked yet"),
        "unlocked": (UNHEALTHY, "PTP not locked — no clock to follow"
                     + (f" ({role})" if role else "")),
    }.get(clock.get("sync"), (SYNC_NOT_USED, "no PTP status from the device"))


def _sync_source(rx_state):
    """synchronizationSourceId: the grandmaster the device is locked to,
    'internal' when it is the clock itself, else null."""
    if not rx_state["summary"]["active"]:
        return None
    clock = rx_state.get("clock") or {}
    if clock.get("sync") == "leader":
        return "internal"
    if clock.get("sync") in ("locked", "syncing"):
        return clock.get("gm") or None
    return None


def _monitor_status(rx_state):
    """Derive the four BCP-008 domain statuses from the IS-05/Dante state."""
    active = rx_state["summary"]["active"]
    ack = rx_state["last_ack"]

    if not active:
        return {
            "link": (LINK_ALL_UP, ""),
            "connection": (INACTIVE, ""),
            "sync": (SYNC_NOT_USED, ""),
            "stream": (INACTIVE, ""),
        }

    # connectionStatus: whether our IS-05 patch reached the Dante device.
    if ack is None:
        connection = (HEALTHY, "commands sent")
    elif ack:
        connection = (HEALTHY, "Dante device acknowledged all commands")
    else:
        connection = (UNHEALTHY, "Dante device did not acknowledge commands")

    # streamStatus comes from the Dante subscription status polled per RX channel,
    # and only matters while the receiver is active (an inactive receiver already
    # returned all-Inactive/grey above). An active receiver that is subscribed but
    # gets no audio is a real fault → red; receiving is green; no subscription /
    # no status is grey. How the Dante codes map onto that: dante_devices.stream_health.
    health = rx_state.get("stream_health", "unknown")
    stream = {
        "connected": (HEALTHY, "RTP flow receiving audio"),
        "warning": (PARTIALLY_HEALTHY, "Dante subscription warning"),
        "no_audio": (UNHEALTHY, "Dante RTP flow monitor reports no audio — "
                                "no RTP packets are arriving at the device"),
        # connected to a stream that lacks the channel this receiver takes
        # (a mono stream on the second speaker of a pair): nothing can play
        "no_channel": (UNHEALTHY, "the stream has %s channel(s) and none of them "
                                  "is one this receiver takes — nothing is subscribed"
                       % (rx_state["summary"].get("channels") or "too few")),
        "none": (INACTIVE, "no RTP flow on the Dante receiver"),
        # No status code from the device (not polled yet / channel not reported)
        # is "no status" — grey, not an amber warning.
        "unknown": (INACTIVE, "RTP flow status unknown (no code from device)"),
    }.get(health, (INACTIVE, ""))

    return {
        "link": (LINK_ALL_UP, ""),
        "connection": connection,
        "sync": _sync_status(rx_state),
        "stream": stream,
    }


def _sender_status(state):
    """The four BCP-008-02 domain statuses of a sender, in the slots of
    DOMAIN_PROPS: "connection" holds transmissionStatus (4p4), "stream" holds
    essenceStatus (4p11)."""
    if not state["summary"]["active"]:
        return {"link": (LINK_ALL_UP, ""), "connection": (INACTIVE, ""),
                "sync": (SYNC_NOT_USED, ""), "stream": (INACTIVE, "")}
    # transmissionStatus: is the flow there? For a Dante flow the device says
    # so at every scan; for a SAP stream it is the announcement that counts.
    problem = state.get("problem") or ""
    transmission = (UNHEALTHY, problem) if problem else (HEALTHY, "")
    return {
        "link": (LINK_ALL_UP, ""),
        "connection": transmission,
        "sync": _sync_status(state),
        # essenceStatus: nothing tells us about a faulty input signal — silence
        # is valid audio — so the essence counts as healthy while it is sent.
        "stream": (HEALTHY, ""),
    }


def _overall(domains):
    conn = domains["connection"][0]
    # Receiver not active at all -> grey.
    if conn == INACTIVE:
        return INACTIVE, ""
    # Our IS-05 commands didn't reach the device -> that's the real fault.
    if conn == UNHEALTHY:
        return UNHEALTHY, domains["connection"][1]
    # Connection is fine: the RTP stream status is the meaningful signal. If we
    # have no flow status (grey/Inactive), the receiver reads grey rather than
    # inheriting green from the healthy connection domain.
    stream_status, _ = domains["stream"]
    if stream_status == INACTIVE:
        return INACTIVE, ""
    # A device without PTP lock mutes, so the clock counts like the stream
    # (SYNC_NOT_USED is 0 and never wins).
    # Late packets leave the connection PartiallyHealthy.
    worst = max(conn, stream_status, domains["sync"][0],
                {LINK_ALL_UP: HEALTHY, LINK_SOME_DOWN: PARTIALLY_HEALTHY,
                 LINK_ALL_DOWN: UNHEALTHY}[domains["link"][0]])
    msg = "" if worst == HEALTHY else \
        next((m for s, m in domains.values() if s not in (INACTIVE, HEALTHY,
                                                          SYNC_NOT_USED) and m), "")
    return worst, msg


class Monitor:
    """Property state of one NcReceiverMonitor or NcSenderMonitor."""

    def __init__(self, oid, nmos_id, label, kind="receiver"):
        self.oid = oid
        self.nmos_id = nmos_id
        self.label = label
        self.kind = kind           # "receiver" (BCP-008-01) or "sender" (BCP-008-02)
        self.class_id = CID_SENDER_MONITOR if kind == "sender" else CID_RECEIVER_MONITOR
        self._status = _sender_status if kind == "sender" else _monitor_status
        self.props = {
            (1, 1): self.class_id, (1, 2): oid, (1, 3): True,
            (1, 4): 1, (1, 5): f"monitor-{oid}", (1, 6): f"Monitor {label}",
            (1, 7): [{"contextNamespace": "x-nmos",
                      "resource": {"resourceType": kind, "id": nmos_id}}],
            (1, 8): None,
            (2, 1): True,                      # NcWorker.enabled
            (3, 1): INACTIVE, (3, 2): None,    # overallStatus / message
            (3, 3): DEFAULT_REPORTING_DELAY,   # statusReportingDelay (s)
            (4, 10): None,                     # synchronizationSourceId
            (4, 14): True,                     # autoResetCountersAndMessages
        }
        self._activation = 0       # last_activation of the connection we report on
        self._settle_until = 0     # end of the reporting delay after an activation
        self._better_since = {}    # domain -> (healthier value, since when)
        self.next_check = None     # when update() has to run again by itself
        # late packets: a function giving the device's count per receive path
        # and which paths are this receiver's (ReceiverManager.
        # late_packet_paths), and what every path stood at when last reset
        self.late_source = None
        self._late_base = {}
        # ... and for the statuses: every path's count when last looked at,
        # until when late packets count as going on, how many came in that
        # stretch and on which interfaces
        self._late_seen = {}
        self._late_until = 0
        self._late_count = 0
        self._late_where = []
        # status messages, per domain and for "overall": the message of the
        # last non-healthy state, the "Previously: ..." kept after a recovery,
        # and whether a reset silenced the message until the status changes
        self._problem = {}
        self._previously = {}
        self._quiet = set()
        for status_id, msg_id, counter_id in DOMAIN_PROPS.values():
            self.props[status_id] = INACTIVE
            self.props[msg_id] = None
            self.props[counter_id] = 0
        self.props[DOMAIN_PROPS["link"][0]] = LINK_ALL_UP
        self.props[DOMAIN_PROPS["sync"][0]] = SYNC_NOT_USED

    def update(self, rx_state, now=None):
        """Recompute statuses; returns notifications (domains first, overall last).

        Follows BCP-008-01 "Receiver status reporting delay":
        - a new activation puts the statuses that have an Inactive option
          straight to Healthy, and non-Healthy states are only reported once
          statusReportingDelay has passed — a fresh connection is not red while
          the device is still locking on to the stream;
        - after that, a less healthy state is reported at once, a healthier one
          only when it has held for statusReportingDelay;
        - deactivation goes to Inactive at once.
        Sets next_check when a pending transition needs another look."""
        now = time.time() if now is None else now
        delay = self.props[(3, 3)]
        active = rx_state["summary"]["active"]
        changes = []
        if not active:
            self._activation, self._settle_until, self._better_since = 0, 0, {}
        elif rx_state.get("last_activation", 0) != self._activation:
            self._activation = rx_state.get("last_activation", 0)
            # counted from the activation itself: a monitor that first looks at
            # a connection made a minute ago has nothing left to wait for
            self._settle_until = self._activation + delay
            self._better_since = {}
            if self.props[(4, 14)]:
                # the messages published right after belong to the new
                # connection, so nothing is silenced here
                changes += self.reset_counters(quiet=False)
            self._late_until = self._late_count = 0
        settling = active and now < self._settle_until
        next_check = self._settle_until if settling else None

        statuses = self._status(rx_state)
        self._watch_late_packets(now)
        if settling:
            self._late_until = 0     # late packets while the device locks on
        if active and now < self._late_until:
            if statuses["connection"][0] == HEALTHY:
                where = " and ".join(self._late_where)
                statuses["connection"] = (
                    PARTIALLY_HEALTHY,
                    f"{self._late_count} late packet{'s' if self._late_count != 1 else ''}"
                    f" on the {where} interface — the audio is disturbed")
            next_check = self._late_until if next_check is None \
                else min(next_check, self._late_until)

        reported = {}
        for domain, (value, msg) in statuses.items():
            status_id, msg_id, counter_id = DOMAIN_PROPS[domain]
            old = self.props[status_id]
            if settling:
                # connection / stream offer Inactive: Healthy right away. Link
                # and sync: only their non-Healthy states are held back.
                if value > HEALTHY or (domain in ("connection", "stream")
                                       and value != HEALTHY):
                    value, msg = HEALTHY, ""
            elif active and old and value and value < old:
                # healthier than what is reported: only once it has held
                target, since = self._better_since.get(domain, (None, now))
                if target != value:
                    since = now
                    self._better_since[domain] = (value, since)
                if now - since < delay:
                    due = since + delay
                    next_check = due if next_check is None else min(next_check, due)
                    value, msg = old, self.props[msg_id]
                else:
                    self._better_since.pop(domain, None)
            else:
                self._better_since.pop(domain, None)
            if value != old:
                self.props[status_id] = value
                changes.append((status_id, value))
                # counted: a transition to a less healthy state, not one from
                # or to Inactive / NotUsed
                if old and value > old:
                    self.props[counter_id] += 1
                    changes.append((counter_id, self.props[counter_id]))
            reported[domain] = (value, msg)
            msg = self._message(domain, old, value, msg)
            if msg != self.props[msg_id]:
                self.props[msg_id] = msg
                changes.append((msg_id, msg))
        self.next_check = next_check
        source = _sync_source(rx_state)
        if source != self.props[(4, 10)]:
            self.props[(4, 10)] = source
            changes.append(((4, 10), source))
        value, msg = _overall(reported)
        msg = self._message("overall", self.props[(3, 1)], value, msg)
        if msg != self.props[(3, 2)]:
            self.props[(3, 2)] = msg
            changes.append(((3, 2), msg))
        if value != self.props[(3, 1)]:
            self.props[(3, 1)] = value
            changes.append(((3, 1), value))   # overall status LAST
        return changes

    def _message(self, key, old, value, msg):
        """The status message to publish for a domain (or "overall") that was
        at `old`, is at `value` and would say `msg` by itself:
        - back to Healthy from PartiallyHealthy / Unhealthy: what was wrong
          stays as "Previously: ..." (BCP-008 recommends it) until the next
          reset or the next problem;
        - after a reset: null, until the status changes."""
        if value != old:
            self._quiet.discard(key)
            if value == HEALTHY and old > HEALTHY and self._problem.get(key):
                self._previously[key] = "Previously: " + self._problem[key]
            elif value != HEALTHY:
                self._previously.pop(key, None)
            if value <= HEALTHY:
                self._problem.pop(key, None)
        if value > HEALTHY and msg:
            self._problem[key] = msg
        if key in self._quiet:
            return None
        if value == HEALTHY and key in self._previously:
            return self._previously[key]
        return msg or None

    def _watch_late_packets(self, now):
        """Did the device count more late packets on this receiver's paths
        since the last look? Then they count as going on for LATE_HOLD."""
        paths, groups = self._late_paths()
        if not paths:
            return
        grown, where = 0, []
        for name, _, indexes in groups:
            more = sum(max(0, paths[i] - self._late_seen[i])
                       for i in indexes if i in self._late_seen)
            if more:
                grown += more
                where.append(name)
        self._late_seen = dict(paths)
        if grown:
            if now >= self._late_until:
                self._late_count, self._late_where = 0, []
            self._late_count += grown
            self._late_where = sorted(set(self._late_where) | set(where))
            self._late_until = now + LATE_HOLD

    def _late_paths(self):
        if self.late_source is None:
            return {}, []
        try:
            return self.late_source()
        except Exception:  # noqa: BLE001 — a counter must never break the monitor
            return {}, []

    def late_packet_counters(self):
        """GetLatePacketCounters: NcCounter list, counted from the last reset."""
        paths, groups = self._late_paths()
        out = []
        for name, description, indexes in groups:
            value = 0
            for index in indexes:
                if paths[index] < self._late_base.get(index, 0):
                    self._late_base[index] = 0      # the device started over
                value += paths[index] - self._late_base.get(index, 0)
            out.append({"name": name, "value": value, "description": description})
        return out

    def reset_counters(self, quiet=True):
        changes = []
        for _, msg_id, counter_id in DOMAIN_PROPS.values():
            if self.props[counter_id]:
                self.props[counter_id] = 0
                changes.append((counter_id, 0))
        # every status message goes to null (BCP-008: "resetting status message
        # properties is achieved by assigning a value of null"); a kept
        # "Previously: ..." is dropped. After ResetCountersAndMessages (quiet)
        # a message stays null until its status changes.
        for key, msg_id in [(d, ids[1]) for d, ids in DOMAIN_PROPS.items()] + [("overall", (3, 2))]:
            if self.props[msg_id] is not None:
                self.props[msg_id] = None
                changes.append((msg_id, None))
            if quiet:
                self._quiet.add(key)
            self._previously.pop(key, None)
            self._problem.pop(key, None)
        # The device cannot zero its late packet count: count from here on.
        # Every path of the device is remembered, not just this receiver's —
        # right after a take the gateway does not know the new RX flow yet.
        self._late_base = dict(self._late_paths()[0])
        return changes

    def descriptor(self):
        return {"role": self.props[(1, 5)], "oid": self.oid, "constantOid": True,
                "classId": self.class_id,
                "userLabel": self.props[(1, 6)], "owner": 1}


class Is12Server:
    """Minimal IS-12 server: root block, managers, receiver monitors."""

    def __init__(self, engine, config):
        self.engine = engine
        self.config = config
        self.port = config["ncp_port"]
        self.monitors = {}        # nmos_id -> Monitor
        self._next_oid = 10
        self._oids = {}             # nmos id -> oid, kept while the gateway runs
        self.lock = threading.RLock()
        self.loop = None
        self._clients = {}        # ws -> set(subscribed oids)
        self._scopes = {}         # ws -> NMOS device id it connected for (or None)
        self._stop = None
        self._thread = None
        self.sync_monitors(notify=False)
        self.sync_senders(notify=False)
        engine.on_receivers_changed = lambda: self.sync_monitors(notify=True)
        engine.receivers.add_status_listener(self.receiver_status_changed)
        engine.receivers.add_clock_listener(self.receiver_status_changed)
        engine.is12 = self

    # ------------------------------------------------------------ lifecycle

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True, name="is12")
        self._thread.start()
        threading.Thread(target=self._tick, daemon=True, name="is12-delay").start()

    def _tick(self):
        """Run the transitions the status reporting delay holds back: the end
        of the settling time after an activation, a recovery that has held."""
        ticks = 0
        while True:
            time.sleep(0.25)
            ticks += 1
            if ticks % 8 == 0:              # every 2 s
                try:
                    self.sync_senders()
                except Exception as e:  # noqa: BLE001 — never end the ticker
                    self.engine._log(f"IS-12 sender monitors failed: {e}")
            now = time.time()
            late = ticks % round(LATE_POLL / 0.25) == 0     # late packets: no event, look
            with self.lock:
                due = [nmos_id for nmos_id, mon in self.monitors.items()
                       if (mon.next_check is not None and now >= mon.next_check)
                       or (late and mon.kind == "receiver")]
            for nmos_id in due:
                self.receiver_status_changed(nmos_id)

    def _run(self):
        import websockets

        async def main():
            self._stop = asyncio.get_event_loop().create_future()
            async with websockets.serve(self._handler, "0.0.0.0", self.port):
                self.engine._log(f"IS-12 control on ws://0.0.0.0:{self.port}"
                                 f"/x-nmos/ncp/v1.0")
                await self._stop

        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(main())
        except OSError as e:
            self.engine._log(f"IS-12 server failed to start: {e}")

    def stop(self):
        if self.loop and self._stop:
            self.loop.call_soon_threadsafe(
                lambda: self._stop.done() or self._stop.set_result(None))

    # ------------------------------------------------------------ model sync

    def _oid_for(self, nmos_id):
        """The oid of a receiver's or sender's monitor. It stays the same when
        the monitor goes and comes back — a sender is dropped and registered
        again when its device misses a scan or its flow is set up anew — so a
        controller that subscribed to it keeps getting its status (the
        descriptors say constantOid)."""
        if nmos_id not in self._oids:
            self._oids[nmos_id] = self._next_oid
            self._next_oid += 1
        return self._oids[nmos_id]

    def sync_monitors(self, notify=True):
        with self.lock:
            current = self.engine.receivers.receivers
            added_or_removed = False
            for nmos_id, rx in current.items():
                if nmos_id not in self.monitors:
                    mon = self.monitors[nmos_id] = Monitor(self._oid_for(nmos_id), nmos_id,
                                                           rx.label)
                    mon.late_source = (lambda rid=nmos_id:
                                       self.engine.receivers.late_packet_paths(rid))
                    added_or_removed = True
            for nmos_id, mon in list(self.monitors.items()):
                if mon.kind == "receiver" and nmos_id not in current:
                    del self.monitors[nmos_id]
                    added_or_removed = True
        if added_or_removed and notify:
            self._notify_members()

    # -- senders ---------------------------------------------------------

    def _own_senders(self):
        """sender id -> stream, for every sender the gateway itself registers
        (not the ones another NMOS node already had)."""
        with self.engine.lock:
            return {s["sender_id"]: s for s in self.engine.streams.values()
                    if s.get("sender_id") and s.get("registered") and not s.get("external")}

    def _sender_state(self, stream):
        """What a sender monitor reports on, in the shape Monitor.update takes."""
        ip = stream.get("src_ip") or ""
        dev = next((d for d in self.engine.receivers.devices if d.ip == ip), None)
        problem = ""
        if stream.get("origin") in ("dante", "dante-tx"):
            if dev is None or not dev.reachable:
                problem = "the Dante device does not answer"
            elif stream.get("stale"):
                problem = "the Dante device no longer reports this flow"
        elif stream.get("stale"):
            problem = "the stream is no longer announced"
        return {
            "summary": {"active": True},
            # a new address is a new activation: the statuses settle again
            "last_activation": stream.get("activated_at") or 1,
            "problem": problem,
            "clock": ({"sync": dev.clock_sync, "role": dev.clock_role, "gm": dev.clock_gm}
                      if dev else {}),
        }

    def sync_senders(self, notify=True):
        """One sender monitor per sender; statuses and names follow the streams.
        Runs every couple of seconds from the ticker — senders come and go with
        the device scans, there is no single place that announces it."""
        senders = self._own_senders()
        changed, updates = False, []
        with self.lock:
            for sender_id, stream in senders.items():
                label = stream.get("name") or stream.get("mcast") or sender_id[:8]
                mon = self.monitors.get(sender_id)
                if mon is None:
                    mon = self.monitors[sender_id] = Monitor(self._oid_for(sender_id),
                                                             sender_id, label, kind="sender")
                    changed = True
                elif mon.label != label:
                    mon.label = label
                    mon.props[(1, 6)] = f"Monitor {label}"
                    updates.append((mon.oid, (1, 6), mon.props[(1, 6)]))
                    changed = True
                updates += [(mon.oid, prop_id, value)
                            for prop_id, value in mon.update(self._sender_state(stream))]
            for nmos_id, mon in list(self.monitors.items()):
                if mon.kind == "sender" and nmos_id not in senders:
                    del self.monitors[nmos_id]
                    changed = True
        if notify:
            for oid, prop_id, value in updates:
                self._notify(oid, prop_id, value)
            if changed:
                self._notify_members()

    def receiver_renamed(self, nmos_id, label):
        """The receiver got a new label: its monitor's userLabel follows."""
        with self.lock:
            mon = self.monitors.get(nmos_id)
            if not mon:
                return
            mon.label = label
            mon.props[(1, 6)] = f"Monitor {label}"
        self._notify(mon.oid, (1, 6), mon.props[(1, 6)])
        self._notify_members()

    def receiver_status_changed(self, nmos_id):
        with self.lock:
            mon = self.monitors.get(nmos_id)
            if not mon:
                return
            if mon.kind == "sender":
                stream = self._own_senders().get(nmos_id)
                state = self._sender_state(stream) if stream else None
            else:
                state = self.engine.receivers.state.get(nmos_id)
            if state is None:
                return
            changes = mon.update(state)
        for prop_id, value in changes:
            self._notify(mon.oid, prop_id, value)

    def _device_of(self, nmos_id):
        """NMOS device id a receiver or sender (and so its monitor) belongs to."""
        rx = self.engine.receivers.get(nmos_id)
        if rx:
            return self.engine._receiver_device_id(rx)
        stream = self._own_senders().get(nmos_id)
        return self.engine._stream_device_id(stream) if stream else None

    def _root_members(self, scope=None):
        """The root block's members. Every Dante device is its own NMOS device
        with its own IS-12 address (…/ncp/v1.0/<device id>); a client that
        connected there sees that device's monitors only. Without a device id
        in the address: all of them."""
        with self.lock:
            members = [
                {"role": "DeviceManager", "oid": 2, "constantOid": True,
                 "classId": CID_DEVICE_MANAGER, "userLabel": "Device Manager",
                 "owner": 1},
                {"role": "ClassManager", "oid": 3, "constantOid": True,
                 "classId": CID_CLASS_MANAGER, "userLabel": "Class Manager",
                 "owner": 1},
            ]
            members += [m.descriptor() for nmos_id, m in self.monitors.items()
                        if scope is None or self._device_of(nmos_id) == scope]
            return members

    def _device_model(self, scope):
        """Manufacturer, product and name for the device manager: those of the
        Dante device the address stands for, else the gateway's own."""
        manufacturer, product, name = "Gemini2350", "Legacy2NMOS", "Legacy2NMOS"
        if scope:
            for d in self.engine.receivers.devices:
                if self.engine._dante_device_id(d.ip) == scope:
                    manufacturer = d.manufacturer or manufacturer
                    product = d.product or d.model or product
                    name = d.name or name
                    break
        return manufacturer, product, name

    # ------------------------------------------------------------ properties

    def _get_property(self, oid, level, index, scope=None):
        key = (level, index)
        if oid == 1:
            root = {(1, 1): CID_BLOCK, (1, 2): 1, (1, 3): True, (1, 4): None,
                    (1, 5): "root", (1, 6): "Legacy2NMOS", (1, 7): None,
                    (1, 8): None, (2, 1): self._root_members(scope)}
            return root.get(key, KeyError)
        if oid == 2:
            manufacturer, product, name = self._device_model(scope)
            dm = {(1, 1): CID_DEVICE_MANAGER, (1, 2): 2, (1, 3): True,
                  (1, 4): 1, (1, 5): "DeviceManager",
                  (1, 6): "Device Manager", (1, 7): None, (1, 8): None,
                  (3, 1): "v1.0",
                  (3, 2): {"name": manufacturer},
                  (3, 3): {"name": product, "key": "legacy2nmos",
                           "revisionLevel": "1.0.0"},
                  (3, 4): (scope or self.config["node_id"])[:13],
                  (3, 5): None, (3, 6): name, (3, 7): None,
                  (3, 8): {"generic": 0, "detail": None}, (3, 9): 0}
            return dm.get(key, KeyError)
        if oid == 3:
            cm = {(1, 1): CID_CLASS_MANAGER, (1, 2): 3, (1, 3): True,
                  (1, 4): 1, (1, 5): "ClassManager",
                  (1, 6): "Class Manager", (1, 7): None, (1, 8): None}
            return cm.get(key, KeyError)
        with self.lock:
            for mon in self.monitors.values():
                if mon.oid == oid:
                    return mon.props.get(key, KeyError)
        return LookupError  # unknown oid (None is a value: a null property)

    # ------------------------------------------------------------ commands

    def _handle_command(self, cmd, scope=None):
        handle = cmd.get("handle")
        oid = cmd.get("oid")
        method = cmd.get("methodId") or {}
        args = cmd.get("arguments") or {}
        level, index = method.get("level"), method.get("index")

        def result(status, value=None, error=None):
            r = {"status": status}
            if value is not None or status == OK:
                r["value"] = value
            if error:
                r["errorMessage"] = error
            return {"handle": handle, "result": r}

        # NcObject 1m1 Get
        if (level, index) == (1, 1):
            pid = args.get("id") or {}
            value = self._get_property(oid, pid.get("level"), pid.get("index"), scope)
            if value is LookupError:
                return result(404, error="unknown oid")
            if value is KeyError:
                return result(502, error="property not implemented")
            return result(OK, value)

        # NcObject 1m2 Set — userLabel, statusReportingDelay and
        # autoResetCountersAndMessages are writable
        if (level, index) == (1, 2):
            pid = args.get("id") or {}
            key = (pid.get("level"), pid.get("index"))
            if key in ((3, 3), (4, 14)):
                value = args.get("value")
                if key == (3, 3) and not (isinstance(value, int) and not isinstance(value, bool)
                                          and 0 <= value <= MAX_REPORTING_DELAY):
                    return result(400, error=f"statusReportingDelay: 0..{MAX_REPORTING_DELAY} s")
                if key == (4, 14) and not isinstance(value, bool):
                    return result(400, error="autoResetCountersAndMessages: true or false")
                with self.lock:
                    mon = next((m for m in self.monitors.values() if m.oid == oid), None)
                    if mon:
                        mon.props[key] = value
                if not mon:
                    return result(404, error="unknown oid")
                self._notify(oid, key, value)
                return result(OK)
            if (pid.get("level"), pid.get("index")) == (1, 6):
                with self.lock:
                    for mon in self.monitors.values():
                        if mon.oid == oid:
                            mon.props[(1, 6)] = args.get("value")
                            break
                self._notify(oid, (1, 6), args.get("value"))
                return result(OK)
            return result(405, error="property is read-only")

        # NcBlock 2m1 GetMemberDescriptors
        if (level, index) == (2, 1) and oid == 1:
            return result(OK, self._root_members(scope))

        # Receiver monitor: 4m1 GetLostPacketCounters (Dante devices report
        # none), 4m2 GetLatePacketCounters, 4m3 ResetCountersAndMessages.
        # Sender monitor, one Get method less: 4m1
        # GetTransmissionErrorCounters (the gateway counts none), 4m2 reset.
        if level == 4 and index in (1, 2, 3):
            with self.lock:
                mon = next((m for m in self.monitors.values() if m.oid == oid),
                           None)
                if mon is None:
                    return result(404, error="unknown oid")
                if index == 1:
                    return result(OK, [])
                if mon.kind == "receiver" and index == 2:
                    return result(OK, mon.late_packet_counters())
                reset = 2 if mon.kind == "sender" else 3
                if index != reset:
                    return result(501, error="method not implemented")
                changes = mon.reset_counters()
            for prop_id, value in changes:
                self._notify(oid, prop_id, value)
            return result(OK)

        return result(501, error="method not implemented")

    # ------------------------------------------------------------ websocket

    async def _handler(self, ws):
        import websockets
        self._clients[ws] = set()
        scope = self._scope_of(ws)
        self._scopes[ws] = scope
        try:
            async for raw in ws:
                try:
                    msg = json.loads(raw)
                except ValueError:
                    await ws.send(json.dumps({
                        "protocolVersion": "1.0", "messageType": MT_ERROR,
                        "status": 400, "errorMessage": "invalid JSON"}))
                    continue
                mtype = msg.get("messageType")
                if mtype == MT_COMMAND:
                    responses = [self._handle_command(c, scope)
                                 for c in msg.get("commands", [])]
                    await ws.send(json.dumps({
                        "protocolVersion": "1.0",
                        "messageType": MT_COMMAND_RESPONSE,
                        "responses": responses}))
                elif mtype == MT_SUBSCRIPTION:
                    subs = set(msg.get("subscriptions", []))
                    self._clients[ws] = subs
                    await ws.send(json.dumps({
                        "protocolVersion": "1.0",
                        "messageType": MT_SUBSCRIPTION_RESPONSE,
                        "subscriptions": sorted(subs)}))
        except websockets.exceptions.ConnectionClosed:
            pass  # normal client disconnect
        finally:
            self._clients.pop(ws, None)
            self._scopes.pop(ws, None)

    @staticmethod
    def _scope_of(ws):
        """The NMOS device id at the end of the address a client connected to
        (ws://…/x-nmos/ncp/v1.0/<device id>), or None."""
        request = getattr(ws, "request", None)
        path = getattr(request, "path", None) or getattr(ws, "path", "") or ""
        last = path.split("?")[0].rstrip("/").rsplit("/", 1)[-1]
        try:
            return str(uuid.UUID(last))
        except ValueError:
            return None

    @staticmethod
    def _property_changed(oid, prop_id, value):
        return json.dumps({
            "protocolVersion": "1.0", "messageType": MT_NOTIFICATION,
            "notifications": [{
                "oid": oid,
                "eventId": {"level": 1, "index": 1},
                "eventData": {
                    "propertyId": {"level": prop_id[0], "index": prop_id[1]},
                    "changeType": 0,
                    "value": value,
                    "sequenceItemIndex": None,
                },
            }],
        })

    def _notify_members(self):
        """The root block's member list changed: tell every client the list as
        it sees it (see _root_members)."""
        if not self.loop:
            return

        def broadcast():
            for ws, subs in list(self._clients.items()):
                if 1 in subs:
                    members = self._root_members(self._scopes.get(ws))
                    asyncio.ensure_future(ws.send(self._property_changed(1, (2, 1), members)))

        self.loop.call_soon_threadsafe(broadcast)

    def _notify(self, oid, prop_id, value):
        """Send a PropertyChanged notification to subscribed clients."""
        if not self.loop:
            return
        payload = self._property_changed(oid, prop_id, value)

        def broadcast():
            for ws, subs in list(self._clients.items()):
                if oid in subs:
                    asyncio.ensure_future(ws.send(payload))

        self.loop.call_soon_threadsafe(broadcast)
