"""Default RX/TX planning and the 'foreign sender vanished' registry recheck."""
import time

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante_defaults, engine as engine_mod, ui_state
from legacy2nmos.config import Config
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.engine import Engine


def dev(ip, name="Dev", **kw):
    base = dict(name=name, ip=ip, aes67_enabled=True, rx_channels=2, tx_channels=2,
                mcast_prefix=69, reachable=True, host=name + "-aabbcc")
    base.update(kw)
    return DanteDevice(**base)


def test_plan_creates_rx_and_tx_once():
    d = dev("192.168.97.144", "AVIO")
    acts = dante_defaults.plan([d], set(), set(), set(), set())
    assert ("rx", "AVIO-aabbcc", d, 2) in acts
    assert ("tx", "AVIO-aabbcc", d, [1, 2], "239.69.97.144") in acts
    # already handled once -> nothing, even though receiver/flow are gone again
    assert dante_defaults.plan([d], set(), set(), {"AVIO-aabbcc"}, {"AVIO-aabbcc"}) == []


def test_plan_respects_what_exists_and_device_limits():
    d = dev("10.0.0.5", "X")
    # receiver / flow already there: only remember it
    assert dante_defaults.plan([d], {"10.0.0.5"}, {"10.0.0.5"}, set(), set()) == \
        [("done_rx", "X-aabbcc"), ("done_tx", "X-aabbcc")]
    # one-channel device, speaker without TX
    mono = dev("10.0.0.6", "Mono", rx_channels=1, tx_channels=0)
    assert dante_defaults.plan([mono], set(), set(), set(), set()) == \
        [("rx", "Mono-aabbcc", mono, 1)]
    # no AES67 / unreachable: nothing at all
    assert dante_defaults.plan([dev("10.0.0.7", aes67_enabled=False),
                                dev("10.0.0.8", reachable=False)],
                               set(), set(), set(), set()) == []
    # locked device: receiver yes (gateway side), TX flow not now — and not
    # marked done, so it is created once the device is unlocked
    locked = dev("10.0.0.9", "L", locked=True)
    assert dante_defaults.plan([locked], set(), set(), set(), set()) == \
        [("rx", "L-aabbcc", locked, 2)]
    # switches
    assert dante_defaults.plan([d], set(), set(), set(), set(),
                               auto_rx=False, auto_tx=False) == []
    # devices added by IP have no host name: keyed by IP
    manual = dev("10.0.0.10", "M", host="")
    assert dante_defaults.plan([manual], set(), set(), set(), set(), auto_tx=False) == \
        [("rx", "10.0.0.10", manual, 2)]


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    monkeypatch.setattr(e, "_registrar",
                        lambda: "http://reg.test/x-nmos/registration/v1.3")
    return e


class _Resp:
    text = ""

    def __init__(self, status):
        self.status_code = status


def _external_stream(e, sender_id="aaaaaaaa-0000"):
    stream = {"hash": "h1", "sdp": "v=0\r\n", "origin": "sap", "name": "Radio",
              "mcast": "239.1.1.1", "port": 5004, "src_ip": "10.0.0.1",
              "registered": True, "external": True, "sender_id": sender_id,
              "source_id": None, "flow_id": None}
    e.streams["h1"] = stream
    return stream


def test_vanished_external_sender_is_taken_over(engine, monkeypatch):
    stream = _external_stream(engine)
    asked, registered = [], []
    monkeypatch.setattr(engine_mod.requests, "get",
                        lambda url, timeout=0: asked.append(url) or _Resp(404))
    monkeypatch.setattr(engine, "_try_register", lambda s: registered.append(s["hash"]))
    engine._recheck_external()
    assert asked == ["http://reg.test/x-nmos/query/v1.3/senders/aaaaaaaa-0000"]
    assert registered == ["h1"]
    assert stream["external"] is False and stream["sender_id"] is None
    # rate limited: an immediate second pass does not query again
    engine._recheck_external()
    assert len(asked) == 1


def test_external_sender_still_present_is_left_alone(engine, monkeypatch):
    stream = _external_stream(engine)
    monkeypatch.setattr(engine_mod.requests, "get", lambda url, timeout=0: _Resp(200))
    monkeypatch.setattr(engine, "_try_register",
                        lambda s: pytest.fail("must not re-register"))
    engine._recheck_external()
    assert stream["external"] is True and stream["sender_id"] == "aaaaaaaa-0000"


def test_apply_defaults_creates_once_and_remembers(engine, monkeypatch):
    from legacy2nmos import dante
    d = dev("192.168.97.144", "AVIO", flows={})        # device reports: no flows
    engine.receivers.devices = [d]
    made_rx, made_tx = [], []
    monkeypatch.setattr(engine, "add_receiver",
                        lambda label, ip, base, n: made_rx.append((label, ip, base, n)))
    monkeypatch.setattr(engine, "create_tx_flow",
                        lambda ip, ch, mc, port: made_tx.append((ip, ch, mc, port)) or (True, "ok"))
    engine._apply_dante_defaults()
    assert made_rx == [("AVIO RX 1-2", "192.168.97.144", 1, 2)]
    assert made_tx == [("192.168.97.144", [1, 2], "239.69.97.144", 5004)]
    assert engine.config["auto_done_rx"] == ["AVIO-aabbcc"]
    assert engine.config["auto_done_tx"] == ["AVIO-aabbcc"]
    # persisted, and a later scan does nothing more
    assert Config.load()["auto_done_tx"] == ["AVIO-aabbcc"]
    engine._apply_dante_defaults()
    assert len(made_rx) == 1 and len(made_tx) == 1


def test_apply_defaults_skips_device_that_already_sends(engine, monkeypatch):
    from legacy2nmos import dante
    engine.receivers.devices = [dev("10.0.0.5", "X", flows={2: "v=0\r\n"})]
    engine.config["auto_rx"] = False
    monkeypatch.setattr(engine, "create_tx_flow",
                        lambda *a: pytest.fail("device already has a flow"))
    engine._apply_dante_defaults()
    assert engine.config["auto_done_tx"] == ["X-aabbcc"]
    # a device that cannot be asked about its flows gets none created blindly
    engine.receivers.devices = [dev("10.0.0.6", "Y", flows=None)]
    monkeypatch.setattr(dante, "list_flows", lambda ip, **k: None)
    engine._apply_dante_defaults()
    assert "Y-aabbcc" not in engine.config["auto_done_tx"]


def test_apply_defaults_failed_tx_is_not_marked_done(engine, monkeypatch):
    from legacy2nmos import dante
    engine.receivers.devices = [dev("10.0.0.5", "X", flows={})]
    engine.config["auto_rx"] = False
    calls = []
    monkeypatch.setattr(engine, "create_tx_flow",
                        lambda *a: calls.append(a) or (False, "no ack"))
    engine._apply_dante_defaults()
    engine._apply_dante_defaults()          # not hammered on every scan
    assert len(calls) == 1 and engine.config["auto_done_tx"] == []


class _Registry:
    """Minimal fake of the registration + query API calls the engine makes."""
    def __init__(self):
        self.posts, self.deletes, self.fail_receiver = [], [], False

    def post(self, url, json=None, timeout=0):
        if url.endswith("/resource"):
            if json["type"] == "receiver" and self.fail_receiver:
                return _Resp(500)
            self.posts.append((json["type"], json["data"]))
            return _Resp(201)
        return _Resp(200)                          # heartbeat

    def delete(self, url, timeout=0):
        self.deletes.append(url.rsplit("/", 1)[-1])
        return _Resp(204)

    def get(self, url, timeout=0):
        r = _Resp(200)
        r.json = lambda: []
        r.headers = {}
        return r


@pytest.fixture
def registered_engine(engine, monkeypatch):
    reg = _Registry()
    monkeypatch.setattr(engine_mod.requests, "post", reg.post)
    monkeypatch.setattr(engine_mod.requests, "delete", reg.delete)
    monkeypatch.setattr(engine_mod.requests, "get", reg.get)
    engine._node, engine._device = engine._build_node(), engine._build_device()
    return engine, reg


def test_restart_with_node_still_in_registry_registers_again(registered_engine):
    e, reg = registered_engine
    rx = e.receivers.add("Neutrik RX 1-2", "192.168.97.148", 1, 2)
    assert e._node_registered is False            # fresh process, nothing posted yet
    e._heartbeat()                                # registry answers 200: node is known
    kinds = [k for k, _ in reg.posts]
    assert kinds[:3] == ["node", "device", "device"] and "receiver" in kinds
    assert e._node_registered is True
    # ... and from now on a receiver's connection state reaches the registry
    reg.posts.clear()
    e.receivers.state[rx.nmos_id]["summary"] = {"active": True, "source": "x",
                                                "sender_id": "sender-9"}
    e._on_receiver_status(rx.nmos_id)
    (kind, data), = reg.posts
    assert kind == "receiver" and data["subscription"] == {"sender_id": "sender-9",
                                                           "active": True}


def test_failed_receiver_update_is_retried(registered_engine):
    e, reg = registered_engine
    rx = e.receivers.add("RX", "10.0.0.1", 1, 2)
    e._heartbeat()
    reg.posts.clear()
    reg.fail_receiver = True
    e._on_receiver_status(rx.nmos_id)
    assert e._receivers_synced is False and reg.posts == []
    reg.fail_receiver = False
    if e._node_registered and not e._receivers_synced:      # what the loop does
        e._sync_receivers()
    assert [k for k, _ in reg.posts] == ["receiver"] and e._receivers_synced


def test_removed_receiver_is_deleted_or_cleaned_up_later(registered_engine):
    e, reg = registered_engine
    rx = e.receivers.add("rrrr", "10.0.0.1", 1, 2)
    e._heartbeat()
    # ... and with its last receiver the Dante device's NMOS device goes too
    assert e.remove_receiver(rx.nmos_id)
    assert reg.deletes == [rx.nmos_id, e._dante_device_id("10.0.0.1")]
    # removed while not registered: remembered for the orphan cleanup
    rx2 = e.receivers.add("rrrr2", "10.0.0.1", 1, 2)
    e._node_registered, e._orphans_cleaned = False, True
    assert e.remove_receiver(rx2.nmos_id)
    assert e._orphans_cleaned is False


def test_rename_receiver_persists_and_reaches_the_registry(registered_engine):
    e, reg = registered_engine
    rx = e.receivers.add("rrrr", "10.0.0.1", 1, 2)
    e._heartbeat()
    reg.posts.clear()
    renamed = []
    e.is12 = type("M", (), {"receiver_renamed": lambda self, i, l: renamed.append((i, l))})()
    assert e.rename_receiver(rx.nmos_id, "  Studio A RX  ") is True
    assert e.receivers.get(rx.nmos_id).label == "Studio A RX"
    assert Config.load()["receivers"][0]["label"] == "Studio A RX"       # persisted
    (kind, data), = reg.posts
    assert kind == "receiver" and data["label"] == "Studio A RX"
    assert renamed == [(rx.nmos_id, "Studio A RX")]
    # empty name / unknown receiver change nothing
    assert e.rename_receiver(rx.nmos_id, "   ") is False
    assert e.rename_receiver("nope", "X") is False
    assert e.receivers.get(rx.nmos_id).label == "Studio A RX"


# ---- no senders / receivers on a device that is not in AES67 mode

def test_no_receiver_or_tx_on_non_aes67_device(engine, monkeypatch):
    from legacy2nmos import dante
    engine.receivers.devices = [dev("10.0.0.7", "Plain", aes67_enabled=False),
                                dev("10.0.0.8", "Good")]
    sent = []
    monkeypatch.setattr(dante, "create_tx_flow",
                        lambda *a, **k: sent.append(a) or (True, "aes67"))
    with pytest.raises(ValueError, match="not in AES67 mode"):
        engine.add_receiver("x", "10.0.0.7", 1, 2)
    ok, msg = engine.create_tx_flow("10.0.0.7", [1, 2], "239.69.1.1")
    assert not ok and "not in AES67 mode" in msg and sent == []
    assert not engine.receivers.receivers          # nothing was stored
    # an AES67 device, and one that is not in the scan (cannot be judged): fine
    assert engine._aes67_block("10.0.0.8") == "" and engine._aes67_block("10.9.9.9") == ""
    assert engine.add_receiver("y", "10.0.0.8", 1, 2).dante_device_ip == "10.0.0.8"


def test_served_sdp_has_no_dante_keyword(engine):
    """What a controller fetches (transport file, manifest, SDP view) carries no
    `a=keywds:Dante`; the SDP as the device reported it is kept as it is."""
    raw = ("v=0\r\no=- 1 2 IN IP4 10.0.0.5\r\ns=X\r\nc=IN IP4 239.69.1.1/32\r\nt=0 0\r\n"
           "a=keywds:Dante\r\nm=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")
    engine.streams["h1"] = {"sdp": raw, "sender_id": "s1"}
    for served in (engine.sender_sdp("s1"), engine.get_sdp("h1")):
        assert "keywds" not in served and "a=rtpmap:97 L24/48000/2" in served
    assert engine.streams["h1"]["sdp"] == raw
    assert engine.sender_sdp("nope") is None and engine.get_sdp("nope") is None


# ---- lifecycle: quick restarts

def test_worker_of_an_earlier_run_ends_even_if_restarted_meanwhile(engine):
    """A thread that is slow to notice the stop (a device scan takes seconds)
    must not carry on when the engine has been started again in the meantime."""
    import threading
    look, seen = threading.Event(), []

    def worker():
        look.wait(2)
        seen.append(engine.running)
    engine.running = True
    engine._threads = []
    engine._spawn(worker, "old-run")
    with engine.lock:                 # what stop() does ...
        engine.running = False
        engine._generation += 1
    engine.running = True             # ... and a start() right after
    look.set()
    engine._threads[0].join(2)
    assert seen == [False]            # the old worker is told to end
    assert engine.running is True     # everyone else sees the engine running
    again = []
    engine._threads = []
    engine._spawn(lambda: again.append(engine.running), "new-run")
    engine._threads[0].join(2)
    assert again == [True]


def test_two_restarts_do_not_interleave(engine, monkeypatch):
    """Two "Save" requests two seconds apart: the second stop() used to hit the
    engine the first restart had just started, and its start() did nothing."""
    import threading
    import time as _time
    order = []

    def fake_stop():
        order.append("stop")
        _time.sleep(0.15)
    monkeypatch.setattr(engine, "stop", fake_stop)
    monkeypatch.setattr(engine, "_start", lambda: (order.append("start"), _time.sleep(0.05)))
    threads = [threading.Thread(target=engine.restart) for _ in range(2)]
    for t in threads:
        t.start()
        _time.sleep(0.02)
    for t in threads:
        t.join(3)
    assert order == ["stop", "start", "stop", "start"]


# ---- "Enable AES67 automatically"

def test_plan_enables_aes67_only_where_the_mode_exists():
    off = dev("10.0.0.1", "Off", aes67_enabled=False, aes67_supported=True)
    none = dev("10.0.0.2", "None", aes67_enabled=False, aes67_supported=False)
    unknown = dev("10.0.0.3", "Unknown", aes67_enabled=False, aes67_supported=None)
    locked = dev("10.0.0.4", "Locked", aes67_enabled=False, aes67_supported=True, locked=True)
    gone = dev("10.0.0.5", "Gone", aes67_enabled=False, aes67_supported=True, reachable=False)
    on = dev("10.0.0.6", "On", aes67_supported=True)
    devices = [off, none, unknown, locked, gone, on]
    # switched off in the settings (the default): nothing
    assert [a for a in dante_defaults.plan(devices, set(), set(), set(), set())
            if a[0] == "aes67"] == []
    acts = dante_defaults.plan(devices, set(), set(), set(), set(), auto_aes67=True)
    assert [a for a in acts if a[0] == "aes67"] == [("aes67", "Off-aabbcc", off)]
    # a device still off gets no receiver / flow yet; the one that is on does
    assert {a[1] for a in acts if a[0] in ("rx", "tx")} == {"On-aabbcc"}
    # one attempt per run of the gateway
    again = dante_defaults.plan(devices, set(), set(), set(), set(), auto_aes67=True,
                                tried_aes67={"Off-aabbcc"})
    assert [a for a in again if a[0] == "aes67"] == []


def test_auto_aes67_reboots_only_after_the_device_confirmed(engine, monkeypatch):
    from legacy2nmos import dante
    sent = []
    monkeypatch.setattr(dante, "set_aes67_mode", lambda ip, on: sent.append(("aes67", ip, on)))
    monkeypatch.setattr(dante, "reboot_device", lambda ip: sent.append(("reboot", ip)))
    engine.config["auto_rx"] = engine.config["auto_tx"] = False
    engine.config["auto_aes67"] = True
    d = dev("10.0.0.1", "AVIO", aes67_enabled=False, aes67_supported=True)
    engine.receivers.devices = [d]

    engine._apply_dante_defaults()
    assert sent == [("aes67", "10.0.0.1", True)]             # switched on, no reboot yet
    engine._apply_dante_defaults()
    engine._apply_dante_defaults()
    assert sent == [("aes67", "10.0.0.1", True)]             # not sent again, still waiting
    # the device reports the setting as stored: now it is rebooted, once
    d.aes67_enabled, d.aes67_reboot = True, True
    engine._apply_dante_defaults()
    engine._apply_dante_defaults()
    assert sent == [("aes67", "10.0.0.1", True), ("reboot", "10.0.0.1")]
    assert engine._auto_aes67_reboot == {}
    # back after the reboot with AES67 running: nothing more happens
    d.aes67_reboot = False
    engine._apply_dante_defaults()
    assert len(sent) == 2
    # the user switches AES67 off again by hand: left alone until the gateway restarts
    d.aes67_enabled = False
    engine._apply_dante_defaults()
    assert len(sent) == 2

    # a device that never confirms is not rebooted
    other = dev("10.0.0.2", "Mute", aes67_enabled=False, aes67_supported=True)
    engine.receivers.devices = [other]
    engine._apply_dante_defaults()
    assert sent[-1] == ("aes67", "10.0.0.2", True)
    engine._auto_aes67_reboot["10.0.0.2"] -= engine.AUTO_AES67_CONFIRM + 1
    engine._apply_dante_defaults()
    assert ("reboot", "10.0.0.2") not in sent and engine._auto_aes67_reboot == {}
    assert any("did not confirm" in line for line in engine.log)


def test_device_that_was_reset_gets_its_defaults_again(engine, monkeypatch):
    """A device we made defaults for comes back with AES67 off (it was reset):
    once AES67 is on again it gets its receiver and TX flow like a new one.
    The same after an offline device was removed for good."""
    from legacy2nmos import dante
    monkeypatch.setattr(dante, "set_aes67_mode", lambda ip, on: None)
    monkeypatch.setattr(dante, "reboot_device", lambda ip: None)
    made = []
    monkeypatch.setattr(engine, "create_tx_flow",
                        lambda ip, ch, mcast, port: made.append(ip) or (True, "ok"))
    engine.config["auto_aes67"] = True
    d = dev("10.0.0.1", "AVIO", aes67_enabled=True, aes67_supported=True)
    d.flows, d.mcast_prefix, d.host, d.via_dns = {}, 69, "", True    # keyed by address
    engine.config["auto_done_rx"] = ["10.0.0.1", "10.0.0.9"]
    engine.config["auto_done_tx"] = ["10.0.0.1", "10.0.0.9"]
    engine.receivers.devices = [d]
    engine._apply_dante_defaults()
    assert not engine.receivers.receivers and made == []     # deleted stays deleted

    d.aes67_enabled = False                                   # reset: AES67 is off
    engine._apply_dante_defaults()
    assert engine.config["auto_done_rx"] == ["10.0.0.9"]
    d.aes67_enabled, d.aes67_reboot = True, True
    engine._apply_dante_defaults()                            # confirmed -> reboot
    d.aes67_reboot = False
    engine._apply_dante_defaults()
    assert [r.dante_device_ip for r in engine.receivers.receivers.values()] == ["10.0.0.1"]
    assert made == ["10.0.0.1"]

    engine._offline.add("10.0.0.9")
    assert engine.remove_device("10.0.0.9")[0]
    assert "10.0.0.9" not in engine.config["auto_done_rx"] + engine.config["auto_done_tx"]


# ---- every Dante device is its own NMOS device

def _flow_sdp(ip, mcast, name="Flow"):
    return (f"v=0\r\no=- 1 2 IN IP4 {ip}\r\ns={name}\r\nc=IN IP4 {mcast}/32\r\nt=0 0\r\n"
            "m=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")


def test_each_dante_device_is_its_own_nmos_device(registered_engine):
    e, reg = registered_engine
    avio, neutrik = dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "Neutrik")
    neutrik.manufacturer, neutrik.product = "Neutrik-AG", "NA2-IO-DPRO"
    e.receivers.devices = [avio, neutrik]
    rx1 = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    rx2 = e.receivers.add("Neutrik RX", "10.0.0.2", 1, 2)
    e._heartbeat()
    d1, d2, own = e._dante_device_id("10.0.0.1"), e._dante_device_id("10.0.0.2"), \
        e.config["device_id"]
    assert len({d1, d2, own}) == 3 and d1 == e._dante_device_id("10.0.0.1")     # stable

    def last(kind, rid):
        return [data for k, data in reg.posts if k == kind and data["id"] == rid][-1]
    # the device is posted before the receiver that belongs to it
    order = [(k, data["id"]) for k, data in reg.posts]
    assert order.index(("device", d1)) < order.index(("receiver", rx1.nmos_id))
    assert last("receiver", rx1.nmos_id)["device_id"] == d1
    assert last("receiver", rx2.nmos_id)["device_id"] == d2
    assert last("device", d1)["label"] == "AVIO" and last("device", d1)["receivers"] == [rx1.nmos_id]
    assert last("device", d2)["description"] == "Dante device 10.0.0.2 — Neutrik-AG NA2-IO-DPRO"
    ncp = [c["href"] for c in last("device", d2)["controls"] if "ncp" in c["type"]]
    assert ncp == [f"ws://{e._ip()}:{e.config['ncp_port']}/x-nmos/ncp/v1.0/{d2}"]

    # a flow the AVIO sends: source, flow and sender under the AVIO's device
    h = e._ingest(_flow_sdp("10.0.0.1", "239.69.1.1", "AVIO : 2"), "dante")
    stream = e.streams[h]
    assert stream["registered"] and stream["device_id"] == d1
    for kind in ("source", "flow", "sender"):
        assert [data["device_id"] for k, data in reg.posts if k == kind] == [d1]
    assert last("device", d1)["senders"] == [stream["sender_id"]]
    # a SAP stream of other equipment stays with the gateway's own device
    h2 = e._ingest(_flow_sdp("10.9.9.9", "239.1.1.1", "Elsewhere"), "sap")
    assert e.streams[h2]["device_id"] == own
    assert last("device", own)["senders"] == [e.streams[h2]["sender_id"]]
    assert {d["id"] for d in e.node_resources()["devices"]} == {own, d1, d2}

    # the Dante device is renamed: the NMOS device follows with the next scan
    reg.posts.clear()
    avio.name = "Studio A"
    e._sync_devices()
    assert [(k, data["label"]) for k, data in reg.posts] == [("device", "Studio A")]
    reg.posts.clear()
    e._sync_devices()
    assert reg.posts == []                                  # nothing changed, nothing sent
    # it goes offline: the device keeps its name
    avio.reachable = False
    e._sync_devices()
    assert reg.posts == [] and e._devices[d1]["label"] == "Studio A"

    # the Neutrik loses its only receiver: its NMOS device is removed
    reg.deletes.clear()
    assert e.remove_receiver(rx2.nmos_id)
    assert reg.deletes == [rx2.nmos_id, d2] and d2 not in e._devices
    # the AVIO keeps its device while the flow exists, then that goes too
    e.remove_receiver(rx1.nmos_id)
    assert d1 in e._devices and e._devices[d1]["receivers"] == []
    e.remove_stream(h)
    assert d1 not in e._devices and reg.deletes[-1] == d1


def test_stream_heard_over_sap_moves_to_its_dante_device(registered_engine):
    """With SAP on, a flow can be heard before the device was scanned."""
    e, reg = registered_engine
    e._heartbeat()
    own = e.config["device_id"]
    sdp = _flow_sdp("10.0.0.1", "239.69.1.1", "AVIO : 2")
    h = e._ingest(sdp, "sap")
    assert e.streams[h]["device_id"] == own
    sender_id = e.streams[h]["sender_id"]
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    e._ingest(sdp, "dante")                                  # the device reports it
    d1 = e._dante_device_id("10.0.0.1")
    assert e.streams[h]["device_id"] == d1 and e.streams[h]["sender_id"] == sender_id
    sender = [data for k, data in reg.posts if k == "sender"][-1]
    assert sender["id"] == sender_id and sender["device_id"] == d1
    assert e._devices[d1]["senders"] == [sender_id] and e._device["senders"] == []


def test_registry_that_lost_the_node_gets_the_devices_again(registered_engine):
    e, reg = registered_engine
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    rx = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    e._heartbeat()
    d1 = e._dante_device_id("10.0.0.1")
    reg.posts.clear()
    e._node_registered = False                               # what a 404 heartbeat does
    e._reregister_all()
    order = [(k, data["id"]) for k, data in reg.posts]
    assert order[0][0] == "node" and ("device", d1) in order
    assert order.index(("device", d1)) < order.index(("receiver", rx.nmos_id))


def test_is12_address_per_device_shows_its_monitors_only(registered_engine):
    from legacy2nmos import is12
    e, reg = registered_engine
    avio, neutrik = dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "Neutrik")
    neutrik.manufacturer, neutrik.product = "Neutrik-AG", "NA2-IO-DPRO"
    e.receivers.devices = [avio, neutrik]
    rx1 = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    rx2 = e.receivers.add("Neutrik RX", "10.0.0.2", 1, 2)
    server = is12.Is12Server(e, e.config)
    d1, d2 = e._dante_device_id("10.0.0.1"), e._dante_device_id("10.0.0.2")

    def monitors(scope):
        return [m["userLabel"] for m in server._root_members(scope) if m["oid"] >= 10]
    assert monitors(d1) == ["Monitor AVIO RX"] and monitors(d2) == ["Monitor Neutrik RX"]
    assert monitors(None) == ["Monitor AVIO RX", "Monitor Neutrik RX"]     # old address: all
    assert monitors("00000000-0000-0000-0000-000000000000") == []

    def get(oid, prop, scope):
        return server._handle_command({"handle": 1, "oid": oid,
                                       "methodId": {"level": 1, "index": 1},
                                       "arguments": {"id": {"level": prop[0], "index": prop[1]}}},
                                      scope)["result"]["value"]
    # the device model names the Dante device behind the address
    assert get(2, (3, 2), d2) == {"name": "Neutrik-AG"}
    assert get(2, (3, 3), d2)["name"] == "NA2-IO-DPRO" and get(2, (3, 6), d2) == "Neutrik"
    assert get(2, (3, 2), None) == {"name": "Gemini2350"}
    assert [m["userLabel"] for m in get(1, (2, 1), d1) if m["oid"] >= 10] == ["Monitor AVIO RX"]

    class _Ws:
        def __init__(self, path):
            self.request = type("R", (), {"path": path})()
    assert server._scope_of(_Ws(f"/x-nmos/ncp/v1.0/{d2}")) == d2
    assert server._scope_of(_Ws("/x-nmos/ncp/v1.0")) is None
    assert server._scope_of(_Ws("/x-nmos/ncp/v1.0/")) is None


def test_resource_that_changes_device_is_removed_and_registered_anew(registered_engine, monkeypatch):
    """nmos-cpp answers 400 when an existing receiver is posted with another
    device id — the update from a gateway with the single "Dante RX" device."""
    e, reg = registered_engine
    rx = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    in_registry = {rx.nmos_id: "old-rx-device"}            # as the old version left it
    accept, delete = reg.post, reg.delete

    def post(url, json=None, timeout=0):
        if url.endswith("/resource") and json["type"] == "receiver":
            rid, did = json["data"]["id"], json["data"]["device_id"]
            if in_registry.get(rid, did) != did:
                r = _Resp(400)
                r.text = ('{"code":400,"error":"Bad Request; request for registration on '
                          'parent device ' + did + ' conflicts with the existing registration"}')
                return r
            in_registry[rid] = did
        return accept(url, json=json, timeout=timeout)

    def remove(url, timeout=0):
        in_registry.pop(url.rsplit("/", 1)[-1], None)
        return delete(url, timeout=timeout)
    monkeypatch.setattr(engine_mod.requests, "post", post)
    monkeypatch.setattr(engine_mod.requests, "delete", remove)
    e._heartbeat()
    d1 = e._dante_device_id("10.0.0.1")
    assert in_registry == {rx.nmos_id: d1} and reg.deletes == [rx.nmos_id]
    assert e._receivers_synced is True
    assert any("moved to its own NMOS device" in line for line in e.log)


# ---- several TX flows on one device (two mono senders)

def test_two_mono_flows_on_one_device(engine, monkeypatch):
    from legacy2nmos import dante
    created = []
    monkeypatch.setattr(dante, "create_tx_flow",
                        lambda ip, ch, mc, port: created.append((ip, list(ch), mc)) or (True, "aes67"))
    avio = dev("192.168.97.144", "AVIOUSBC", mcast_prefix=66)
    engine.receivers.devices = [avio]

    def suggest():
        return ui_state.dante_view(engine, engine.receivers.as_api())["devices"][0]["tx_suggest"]
    first = suggest()
    assert first == "239.66.97.144"
    ok, msg = engine.create_tx_flow(avio.ip, [1], first, name="Left")
    assert ok, msg
    # the dialog now proposes another address ...
    second = suggest()
    assert second == "239.66.98.144"
    # ... and the same one again is refused instead of replacing the first flow
    ok, msg = engine.create_tx_flow(avio.ip, [2], first, name="Right")
    assert not ok and "already used by Left" in msg and len(created) == 1
    ok, msg = engine.create_tx_flow(avio.ip, [2], second, name="Right")
    assert ok, msg
    assert sorted((s["name"], s["mcast"]) for s in engine.streams.values()) == \
        [("Left", first), ("Right", second)]
    assert engine.config["flow_channels"][f"{avio.ip}|{first}:5004"] == [1]
    assert engine.config["flow_channels"][f"{avio.ip}|{second}:5004"] == [2]
    # the same channel twice is a mistake, not a stereo flow
    ok, msg = engine.create_tx_flow(avio.ip, [2, 2], "239.66.99.144")
    assert not ok and "selected twice" in msg and len(created) == 2


def test_flow_at_an_address_another_flow_just_left(engine, monkeypatch):
    """A controller moved the flow away from its address; a new flow created at
    that address must not be swallowed as a late report of the old one."""
    from legacy2nmos import dante
    monkeypatch.setattr(dante, "create_tx_flow", lambda *a, **k: (True, "aes67"))
    avio = dev("192.168.97.144", "AVIOUSBC", mcast_prefix=66)
    engine.receivers.devices = [avio]
    engine._moved_away[("239.66.1.1", 5004)] = time.time() + 90
    ok, msg = engine.create_tx_flow(avio.ip, [1], "239.66.1.1")
    assert ok, msg
    assert [s["mcast"] for s in engine.streams.values()] == ["239.66.1.1"]


def test_moved_flow_keeps_the_channels_the_device_reports(engine, monkeypatch):
    """A controller hands out addresses from a pool and reuses them. The record
    of an earlier flow at an address must not decide which channels a flow that
    sits there now is re-created with."""
    from legacy2nmos import dante
    engine.config["flow_channels"]["10.0.0.1|239.66.0.47:5004"] = [1]      # an earlier flow
    monkeypatch.setattr(dante, "tx_channel_numbers", lambda ip, names: [2])
    sdp = "v=0\r\ns=AVIO : 1\r\ni=1 channels: Right\r\nc=IN IP4 239.66.0.47/32\r\n"
    assert engine._flow_channels("10.0.0.1", sdp, "239.66.0.47", 5004) == [2]
    # the device cannot be asked for names: the record is the fallback
    monkeypatch.setattr(dante, "tx_channel_numbers", lambda ip, names: None)
    assert engine._flow_channels("10.0.0.1", sdp, "239.66.0.47", 5004) == [1]
    assert engine._flow_channels("10.0.0.1", sdp, "239.9.9.9", 5004) is None


def test_delete_asks_the_device_which_flow_it_is(engine, monkeypatch):
    """After a move the flow has a new id while the stream still carries the
    old name — deleting by the name would remove another flow."""
    from legacy2nmos import dante
    deleted = []
    monkeypatch.setattr(dante, "find_flow_id", lambda ip, mcast, **k: {"239.66.0.47": 2}.get(mcast))
    monkeypatch.setattr(dante, "delete_tx_flow", lambda ip, fid: deleted.append(fid) or True)
    engine.receivers.devices = [dev("10.0.0.1", "AVIO")]
    engine._delete_dante_flow({"src_ip": "10.0.0.1", "origin": "dante", "name": "AVIO : 1",
                               "mcast": "239.66.0.47"})
    assert deleted == [2]
    # not on the device under that address: the name is the fallback
    engine._delete_dante_flow({"src_ip": "10.0.0.1", "origin": "dante", "name": "AVIO : 7",
                               "mcast": "239.1.2.3"})
    assert deleted == [2, 7]


def test_change_notification_refreshes_that_device_only(engine, monkeypatch):
    refreshed = []
    monkeypatch.setattr(engine, "refresh_dante_device", lambda ip: refreshed.append(ip) or True)
    change = (b"\xff\xff\x00\x20\x00\x01\x00\x00" + bytes(6) + b"\x00\x00" + b"Audinate"
              + b"\x07\x38\x01\x04" + bytes(4))
    engine._on_conmon("10.0.0.1", change)
    engine._on_conmon("10.0.0.1", change)
    engine._on_conmon("10.0.0.2", change)
    assert engine._changed == {"10.0.0.1", "10.0.0.2"} and engine._rescan.is_set()
    assert sum("reported a change" in line for line in engine.log) == 2      # once per device


def test_node_api_lists_the_dante_devices_without_a_registry(engine):
    engine._node, engine._device = engine._build_node(), engine._build_device()
    engine.receivers.devices = [dev("10.0.0.1", "AVIO")]
    rx = engine.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    res = engine.node_resources()
    d1 = engine._dante_device_id("10.0.0.1")
    assert [(d["label"], d["receivers"]) for d in res["devices"]] == \
        [("SAP Senders", []), ("AVIO", [rx.nmos_id])]
    assert res["receivers"][0]["device_id"] == d1 == res["devices"][1]["id"]


def test_flows_of_more_than_two_channels(engine, monkeypatch):
    from legacy2nmos import dante
    created = []
    monkeypatch.setattr(dante, "create_tx_flow",
                        lambda ip, ch, mc, port: created.append(list(ch)) or (True, "aes67"))
    glensound = dev("192.168.97.114", "Glensound", tx_channels=4, mcast_prefix=66)
    engine.receivers.devices = [glensound]
    ok, msg = engine.create_tx_flow(glensound.ip, [1, 2, 4], "239.66.1.1")
    assert ok, msg
    ok, msg = engine.create_tx_flow(glensound.ip, [1, 2, 3, 4], "239.66.1.2")
    assert ok, msg
    assert created == [[1, 2, 4], [1, 2, 3, 4]]
    assert sorted(s["format"] for s in engine.streams.values()) == \
        ["L24 / 48 kHz / 3ch", "L24 / 48 kHz / 4ch"]
    # a channel the device does not have, the same one twice, too many
    ok, msg = engine.create_tx_flow(glensound.ip, [1, 5], "239.66.1.3")
    assert not ok and "has 4 TX channels" in msg
    ok, msg = engine.create_tx_flow(glensound.ip, [3, 1, 3], "239.66.1.3")
    assert not ok and "channel 3 is selected twice" in msg
    ok, msg = engine.create_tx_flow(glensound.ip, list(range(1, 10)), "239.66.1.3")
    assert not ok and "1 to 8 channels" in msg
    assert len(created) == 2


def test_set_device_latency(engine, monkeypatch):
    from legacy2nmos import dante
    sent, state = [], {"ns": 2_000_000}

    def device(ip, ns, **k):
        """The AVIO: a value outside 1 ms .. 10 979 167 ns is ignored, and the
        reply (status OK) carries the value in force."""
        sent.append((ip, ns))
        if 1_000_000 <= ns <= 10_979_167:
            state["ns"] = ns
        return state["ns"]
    monkeypatch.setattr(dante, "set_aes67_latency", device)
    monkeypatch.setattr(engine.receivers, "refresh_devices", lambda: None)
    avio = dev("192.168.5.8", "AVIO", aes67_latency_us=2000,
               aes67_latency_min_us=1000, aes67_latency_max_us=10979)
    engine.receivers.devices = [avio, dev("192.168.5.9", "Off", reachable=False)]
    ok, msg = engine.set_device_latency(avio.ip, 3000)
    assert ok and msg == "3 ms — nothing to connect again"
    # above the limit: the device keeps its value, and that is reported as a failure
    ok, msg = engine.set_device_latency(avio.ip, 20000)
    assert not ok
    assert msg == "the device did not take 20 ms — it takes 1 to 10.979 ms. It stays at 3 ms."
    assert sent == [(avio.ip, 3_000_000), (avio.ip, 20_000_000)]
    # a running receiver is connected again, without the latency it was staged with
    from legacy2nmos import receivers as receivers_mod
    rx = engine.receivers.add("Left", avio.ip, 1, 2)
    idle = engine.receivers.add("Idle", avio.ip, 1, 2)
    state = engine.receivers.state[rx.nmos_id]
    state["summary"]["active"] = True
    state["active"] = {"master_enable": True, "sender_id": "s1", "transport_params": [
        {"multicast_ip": "239.69.1.1", "destination_port": 5004,
         receivers_mod.LINK_OFFSET: 2000}]}
    did = []
    monkeypatch.setattr(engine.receivers, "_deactivate", lambda r: did.append(("off", r.label)))
    monkeypatch.setattr(engine.receivers, "_activate", lambda r, st: did.append(
        ("on", r.label, receivers_mod.LINK_OFFSET in st["transport_params"][0])))
    monkeypatch.setattr(engine, "_on_receiver_status", lambda nmos_id: did.append(("status", nmos_id)))
    ok, msg = engine.set_device_latency(avio.ip, 4000)
    assert ok and msg == "4 ms — 1 running receiver connected again"
    assert did == [("off", "Left"), ("on", "Left", False), ("status", rx.nmos_id)]
    assert receivers_mod.LINK_OFFSET in state["active"]["transport_params"][0]   # only a copy changed
    # the value the device has already: nothing is connected again
    del did[:]
    avio.aes67_latency_us = 4000
    ok, msg = engine.set_device_latency(avio.ip, 4000)
    assert ok and did == []
    # no confirmation, nonsense values, unknown or silent device: nothing claimed
    monkeypatch.setattr(dante, "set_aes67_latency", lambda ip, ns, **k: None)
    assert engine.set_device_latency(avio.ip, 3000) == \
        (False, "no acknowledgement from device")
    assert not engine.set_device_latency(avio.ip, 0)[0]
    assert not engine.set_device_latency("192.168.5.9", 3000)[0]
    assert not engine.set_device_latency("10.9.9.9", 3000)[0]
    assert len(sent) == 4


def lat(ip, name, us=2000, **kw):
    return dev(ip, name, aes67_latency_us=us, aes67_latency_min_us=1000,
               aes67_latency_max_us=10979, **kw)


def test_default_latency_plan():
    a, same = lat("10.0.0.1", "A"), lat("10.0.0.2", "Same", us=3000)
    locked = lat("10.0.0.3", "Locked", locked=True)
    off = lat("10.0.0.4", "Off", aes67_enabled=False)
    gone = lat("10.0.0.5", "Gone", reachable=False)
    unknown = dev("10.0.0.6", "Unknown")                 # reports no latency
    devices = [a, same, locked, off, gone, unknown]
    # nothing set in the settings: the devices are left alone
    assert dante_defaults.plan_latency(devices, 0, {}) == []
    # written where it differs, remembered where the device has it already;
    # never on a locked, switched-off, silent device or one without the setting
    assert dante_defaults.plan_latency(devices, 3000, {}) == \
        [("latency", "A-aabbcc", a, 3000), ("done_latency", "Same-aabbcc")]
    # once per device: a value set by hand afterwards stays ...
    by_hand = lat("10.0.0.1", "A", us=5000)
    assert dante_defaults.plan_latency([by_hand], 3000, {"A-aabbcc": 3000}) == []
    # ... until the default itself is changed
    assert dante_defaults.plan_latency([by_hand], 4000, {"A-aabbcc": 3000}) == \
        [("latency", "A-aabbcc", by_hand, 4000)]
    # a default the device cannot do is not sent
    assert dante_defaults.plan_latency([a], 20000, {}) == [("latency_range", "A-aabbcc", a)]


def test_default_latency_is_applied_once(engine, monkeypatch):
    from legacy2nmos import dante
    sent = []
    monkeypatch.setattr(dante, "set_aes67_latency",
                        lambda ip, ns, **k: sent.append((ip, ns)) or ns)
    monkeypatch.setattr(engine.receivers, "refresh_devices", lambda: None)
    engine.config["auto_rx"] = engine.config["auto_tx"] = False
    a, b = lat("10.0.0.1", "A"), lat("10.0.0.2", "B", us=3000)
    engine.receivers.devices = [a, b]
    engine._apply_dante_defaults()                       # no default: nothing
    assert sent == []
    engine.config["default_aes67_latency_us"] = 3000
    engine._apply_dante_defaults()
    assert sent == [("10.0.0.1", 3_000_000)]
    assert engine.config["auto_done_latency"] == {"A-aabbcc": 3000, "B-aabbcc": 3000}
    # the next scans, also with the device set to something else by hand
    a.aes67_latency_us = 5000
    engine._apply_dante_defaults()
    assert len(sent) == 1
    # a device that does not confirm is tried once per run, and not remembered
    monkeypatch.setattr(dante, "set_aes67_latency", lambda ip, ns, **k: None)
    engine.config["default_aes67_latency_us"] = 4000
    engine._apply_dante_defaults()
    engine._apply_dante_defaults()
    assert engine.config["auto_done_latency"] == {"A-aabbcc": 3000, "B-aabbcc": 3000}
    assert sum("Default AES67 latency for" in line for line in engine.log) == 2


# ---- only SAP streams step back for a sender that is already in the registry

def test_only_sap_streams_defer_to_a_sender_in_the_registry(registered_engine, monkeypatch):
    """Seen 2026-12-11: a second, old gateway had registered the Dante flows it
    heard over SAP; this gateway found those senders, took them for native ones
    and registered none itself."""
    e, reg = registered_engine
    e._heartbeat()
    asked = []
    foreign = {"id": "ffffffff-0000-0000-0000-000000000001"}
    monkeypatch.setattr(e, "_find_existing_sender", lambda sdp: asked.append(sdp) or foreign)
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    d1 = e._dante_device_id("10.0.0.1")

    # a flow the Dante device reports: registered here, the registry is not asked
    h = e._ingest(_flow_sdp("10.0.0.1", "239.69.1.1", "AVIO : 2"), "dante")
    s = e.streams[h]
    assert asked == [] and s["registered"] and not s["external"]
    assert s["sender_id"] != foreign["id"] and e._devices[d1]["senders"] == [s["sender_id"]]
    # a flow the gateway created itself, and an SDP entered by hand: the same
    h2 = e._ingest(e._dante_tx_sdp("10.0.0.1", "239.69.1.2", 5004, 2), "dante-tx")
    h3 = e._ingest(_flow_sdp("10.7.7.7", "239.1.2.3", "By hand"), "manual")
    assert asked == [] and not e.streams[h2]["external"] and not e.streams[h3]["external"]
    # a stream only known from SAP steps back, as before
    h4 = e._ingest(_flow_sdp("10.9.9.9", "239.1.1.1", "Elsewhere"), "sap")
    assert len(asked) == 1 and e.streams[h4]["external"]
    assert e.streams[h4]["sender_id"] == foreign["id"]

    # the periodic "has it become native?" check leaves non-SAP streams alone
    asked.clear()
    e._last_recheck = 0
    e._recheck_registry()
    assert asked == [] and not s["external"] and s["registered"]


def test_sap_stream_is_taken_over_once_the_dante_device_reports_it(registered_engine, monkeypatch):
    e, reg = registered_engine
    e._heartbeat()
    foreign = {"id": "ffffffff-0000-0000-0000-000000000002"}
    monkeypatch.setattr(e, "_find_existing_sender", lambda sdp: foreign)
    e.receivers.devices = [dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "Stagebox")]

    # heard over SAP first: left to the sender that is in the registry ...
    sdp = _flow_sdp("10.0.0.1", "239.69.1.1", "AVIO : 2")
    h = e._ingest(sdp, "sap")
    assert e.streams[h]["external"] and e.streams[h]["sender_id"] == foreign["id"]
    # ... until the device itself reports the flow (same SDP)
    e._ingest(sdp, "dante")
    s = e.streams[h]
    assert s["origin"] == "dante" and not s["external"] and s["registered"]
    assert s["sender_id"] != foreign["id"]
    assert e._devices[e._dante_device_id("10.0.0.1")]["senders"] == [s["sender_id"]]
    assert any("registering it here" in line for line in e.log)

    # the same when the device's SDP differs from the announced one
    e._ingest(_flow_sdp("10.0.0.2", "239.69.2.2", "Stagebox : 16"), "sap")
    h2 = e._ingest(_flow_sdp("10.0.0.2", "239.69.2.2", "Stagebox : 16 renamed"), "dante")
    s2 = e.streams[h2]
    assert s2["origin"] == "dante" and not s2["external"] and s2["sender_id"] != foreign["id"]
    assert e._devices[e._dante_device_id("10.0.0.2")]["senders"] == [s2["sender_id"]]


def test_dante_stream_left_to_another_node_earlier_is_taken_over(registered_engine, monkeypatch):
    """State as an earlier version left it in a running gateway: a Dante flow
    marked as belonging to another node. The periodic check corrects it without
    asking whether that other sender still exists."""
    e, reg = registered_engine
    e._heartbeat()
    e.receivers.devices = [dev("10.0.0.1", "AVIO")]
    stream = _external_stream(e)
    stream.update(origin="dante", sdp=_flow_sdp("10.0.0.1", "239.1.1.1", "AVIO : 2"))
    monkeypatch.setattr(engine_mod.requests, "get",
                        lambda url, timeout=0: pytest.fail("the registry must not be asked"))
    e._recheck_external()
    assert not stream["external"] and stream["registered"]
    assert stream["sender_id"] != "aaaaaaaa-0000"


# ---- offline Dante devices are not in the registry

def test_offline_device_leaves_the_registry_and_comes_back(registered_engine, monkeypatch):
    from legacy2nmos import dante
    e, reg = registered_engine
    avio, box = dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "Stagebox")
    e.receivers.devices = [avio, box]
    e.receivers.devices_updated = time.time()
    rx1 = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    rx2 = e.receivers.add("Stagebox RX", "10.0.0.2", 1, 2)
    e._heartbeat()
    h = e._ingest(_flow_sdp("10.0.0.1", "239.69.1.1", "AVIO : 2"), "dante")
    sender = e.streams[h]["sender_id"]
    d1, d2 = e._dante_device_id("10.0.0.1"), e._dante_device_id("10.0.0.2")
    probes = []
    answers = {"10.0.0.1": "silent"}
    monkeypatch.setattr(dante, "control_port_state",
                        lambda ip, **k: probes.append(ip) or answers.get(ip, "open"))

    # everything answers: nothing happens, nobody is asked
    e._update_presence()
    assert e._offline == set() and probes == [] and reg.deletes == []

    # the AVIO is missing from one scan but answers when asked directly: stays
    e.receivers.devices = [box]
    answers["10.0.0.1"] = "open"
    e._update_presence()
    assert e._offline == set() and probes == ["10.0.0.1"] and reg.deletes == []

    # it really is gone: sender, receiver and device leave the registry
    answers["10.0.0.1"] = "silent"
    e._update_presence()
    assert e._offline == {"10.0.0.1"}
    assert {sender, rx1.nmos_id, d1} <= set(reg.deletes) and reg.deletes[-1] == d1
    assert rx2.nmos_id not in reg.deletes and d2 not in reg.deletes      # the other one stays
    assert d1 not in e._devices and h not in e.streams
    assert rx1.nmos_id in e.receivers.receivers                          # still configured
    res = e.node_resources()
    assert [r["id"] for r in res["receivers"]] == [rx2.nmos_id]
    assert d1 not in {d["id"] for d in res["devices"]}
    assert any("taken out of the registry" in line for line in e.log)
    # while it is offline nothing of it is posted, whatever happens
    reg.posts.clear()
    probes.clear()
    e._update_presence()                         # still offline: not asked again
    e._on_receiver_status(rx1.nmos_id)
    e._sync_receivers()
    assert probes == []
    assert not [1 for k, data in reg.posts if data["id"] in (rx1.nmos_id, d1)]

    # it is back in the scan: device and receiver return with the ids they had
    reg.posts.clear()
    e.receivers.devices = [avio, box]
    e._update_presence()
    assert e._offline == set()
    posted = [(k, data["id"]) for k, data in reg.posts]
    assert ("device", d1) in posted and ("receiver", rx1.nmos_id) in posted
    assert posted.index(("device", d1)) < posted.index(("receiver", rx1.nmos_id))
    # ... and so does the sender once its flow is read from the device again:
    # same source, flow and sender id, so a controller still shows what was
    # connected to it
    h = e._ingest(_flow_sdp("10.0.0.1", "239.69.1.1", "AVIO : 2"), "dante")
    assert e.streams[h]["sender_id"] == sender
    assert ("sender", sender) in [(k, data["id"]) for k, data in reg.posts]
    # another flow of the same device is another sender
    h2 = e._ingest(_flow_sdp("10.0.0.1", "239.69.1.2", "AVIO : 3"), "dante")
    assert len({e.streams[h][k] for k in ("source_id", "flow_id", "sender_id")}
               | {e.streams[h2][k] for k in ("source_id", "flow_id", "sender_id")}) == 6
    assert any("back in the registry" in line for line in e.log)


def test_sender_id_follows_the_channels_not_the_address(registered_engine):
    """A controller that hands out multicast addresses moves a new sender's
    flow; the next time the flow is read (restart, device back, device on a
    new address) it sits on another multicast. It is still the same sender."""
    e, reg = registered_engine
    avio = dev("10.0.0.1", "AVIO")
    avio.tx_names = {1: "01", 2: "02", 3: "03", 4: "04"}
    e.receivers.devices = [avio]
    e._heartbeat()

    def flow(ip, mcast, names):
        return _flow_sdp(ip, mcast, "AVIO : 2").replace(
            "t=0 0", f"i=2 channels: {names}\r\nt=0 0")

    h = e._ingest(flow("10.0.0.1", "239.69.1.1", "01, 02"), "dante")
    ids = [e.streams[h][k] for k in ("source_id", "flow_id", "sender_id")]
    e.remove_stream(h)
    # the same channels on another multicast: the same ids
    h = e._ingest(flow("10.0.0.1", "239.111.9.45", "01, 02"), "dante")
    assert [e.streams[h][k] for k in ("source_id", "flow_id", "sender_id")] == ids
    # other channels are another sender; so is a second flow with the same ones
    h2 = e._ingest(flow("10.0.0.1", "239.69.1.2", "03, 04"), "dante")
    h3 = e._ingest(flow("10.0.0.1", "239.69.1.3", "01, 02"), "dante")
    assert len({e.streams[x]["sender_id"] for x in (h, h2, h3)}) == 3
    # the device on a new address keeps its NMOS device id, and the sender its id
    for x in (h, h2, h3):
        e.remove_stream(x)
    e.config["device_names"]["10.0.0.1"] = "AVIO"
    moved = dev("10.0.9.7", "AVIO")
    moved.tx_names = dict(avio.tx_names)
    e.receivers.devices = [moved]
    e._device_moved("10.0.0.1", "10.0.9.7")
    h = e._ingest(flow("10.0.9.7", "239.111.9.47", "01, 02"), "dante")
    assert e.streams[h]["sender_id"] == ids[2]


def test_offline_is_only_judged_after_a_scan(registered_engine, monkeypatch):
    from legacy2nmos import dante
    e, reg = registered_engine
    rx = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    e._heartbeat()
    monkeypatch.setattr(dante, "control_port_state", lambda ip, **k: "silent")
    e.receivers.devices_updated = 0              # gateway just started, no scan yet
    e._update_presence()
    assert e._offline == set() and reg.deletes == []
    # a refresh of one device judges that device only
    e.receivers.add("Other RX", "10.0.0.2", 1, 2)
    e.receivers.devices_updated = time.time()
    e._update_presence("10.0.0.1")
    assert e._offline == {"10.0.0.1"}


def test_offline_device_can_be_removed_with_its_receivers(registered_engine, monkeypatch):
    from legacy2nmos import dante
    e, reg = registered_engine
    avio, box = dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "Stagebox")
    e.receivers.devices = [avio, box]
    e.receivers.devices_updated = time.time()
    rx1 = e.receivers.add("AVIO RX 1-2", "10.0.0.1", 1, 2)
    rx1b = e.receivers.add("AVIO RX 3-4", "10.0.0.1", 3, 2)
    rx2 = e.receivers.add("Stagebox RX", "10.0.0.2", 1, 2)
    e._heartbeat()
    d1 = e._dante_device_id("10.0.0.1")
    e.config["annotations"]["device:" + d1] = {"description": "rack 3"}
    e.config["annotations"]["receiver:" + rx1.nmos_id] = {"description": "left"}
    e.config["flow_channels"]["10.0.0.1|239.69.1.1:5004"] = [1, 2]
    e.config["flow_channels"]["10.0.0.2|239.69.2.1:5004"] = [1, 2]

    # while it answers it stays: removing it would only find it again
    assert e.remove_device("10.0.0.1") == (
        False, "the device is answering — only an offline device can be removed")
    assert e.remove_device("10.9.9.9") == (False, "no such device")

    monkeypatch.setattr(dante, "control_port_state", lambda ip, **k: "silent")
    e.receivers.devices = [box]
    e._update_presence()
    assert e._offline == {"10.0.0.1"}

    assert e.remove_device("10.0.0.1") == (True, "removed")
    assert set(e.receivers.receivers) == {rx2.nmos_id}
    assert [r["nmos_id"] for r in e.config["receivers"]] == [rx2.nmos_id]
    assert e._offline == set()
    assert "device:" + d1 not in e.config["annotations"]
    assert "receiver:" + rx1.nmos_id not in e.config["annotations"]
    assert list(e.config["flow_channels"]) == ["10.0.0.2|239.69.2.1:5004"]
    assert rx1b.nmos_id not in e.receivers.receivers
    assert any("10.0.0.1 removed with 2 receiver(s)" in line for line in e.log)
    # nothing of it comes back by itself, the other device is untouched
    reg.posts.clear()
    e._update_presence()
    e._sync_receivers()
    assert not any(rx1.nmos_id in str(p) or d1 in str(p) for p in reg.posts)
    assert e.remove_device("10.0.0.1") == (False, "no such device")


def test_offline_manual_device_is_removed_with_its_entry(registered_engine):
    e, reg = registered_engine
    e.config["manual_devices"].append("10.0.5.5")
    e.receivers.devices = [dev("10.0.5.5", "10.0.5.5", manual=True, reachable=False)]
    e.receivers.devices_updated = time.time()
    assert e.remove_device("10.0.5.5") == (True, "removed")
    assert e.config["manual_devices"] == [] and e.receivers.devices == []


def test_offline_device_keeps_the_name_it_had(registered_engine, monkeypatch):
    from legacy2nmos import dante
    e, reg = registered_engine
    monkeypatch.setattr(dante, "control_port_state", lambda ip, **k: "silent")
    avio, box, bare = dev("10.0.0.1", "AVIO"), dev("10.0.0.2", "Stagebox"), dev("10.0.0.3", "Bare")
    e.config["manual_devices"].append("10.0.5.5")
    e.receivers.devices = [avio, box, bare, dev("10.0.5.5", "FarAway", manual=True)]
    e.receivers.devices_updated = time.time()
    rx1 = e.receivers.add("AVIO RX", "10.0.0.1", 1, 2)
    e.receivers.add("Stagebox RX", "10.0.0.2", 1, 2)
    e._heartbeat()

    # only devices that would get an offline card are remembered
    e._update_presence()
    assert e.config["device_names"] == {"10.0.0.1": "AVIO", "10.0.0.2": "Stagebox",
                                        "10.0.5.5": "FarAway"}
    # a new name on the device is followed
    avio.name = "AVIO-Studio"
    e._update_presence()
    assert e.config["device_names"]["10.0.0.1"] == "AVIO-Studio"

    # offline: the name stays, the card and the log can say which device it is;
    # a hand-added device that does not answer reports its address as name
    e.receivers.devices = [box, dev("10.0.5.5", "10.0.5.5", manual=True, reachable=False)]
    e._update_presence()
    assert e._offline == {"10.0.0.1"}
    assert e.state()["dante"]["device_names"] == {
        "10.0.0.1": "AVIO-Studio", "10.0.0.2": "Stagebox", "10.0.5.5": "FarAway"}
    assert any("AVIO-Studio (10.0.0.1) does not answer" in line for line in e.log)

    # gone with the device, and with the last receiver of a device
    assert e.remove_device("10.0.0.1") == (True, "removed")
    assert "10.0.0.1" not in e.config["device_names"]
    assert any("AVIO-Studio (10.0.0.1) removed with 1 receiver(s)" in line for line in e.log)
    for rid in list(e.receivers.receivers):
        e.remove_receiver(rid)
    e._update_presence()
    assert e.config["device_names"] == {"10.0.5.5": "FarAway"}
    assert rx1.nmos_id not in e.receivers.receivers


# ---- the DNS search domain the registry is looked up in

def test_state_names_the_search_domains_and_where_the_registry_was_found(tmp_path, monkeypatch):
    from legacy2nmos import discovery
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    system = ["office.int", "lan"]
    monkeypatch.setattr(discovery, "system_search_domains", lambda: list(system))
    found = [{"name": "reg._nmos-register._tcp.office.int", "priority": 10, "domain": "office.int",
              "url": "http://registrar1.office.int:8010/x-nmos/registration/v1.3"}]
    asked = []
    monkeypatch.setattr(discovery, "discover_registries",
                        lambda domain="": asked.append(domain) or found)
    e = Engine(Config({}))

    s = e.state()
    assert (s["search_domains"], s["search_domain_source"], s["registrar_domain"]) == (
        ["office.int", "lan"], "system", "")
    e._auto_discover()
    s = e.state()
    assert s["registrar_domain"] == "office.int" and s["registrar_source"] == "discovered"
    assert any("discovered registry in office.int" in line for line in e.log)

    # a domain from Settings replaces the system's, at once
    e.config["dns_sd_domain"] = "media.example."
    s = e.state()
    assert (s["search_domains"], s["search_domain_source"]) == (["media.example"], "settings")

    # a registry set by hand was not found in any domain
    e.config["registrar"] = "http://10.0.0.9:8010/x-nmos/registration/v1.3"
    assert e.state()["registrar_domain"] == ""

    # no search domain at all: said, not hidden
    e.config["dns_sd_domain"] = ""
    system.clear()
    e._domains = (None, 0.0, [])
    assert e.state()["search_domains"] == []


def test_set_device_ptpv1(engine, monkeypatch):
    from legacy2nmos import dante
    sent = []
    monkeypatch.setattr(dante, "set_ptp_version",
                        lambda ip, **kw: sent.append((ip, kw)) or True)
    monkeypatch.setattr(engine.receivers, "refresh_devices", lambda: None)
    engine.receivers.devices = [dev("10.0.0.5", "AVIO"),
                                dev("10.0.0.6", "Off", reachable=False)]
    ok, msg = engine.set_device_ptpv1("10.0.0.5", False)
    assert ok and "disabled" in msg and sent == [("10.0.0.5", {"ptpv1": False})]
    ok, _ = engine.set_device_ptpv1("10.0.0.5", True)
    assert ok and sent[-1] == ("10.0.0.5", {"ptpv1": True})
    # unknown / unreachable device: refused, nothing sent
    assert not engine.set_device_ptpv1("10.0.0.6", False)[0]
    assert not engine.set_device_ptpv1("10.9.9.9", False)[0]
    assert len(sent) == 2


def test_global_disable_ptpv1_applies_once_per_device(engine, monkeypatch):
    from legacy2nmos import dante
    sent = []
    monkeypatch.setattr(dante, "set_ptp_version",
                        lambda ip, **kw: sent.append((ip, kw)) or True)
    monkeypatch.setattr(engine.receivers, "refresh_devices", lambda: None)
    # A: AES67 with PTPv2; B: PTPv2 on without AES67 mode (a Q-SYS Core);
    # C: does not answer; D: PTPv2 off; E: does not report it; F: PTPv1 off already
    engine.receivers.devices = [dev("10.0.0.5", "A", clock_ptpv2="follower"),
                                dev("10.0.0.6", "B", aes67_enabled=False, clock_ptpv2="leader"),
                                dev("10.0.0.7", "C", reachable=False, clock_ptpv2="follower"),
                                dev("10.0.0.8", "D", clock_ptpv2="off"),
                                dev("10.0.0.9", "E"),
                                dev("10.0.0.10", "F", clock_ptpv2="follower", clock_ptpv1="off")]
    # off by default -> nothing
    engine._apply_ptpv1_policy()
    assert sent == []
    engine.config["disable_ptpv1"] = True
    engine._apply_ptpv1_policy()
    # the reachable devices whose PTPv2 is on, AES67 mode or not
    assert sent == [("10.0.0.5", {"ptpv1": False}), ("10.0.0.6", {"ptpv1": False})]
    # second scan does not repeat it
    engine._apply_ptpv1_policy()
    assert len(sent) == 2


def test_node_gives_its_base_url_and_a_real_mac(monkeypatch):
    """Other controllers append "x-nmos/node/<version>/" to the node's href and
    may drop a node whose interface has an all-zero MAC."""
    from legacy2nmos import dante
    from legacy2nmos.engine import Engine
    monkeypatch.setattr(dante, "_iface_mac_for", lambda ip: bytes.fromhex("000c29b523d4"))
    e = Engine.__new__(Engine)
    e.config = {"node_id": "n", "http_port": 8085, "interface_ip": "10.0.0.5"}
    e._cached_ip, e._cached_mac = None, (None, "")
    e._annotate = lambda kind, resource: resource
    node = e._build_node()
    assert node["href"] == "http://10.0.0.5:8085/"
    assert node["interfaces"][0]["chassis_id"] == "00-0c-29-b5-23-d4"
    assert node["interfaces"][0]["port_id"] == "00-0c-29-b5-23-d4"
