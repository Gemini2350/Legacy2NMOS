"""Default RX/TX planning and the 'foreign sender vanished' registry recheck."""
import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import dante_defaults, engine as engine_mod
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
    engine._rx_device = engine._build_rx_device()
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
    assert [k for k, _ in reg.posts] == ["receiver", "device"] and e._receivers_synced


def test_removed_receiver_is_deleted_or_cleaned_up_later(registered_engine):
    e, reg = registered_engine
    rx = e.receivers.add("rrrr", "10.0.0.1", 1, 2)
    e._heartbeat()
    assert e.remove_receiver(rx.nmos_id) and reg.deletes == [rx.nmos_id]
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
