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
    d = dev("192.168.97.144", "AVIO")
    engine.receivers.devices = [d]
    made_rx, made_tx = [], []
    monkeypatch.setattr(engine, "add_receiver",
                        lambda label, ip, base, n: made_rx.append((label, ip, base, n)))
    monkeypatch.setattr(engine, "create_tx_flow",
                        lambda ip, ch, mc, port: made_tx.append((ip, ch, mc, port)) or (True, "ok"))
    monkeypatch.setattr(dante, "query_flow_sdp", lambda ip, slot, timeout=0: None)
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
    engine.receivers.devices = [dev("10.0.0.5", "X")]
    engine.config["auto_rx"] = False
    monkeypatch.setattr(engine, "create_tx_flow",
                        lambda *a: pytest.fail("device already has a flow"))
    monkeypatch.setattr(dante, "query_flow_sdp",
                        lambda ip, slot, timeout=0: "v=0\r\n" if slot == 2 else None)
    engine._apply_dante_defaults()
    assert engine.config["auto_done_tx"] == ["X-aabbcc"]


def test_apply_defaults_failed_tx_is_not_marked_done(engine, monkeypatch):
    from legacy2nmos import dante
    engine.receivers.devices = [dev("10.0.0.5", "X")]
    engine.config["auto_rx"] = False
    calls = []
    monkeypatch.setattr(engine, "create_tx_flow",
                        lambda *a: calls.append(a) or (False, "no ack"))
    monkeypatch.setattr(dante, "query_flow_sdp", lambda ip, slot, timeout=0: None)
    engine._apply_dante_defaults()
    engine._apply_dante_defaults()          # not hammered on every scan
    assert len(calls) == 1 and engine.config["auto_done_tx"] == []
