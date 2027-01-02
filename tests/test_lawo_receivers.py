"""Receivers on a Lawo device: its Rx streams are NMOS receivers of the Lawo
device. An IS-05 activation hands the SDP to the device; what the device is
connected to and whether packets arrive is read back from it. Status values
and calls are those of an A__mic8 (firmware 4.3.1.2)."""
import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import engine as engine_mod
from legacy2nmos import lawo as lawo_mod
from legacy2nmos import ui_state
from legacy2nmos.config import Config
from legacy2nmos.engine import Engine

SOURCE_SDP = (
    "v=0\r\no=- 15 0 IN IP4 192.168.97.126\r\ns=Cymatic Stream 1-8\r\nt=0 0\r\n"
    "m=audio 5004 RTP/AVP 98\r\nc=IN IP4 239.69.31.4/1\r\na=rtpmap:98 L24/48000/8\r\n"
    "a=ptime:1\r\n")


class _Resp:
    text = ""
    status_code = 201


def receiver(sdp="", status=0, error="", outputs=("line0/1", "line0/2"), label="Receiver_01"):
    return {"interface": "strm0", "stream": "Receiver_01", "label": label,
            "channels": 2, "sdp": sdp, "status": status, "error": error,
            "outputs": list(outputs), "disabled": False}


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False, "registrar": "http://registry.invalid/x",
                       "lawo_devices": [{"host": "192.168.97.130", "port": 9000,
                                         "label": "192.168.97.130"}]}))
    e.posts, e.deleted, e.calls = [], [], []
    monkeypatch.setattr(engine_mod.requests, "post",
                        lambda url, json=None, timeout=0: e.posts.append(json) or _Resp())
    monkeypatch.setattr(engine_mod.requests, "delete",
                        lambda url, timeout=0: e.deleted.append(url) or _Resp())
    e._node, e._device = e._build_node(), e._build_device()
    e._node_registered = True
    e.on_device = [receiver()]
    monkeypatch.setattr(e.lawo, "read", lambda host, port: {
        "identity": {"role": "Lawo-a-Mic-2", "company": "Lawo AG"}, "interfaces": ["strm0"],
        "sources": [], "senders": [], "receivers": e.on_device,
        "outputs": [{"name": "line0", "channels": 4, "inputs": ["", "", "", ""]}]})
    monkeypatch.setattr(e.lawo, "subscribe", lambda *a: e.calls.append(a) or (True, "ok"))
    monkeypatch.setattr(e.lawo, "on_change", lambda: None)
    return e


def only(e):
    (rx,) = e.receivers.receivers.values()
    return rx


def posted(e, rid):
    return [p["data"] for p in e.posts if p["type"] == "receiver" and p["data"]["id"] == rid][-1]


def activate(e, rid, **body):
    e.receivers.patch_staged(rid, dict({"activation": {"mode": "activate_immediate"},
                                        "master_enable": True}, **body))
    e.receivers.state[rid]["last_activation"] = 0      # as if read some seconds later


def test_rx_stream_is_an_nmos_receiver_of_the_lawo_device(engine):
    engine._scan_lawo()
    rx = only(engine)
    assert (rx.label, rx.channels, rx.dante_device_ip) == ("Receiver_01", 2, "")
    resource = posted(engine, rx.nmos_id)
    device = engine._devices[resource["device_id"]]
    assert device["label"] == "Lawo-a-Mic-2" and device["receivers"] == [rx.nmos_id]
    assert resource["subscription"] == {"sender_id": None, "active": False}
    assert "line0/1, line0/2" in resource["description"]
    assert engine.config["receivers"] == []            # it lives on the device


def test_the_receiver_keeps_its_id(engine):
    engine._scan_lawo()
    first = only(engine).nmos_id
    engine.receivers.receivers.clear()
    engine.receivers.state.clear()                     # as after a restart
    engine._scan_lawo()
    assert only(engine).nmos_id == first


def test_activation_hands_the_sdp_to_the_device(engine):
    engine._scan_lawo()
    rid = only(engine).nmos_id
    activate(engine, rid, sender_id="5a3f0000-0000-4000-8000-000000000001",
             transport_file={"data": SOURCE_SDP, "type": "application/sdp"})
    assert engine.calls == [("192.168.97.130", 9000, "strm0", "Receiver_01", SOURCE_SDP)]
    assert posted(engine, rid)["subscription"] == {
        "sender_id": "5a3f0000-0000-4000-8000-000000000001", "active": True}
    active = engine.receivers.active_view(rid)
    assert active["master_enable"] is True
    assert active["transport_params"][0]["multicast_ip"] == "239.69.31.4"


def test_activation_without_a_transport_file_writes_an_sdp(engine):
    engine._scan_lawo()
    rid = only(engine).nmos_id
    activate(engine, rid, transport_params=[{"multicast_ip": "239.1.2.3",
                                             "destination_port": 5006,
                                             "source_ip": "10.0.0.5"}])
    sdp = engine.calls[0][4]
    assert "m=audio 5006 RTP/AVP 98" in sdp and "c=IN IP4 239.1.2.3" in sdp
    assert "a=source-filter: incl IN IP4 239.1.2.3 10.0.0.5" in sdp


def test_deactivation_clears_the_source_on_the_device(engine):
    engine._scan_lawo()
    rid = only(engine).nmos_id
    activate(engine, rid, transport_file={"data": SOURCE_SDP, "type": "application/sdp"})
    engine.receivers.patch_staged(rid, {"master_enable": False,
                                        "activation": {"mode": "activate_immediate"}})
    assert engine.calls[-1][4] == ""
    assert posted(engine, rid)["subscription"]["active"] is False


@pytest.mark.parametrize("status, error, health", [
    (6, "", "connected"), (4, "No RTP Packets received!", "no_audio"), (0, "", "none")])
def test_status_of_the_device_is_the_stream_health(engine, status, error, health):
    engine.on_device = [receiver(SOURCE_SDP, status, error)]
    engine._scan_lawo()
    assert engine.receivers.stream_health(only(engine).nmos_id) == health


def test_a_connection_made_on_the_device_shows_as_active(engine):
    engine.on_device = [receiver(SOURCE_SDP, 6)]
    engine._scan_lawo()
    rid = only(engine).nmos_id
    assert posted(engine, rid)["subscription"]["active"] is True
    active = engine.receivers.active_view(rid)
    assert active["transport_file"]["data"] == SOURCE_SDP.strip()
    assert active["transport_params"][0]["destination_port"] == 5004
    engine.on_device = [receiver()]                    # ... and cleared there again
    engine._scan_lawo()
    assert posted(engine, rid)["subscription"]["active"] is False


def test_the_sender_of_a_connection_made_on_the_device_is_found(engine):
    h = engine._ingest(SOURCE_SDP, origin="manual")
    engine.streams[h]["sender_id"] = "5a3f0000-0000-4000-8000-000000000002"
    engine.on_device = [receiver(SOURCE_SDP, 6)]
    engine._scan_lawo()
    assert engine.receivers.subscription(only(engine).nmos_id)["sender_id"] == \
        "5a3f0000-0000-4000-8000-000000000002"


def test_a_receiver_deleted_on_the_device_goes(engine):
    engine._scan_lawo()
    rid = only(engine).nmos_id
    engine.on_device = []
    engine._scan_lawo()
    assert not engine.receivers.receivers
    assert any(url.endswith("/receivers/" + rid) for url in engine.deleted)


def test_a_device_that_does_not_answer_keeps_its_receivers(engine, monkeypatch):
    engine._scan_lawo()

    def silent(host, port):
        raise OSError("timed out")
    monkeypatch.setattr(engine.lawo, "read", silent)
    engine._scan_lawo()
    assert len(engine.receivers.receivers) == 1


def test_removing_the_device_removes_its_receivers(engine):
    engine._scan_lawo()
    engine.config["lawo_devices"] = []
    engine._scan_lawo()
    assert not engine.receivers.receivers


def test_deleting_in_the_gui_deletes_on_the_device(engine, monkeypatch):
    engine._scan_lawo()
    gone = []
    monkeypatch.setattr(engine.lawo, "delete_receiver", lambda *a: gone.append(a) or (True, "ok"))
    assert engine.remove_receiver(only(engine).nmos_id)
    assert gone == [("192.168.97.130", 9000, "strm0", "Receiver_01")]
    assert not engine.receivers.receivers


def test_a_new_label_on_the_device_renames_the_receiver(engine):
    engine._scan_lawo()
    engine.on_device = [receiver(label="Monitor")]
    engine._scan_lawo()
    rx = only(engine)
    assert rx.label == "Monitor" and posted(engine, rx.nmos_id)["label"] == "Monitor"


def test_an_output_the_device_does_not_have_is_refused_here(engine, monkeypatch):
    made = []
    monkeypatch.setattr(engine.lawo, "create_receiver", lambda *a, **k: made.append(a) or (True, "ok"))
    ok, msg = engine.create_lawo_receiver("192.168.97.130", 9000, "Monitor", "line0", 4, 2)
    assert not ok and "4 outputs" in msg and not made
    ok, msg = engine.create_lawo_receiver("192.168.97.130", 9000, "Monitor 3/4", "line0", 3, 2)
    assert ok and made[0][2:7] == ("strm0", "Monitor_3_4", "line0", 3, 2)


def test_no_dante_command_and_no_dante_question_goes_to_a_lawo_receiver(engine):
    engine._scan_lawo()
    with engine.receivers.lock:
        ours = {rx.dante_device_ip for rx in engine.receivers.receivers.values()
                if rx.dante_device_ip}
    assert ours == set()                               # the scan asks none of them
    engine.receivers.devices_updated = 1.0
    engine._update_presence()
    assert engine._offline == set()


def test_lawo_receivers_are_in_the_lawo_tab_not_the_dante_tab(engine):
    engine.on_device = [receiver(SOURCE_SDP, 6)]
    engine._scan_lawo()
    state = ui_state.build(engine)
    assert state["dante"]["receivers"] == []
    (r,) = state["lawo"]["devices"][0]["receivers"]
    assert r["nmos_id"] == only(engine).nmos_id
    assert (r["active"], r["stream_health"], r["outputs"]) == (True, "connected",
                                                               ["line0/1", "line0/2"])


def test_health_words():
    assert lawo_mod.receiver_health(6) == "connected"
    assert lawo_mod.receiver_health(4, "No RTP Packets received!") == "no_audio"
    assert lawo_mod.receiver_health(0) == "none"


def test_the_delay_of_the_device_is_the_link_offset(engine):
    engine.on_device = [dict(receiver(), delay=144)]
    engine._scan_lawo()
    rid = only(engine).nmos_id
    assert engine.receivers.staged_view(rid)["transport_params"][0][
        "ext_link_offset_delay"] == 3000                     # 144 samples at 48 kHz


def test_a_staged_link_offset_is_written_to_the_device(engine, monkeypatch):
    engine.on_device = [dict(receiver(), delay=144)]
    engine._scan_lawo()
    rid = only(engine).nmos_id
    set_to = []
    monkeypatch.setattr(engine.lawo, "set_delay", lambda *a: set_to.append(a) or (True, "ok"))
    activate(engine, rid, transport_file={"data": SOURCE_SDP, "type": "application/sdp"},
             transport_params=[{"ext_link_offset_delay": 5000}])
    assert set_to == [("192.168.97.130", 9000, "strm0", "Receiver_01", 240, False)]
    assert engine.calls[-1][4] == SOURCE_SDP                 # ... and then connected
    activate(engine, rid, transport_file={"data": SOURCE_SDP, "type": "application/sdp"})
    assert len(set_to) == 1                                  # unchanged: not written again


def test_a_new_receiver_gets_three_milliseconds():
    assert lawo_mod.DEFAULT_DELAY == 144 and lawo_mod.delay_us(144) == 3000
    assert lawo_mod.delay_samples(3000) == 144


def test_an_unknown_preamp_setting_is_refused(engine):
    with pytest.raises(ValueError):
        engine.lawo.set_preamp("192.168.97.130", 9000, 1, "volume", 3)
