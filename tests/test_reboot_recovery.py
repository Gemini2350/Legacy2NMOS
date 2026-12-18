"""Re-activate all receivers of a device that came back online."""
from legacy2nmos import config as config_mod
from legacy2nmos import dante
from legacy2nmos.dante_devices import DanteDevice
from legacy2nmos.receivers import LINK_OFFSET, ReceiverManager

SDP1 = ("v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=A\r\nc=IN IP4 239.69.1.1/32\r\n"
        "t=0 0\r\nm=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")
SDP2 = ("v=0\r\no=- 1 1 IN IP4 10.0.0.3\r\ns=B\r\nc=IN IP4 239.55.2.2/32\r\n"
        "t=0 0\r\nm=audio 5004 RTP/AVP 97\r\na=rtpmap:97 L24/48000/2\r\n")


def test_reactivates_all_receivers_after_a_device_came_back(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    rx1 = rm.add("A", "10.0.0.5", 1, 2)
    rx2 = rm.add("B", "10.0.0.5", 3, 2)
    # fake the device's control answers so _activate succeeds
    monkeypatch.setattr(dante, "send", lambda ip, pkt, **kw: pkt[:8] + b"\x00\x01")
    monkeypatch.setattr(dante, "read_aes67_prefix", lambda ip, **kw: 69)
    monkeypatch.setattr(dante, "set_aes67_prefix", lambda ip, p: True)
    monkeypatch.setattr(dante, "read_aes67_latency", lambda ip, **kw: None)
    monkeypatch.setattr(dante, "set_aes67_latency", lambda ip, ns, **kw: None)

    def take(rid, sdp):
        rm.patch_staged(rid, {"master_enable": True,
                              "activation": {"mode": "activate_immediate"},
                              "transport_file": {"data": sdp, "type": "application/sdp"}})
    take(rx1.nmos_id, SDP1)
    take(rx2.nmos_id, SDP2)
    assert rm.state[rx1.nmos_id]["summary"]["active"]
    assert rm.state[rx2.nmos_id]["summary"]["active"]

    # first scan: device is there
    def scan(reachable):
        return [DanteDevice(name="AVIO", ip="10.0.0.5", aes67_enabled=True,
                            reachable=reachable)]
    from legacy2nmos import dante_devices
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: scan(True))
    rm.refresh_devices()
    takes_before = (rm.state[rx1.nmos_id]["last_activation"],
                    rm.state[rx2.nmos_id]["last_activation"])
    # device vanishes
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: scan(False))
    rm.refresh_devices()
    # device comes back -> BOTH receivers are re-activated
    monkeypatch.setattr(dante_devices, "discover_aes67_devices", lambda: scan(True))
    rm.refresh_devices()
    takes_after = (rm.state[rx1.nmos_id]["last_activation"],
                   rm.state[rx2.nmos_id]["last_activation"])
    assert takes_after[0] > takes_before[0]
    assert takes_after[1] > takes_before[1]
    # the connections are still bound to their original addresses
    assert rm.state[rx1.nmos_id]["summary"]["mcast"] == "239.69.1.1"
    assert rm.state[rx2.nmos_id]["summary"]["mcast"] == "239.55.2.2"


def test_does_not_reactivate_when_the_device_was_reachable_all_along(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    rx = rm.add("A", "10.0.0.5", 1, 2)
    monkeypatch.setattr(dante, "send", lambda ip, pkt, **kw: pkt[:8] + b"\x00\x01")
    monkeypatch.setattr(dante, "read_aes67_prefix", lambda ip, **kw: 69)
    monkeypatch.setattr(dante, "set_aes67_prefix", lambda ip, p: True)
    monkeypatch.setattr(dante, "read_aes67_latency", lambda ip, **kw: None)
    monkeypatch.setattr(dante, "set_aes67_latency", lambda ip, ns, **kw: None)
    rm.patch_staged(rx.nmos_id, {"master_enable": True,
                                  "activation": {"mode": "activate_immediate"},
                                  "transport_file": {"data": SDP1, "type": "application/sdp"}})
    from legacy2nmos import dante_devices
    monkeypatch.setattr(dante_devices, "discover_aes67_devices",
                        lambda: [DanteDevice(name="AVIO", ip="10.0.0.5",
                                             aes67_enabled=True, reachable=True)])
    rm.refresh_devices()
    t = rm.state[rx.nmos_id]["last_activation"]
    rm.refresh_devices()         # another scan, device still there
    assert rm.state[rx.nmos_id]["last_activation"] == t     # not re-activated


def test_does_not_reactivate_when_subscription_is_still_there(tmp_path, monkeypatch):
    """A device that briefly went silent but kept its Dante subscription (status
    non-zero on the receiver's channels) is left alone — re-activating would
    interrupt the running audio."""
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    rm = ReceiverManager(config_mod.Config({"auto_registrar": False}), lambda m: None)
    rx = rm.add("A", "10.0.0.5", 1, 2)
    monkeypatch.setattr(dante, "send", lambda ip, pkt, **kw: pkt[:8] + b"\x00\x01")
    monkeypatch.setattr(dante, "read_aes67_prefix", lambda ip, **kw: 69)
    monkeypatch.setattr(dante, "set_aes67_prefix", lambda ip, p: True)
    monkeypatch.setattr(dante, "read_aes67_latency", lambda ip, **kw: None)
    monkeypatch.setattr(dante, "set_aes67_latency", lambda ip, ns, **kw: None)
    rm.patch_staged(rx.nmos_id, {"master_enable": True,
                                  "activation": {"mode": "activate_immediate"},
                                  "transport_file": {"data": SDP1, "type": "application/sdp"}})

    def scan(reachable, with_subs):
        statuses = {1: 10, 2: 10} if with_subs else {1: 0, 2: 0}
        return [DanteDevice(name="AVIO", ip="10.0.0.5", aes67_enabled=True,
                            reachable=reachable, rx_status=statuses)]
    from legacy2nmos import dante_devices

    monkeypatch.setattr(dante_devices, "discover_aes67_devices",
                        lambda: scan(True, True))
    rm.refresh_devices()
    t = rm.state[rx.nmos_id]["last_activation"]
    # device disappears then comes back, and its subscription is still there
    monkeypatch.setattr(dante_devices, "discover_aes67_devices",
                        lambda: scan(False, False))
    rm.refresh_devices()
    monkeypatch.setattr(dante_devices, "discover_aes67_devices",
                        lambda: scan(True, True))
    rm.refresh_devices()
    assert rm.state[rx.nmos_id]["last_activation"] == t      # not re-activated
    # a second cycle where the subscription is gone -> re-activated
    monkeypatch.setattr(dante_devices, "discover_aes67_devices",
                        lambda: scan(False, False))
    rm.refresh_devices()
    monkeypatch.setattr(dante_devices, "discover_aes67_devices",
                        lambda: scan(True, False))
    rm.refresh_devices()
    assert rm.state[rx.nmos_id]["last_activation"] > t
