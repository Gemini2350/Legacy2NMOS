"""A Lawo device whose HOME address is the gateway reports itself on TCP 4222
(NATS). What it sends is what an A__mic8 (firmware 4.3.1.2) sent."""
import socket
import time

import pytest

from legacy2nmos import config as config_mod
from legacy2nmos import lawo_home
from legacy2nmos.config import Config
from legacy2nmos.engine import Engine

CONNECT = (b'CONNECT {"verbose":false,"pedantic":false,"tls_required":false,'
           b'"name":"ember-client","lang":"go","version":"1.45.0","protocol":1,"echo":true,'
           b'"headers":true,"no_responders":true}\r\nPING\r\n')
ALLOCATE = (b"SUB _INBOX.wiG9M9VORj8HoEQh4YV4OY.*  9\r\n"
            b"HPUB allocate.devices _INBOX.wiG9M9VORj8HoEQh4YV4OY.wcWJJIeT 120 158\r\n"
            b"NATS/1.0\r\nCtrlFlow: txreq: allocate.devices to legacy2nmos\r\n"
            b"PreflightID: false\r\nTicketID: #ember-client@lawo-a-mic-2\r\n\r\n"
            b"\x12$82293097-1390-3fcb-bcab-d2aa77e1b75c\r\n")


def test_what_the_device_says_about_itself():
    assert lawo_home.parse(CONNECT) == {"client": "ember-client"}
    assert lawo_home.parse(CONNECT + ALLOCATE) == {
        "client": "ember-client", "hostname": "lawo-a-mic-2",
        "device_id": "82293097-1390-3fcb-bcab-d2aa77e1b75c"}


def test_a_device_that_connects_is_reported_once_and_kept():
    seen = []
    listener = lawo_home.HomeListener(lambda *a: seen.append(a), print, port=0)
    listener.port = _free_port()
    assert listener.start()
    try:
        with socket.create_connection(("127.0.0.1", listener.port), timeout=3) as c:
            c.settimeout(3)
            assert c.recv(4096).startswith(b"INFO {")       # the server speaks first
            c.sendall(CONNECT)
            assert c.recv(64) == b"PONG\r\n"                 # ... and answers a PING
            c.sendall(ALLOCATE)
            c.sendall(ALLOCATE)                              # it asks again and again
            c.sendall(b"PING\r\n")
            assert c.recv(64) == b"PONG\r\n"
            _wait(lambda: seen)
        assert seen == [("127.0.0.1", "lawo-a-mic-2", "82293097-1390-3fcb-bcab-d2aa77e1b75c")]
    finally:
        listener.stop()


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(config_mod, "config_dir", lambda: str(tmp_path))
    e = Engine(Config({"auto_registrar": False}))
    e.answers = True
    monkeypatch.setattr(e.lawo, "_probe", lambda entry: (e.answers, "connected"))
    monkeypatch.setattr(e.lawo, "identity", lambda host, port: {"role": "Lawo-a-Mic-2"})
    monkeypatch.setattr(e.lawo, "on_change", lambda: None)
    return e


def test_a_device_that_reports_itself_is_added(engine):
    assert engine._lawo_reported("192.168.97.130", "lawo-a-mic-2", "8229")
    (d,) = engine.config["lawo_devices"]
    assert (d["host"], d["port"]) == ("192.168.97.130", 9000)
    assert not engine._lawo_reported("192.168.97.130", "lawo-a-mic-2", "8229")   # once
    assert len(engine.config["lawo_devices"]) == 1


def test_a_device_known_by_its_name_is_not_added_twice(engine):
    engine.config["lawo_devices"].append({"host": "lawo-a-mic-2", "port": 9000,
                                          "label": "Stage", "ip": "192.168.97.130"})
    assert not engine._lawo_reported("192.168.97.130", "lawo-a-mic-2")
    assert len(engine.config["lawo_devices"]) == 1


def test_a_device_without_ember_is_not_added(engine):
    engine.answers = False
    assert not engine._lawo_reported("192.168.97.140", "something-else")
    assert engine.config["lawo_devices"] == []


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(done, timeout=3.0):
    end = time.time() + timeout
    while not done() and time.time() < end:
        time.sleep(0.02)
