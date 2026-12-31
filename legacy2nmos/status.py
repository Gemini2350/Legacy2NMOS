"""The Dante status channel by unicast.

A Dante device multicasts its status — clock status, AES67 state, "my
configuration changed" — to 224.0.0.231:8702. That group is link-local, so a
gateway in another subnet never hears it. But a device also sends the same
messages by unicast to whoever subscribes to its status channel on the control
port (see dante.build_subscription); the subscription lasts 15-45 s, so it is
renewed every few seconds.

The same goes for the heartbeats on 224.0.0.233:8708, which carry the late
packet counts: they are subscribed to alongside (channel 8) and arrive on the
same socket.

This is what makes clock status, AES67 state and change notifications work
across subnets. Devices in our own subnet are subscribed too: their messages
then arrive twice (multicast and unicast), which is harmless, and the gateway
no longer depends on multicast reaching it.
"""
from __future__ import annotations

import socket
import threading
import time

from . import dante

RENEW = 10.0           # s between renewals (a subscription lasts at least 15 s)


class StatusChannel:
    def __init__(self, get_devices, on_packet, log=lambda msg: None):
        self._get_devices = get_devices      # -> iterable of (ip, name)
        self._on_packet = on_packet          # fn(device ip, packet)
        self._log = log
        self._running = False
        self._sock = None
        self._seq = 0
        self._threads = []
        self._heard = set()                  # device ips that delivered by unicast
        self.on_heartbeat = lambda ip, data: None    # fn(device ip, heartbeat)

    def start(self):
        if self._running:
            return
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind(("0.0.0.0", 0))
            self._sock.settimeout(0.5)
        except OSError as e:
            self._log(f"Dante status channel unavailable: {e}")
            return
        self._running = True
        self._heard = set()
        self._threads = [threading.Thread(target=self._receive, daemon=True, name="status-rx"),
                         threading.Thread(target=self._subscribe, daemon=True, name="status-sub")]
        for t in self._threads:
            t.start()

    def stop(self):
        if not self._running:
            return
        self._running = False
        for t in self._threads:
            t.join(timeout=2)
        try:
            self._sock.close()       # subscriptions run out by themselves
        except OSError:
            pass

    def delivers(self, ip) -> bool:
        """Has this device sent us a status message by unicast?"""
        return ip in self._heard

    # -- threads ---------------------------------------------------------

    def renew(self):
        """Subscribe to every device's status channel, then ask each for its
        clock status and AES67 state (and once for its manufacturer and model)
        — the answers come back on the channel."""
        port = self._sock.getsockname()[1]
        devices = list(self._get_devices())
        asked = []
        for ip, name in devices:
            try:
                self._seq = (self._seq + 1) & 0xFFFF
                mac = dante.host_mac(ip)
                for channel in (dante.CHANNEL_STATUS, dante.CHANNEL_HEARTBEAT):
                    self._seq = (self._seq + 1) & 0xFFFF
                    self._sock.sendto(
                        dante.build_subscription(name, dante.local_ip_for(ip), port, mac,
                                                 self._seq, channel),
                        (ip, dante.METERING_PORT))
                asked.append((ip, mac))
            except (OSError, ValueError):
                continue
        time.sleep(0.3)              # let the devices take the subscription first
        for ip, mac in asked:
            try:
                self._sock.sendto(dante.build_probe_clock(mac), (ip, dante.SETTINGS_PORT))
                self._sock.sendto(dante.build_probe_aes67(mac), (ip, dante.SETTINGS_PORT))
                if ip not in dante.MODEL_INFO:       # manufacturer / model: once
                    self._sock.sendto(dante.build_probe_model(mac), (ip, dante.SETTINGS_PORT))
            except OSError:
                continue

    def _subscribe(self):
        while self._running:
            self.renew()
            end = time.time() + RENEW
            while self._running and time.time() < end:
                time.sleep(0.25)

    def _receive(self):
        while self._running:
            try:
                data, (ip, _) = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if data[:2] == b"\xff\xfe":      # heartbeat: late packet counts
                dante.note_heartbeat(ip, data)
                try:
                    self.on_heartbeat(ip, data)      # it carries the levels too
                except Exception:  # noqa: BLE001 — one bad packet must not end the thread
                    pass
                continue
            if data[:2] != b"\xff\xff":      # 0x1200: the subscription's own answer
                continue
            if ip not in self._heard:
                self._heard.add(ip)
                self._log(f"Dante status channel: {ip} delivers by unicast")
            try:
                self._on_packet(ip, data)
            except Exception as e:  # noqa: BLE001 — one bad packet must not end the thread
                self._log(f"Dante status packet from {ip} failed: {e}")
