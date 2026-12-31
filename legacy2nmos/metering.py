"""Signal presence per Dante channel (what Dante Controller shows as the
speaker icon), from the devices' metering stream.

Two sources, depending on the device family:
- subscription (Neutrik NA2): every few seconds each device is asked to send
  its levels to our socket; the request doubles as keep-alive.
- heartbeat (AVIO): the device multicasts its levels by itself about once a
  second; we only listen.
Only the latest levels per device are kept.
"""
from __future__ import annotations

import socket
import threading
import time

from . import dante

KEEPALIVE = 3.0        # s between subscription refreshes (Dante Controller: ~3)
FRESH = 3.0            # s after which levels count as unknown


class Metering:
    def __init__(self, get_devices, log=lambda msg: None):
        self._get_devices = get_devices      # -> iterable of (ip, name, tx, rx)
        self._log = log
        self._lock = threading.Lock()
        self._levels = {}                    # ip -> (timestamp, tx, rx)
        self._running = False
        self._sock = None
        self._seq = 0
        self._threads = []

    def start(self):
        if self._running:
            return
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind(("0.0.0.0", 0))
            self._sock.settimeout(0.5)
        except OSError as e:
            self._log(f"Dante metering unavailable: {e}")
            return
        self._running = True
        self._threads = [threading.Thread(target=self._receive, daemon=True, name="meter-rx"),
                         threading.Thread(target=self._subscribe, daemon=True, name="meter-sub"),
                         threading.Thread(target=self._heartbeats, daemon=True, name="meter-hb")]
        for t in self._threads:
            t.start()

    def stop(self):
        if not self._running:
            return
        self._running = False
        for t in self._threads:
            t.join(timeout=2)
        self._request_all(enable=False)
        try:
            self._sock.close()
        except OSError:
            pass
        with self._lock:
            self._levels.clear()

    # -- threads ---------------------------------------------------------

    def _request_all(self, enable=True):
        port = self._sock.getsockname()[1]
        for ip, name, *_ in list(self._get_devices()):
            try:
                self._seq += 1
                pkt = dante.build_metering(name, dante.local_ip_for(ip), port,
                                           dante.host_mac(ip), self._seq, enable)
                self._sock.sendto(pkt, (ip, dante.METERING_PORT))
            except (OSError, ValueError):
                continue

    def _subscribe(self):
        while self._running:
            self._request_all()
            end = time.time() + KEEPALIVE
            while self._running and time.time() < end:
                time.sleep(0.25)

    def _receive(self):
        while self._running:
            try:
                data, (ip, _) = self._sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = dante.parse_metering(data)
            if parsed:
                with self._lock:
                    self._levels[ip] = (time.time(), parsed[0], parsed[1])

    def _heartbeats(self):
        """Listen to the devices' heartbeats for the levels AVIOs put in them."""
        import struct
        import ifaddr
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except (AttributeError, OSError):
                pass
            sock.bind(("0.0.0.0", dante.HEARTBEAT_PORT))
            group = socket.inet_aton(dante.HEARTBEAT_GROUP)
            addresses = [ip.ip for a in ifaddr.get_adapters() for ip in a.ips
                         if isinstance(ip.ip, str) and not ip.ip.startswith("127.")]
            joined = 0
            for addr in addresses or [None]:
                iface = socket.inet_aton(addr) if addr else struct.pack("=I", socket.INADDR_ANY)
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + iface)
                    joined += 1
                except OSError:
                    pass
            if not joined:
                raise OSError("could not join the heartbeat group")
            sock.settimeout(0.5)
        except OSError as e:
            self._log(f"Dante heartbeat metering unavailable: {e}")
            return
        counts, counts_at = {}, 0.0
        while self._running:
            try:
                data, (ip, _) = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if time.time() - counts_at > 5:        # channel counts per device
                counts = {d[0]: (d[2], d[3]) for d in self._get_devices()}
                counts_at = time.time()
            if ip not in counts:
                continue
            parsed = dante.parse_heartbeat_levels(data, *counts[ip])
            if parsed:
                with self._lock:
                    self._levels[ip] = (time.time(), parsed[0], parsed[1])
        sock.close()

    def feed_heartbeat(self, ip, data):
        """A heartbeat that arrived elsewhere — by unicast on the status
        channel, which is how one from another subnet gets here."""
        counts = next(((d[2], d[3]) for d in self._get_devices() if d[0] == ip), None)
        if not counts:
            return
        parsed = dante.parse_heartbeat_levels(data, *counts)
        if parsed:
            with self._lock:
                self._levels[ip] = (time.time(), parsed[0], parsed[1])

    # -- queries ---------------------------------------------------------

    def decibels(self):
        """-> {device ip: {"tx": [...], "rx": [...]}} for every device that
        reported recently: the level of each channel in dBFS (0 = full scale),
        None for silence."""
        now = time.time()
        with self._lock:
            entries = {ip: e for ip, e in self._levels.items() if now - e[0] <= FRESH}
        return {ip: {"tx": [dante.level_db(v) for v in tx],
                     "rx": [dante.level_db(v) for v in rx]}
                for ip, (_, tx, rx) in entries.items()}

    def levels(self, ip):
        """-> (tx_levels, rx_levels) if the device reported recently, else None."""
        with self._lock:
            entry = self._levels.get(ip)
        if not entry or time.time() - entry[0] > FRESH:
            return None
        return entry[1], entry[2]

    def signal(self, ip, direction, channels=None):
        """Is there signal on the given channels (1-based; None = any channel)?
        True / False, or None when the device does not report levels."""
        lv = self.levels(ip)
        if lv is None:
            return None
        values = lv[0] if direction == "tx" else lv[1]
        if channels:
            values = [values[c - 1] for c in channels if 1 <= c <= len(values)]
        if not values:
            return None
        return any(dante.level_db(v) is not None for v in values)
