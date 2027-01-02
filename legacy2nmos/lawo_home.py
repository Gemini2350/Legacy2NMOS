"""Lawo devices that report themselves: the HOME address.

A Lawo device can be given the address of a HOME server. It then connects to
that address on TCP 4222 and speaks NATS, unencrypted and without a login
(seen from an A__mic8, firmware 4.3.1.2):

    <- INFO {...}                                  (the server speaks first)
    -> CONNECT {"name":"ember-client","lang":"go",...}
    -> PING, SUB update.auth..., SUB get.enrolment.info
    -> HPUB allocate.devices <inbox> ...
         TicketID: #ember-client@lawo-a-mic-2      (its host name)
         <protobuf: the device's id as a UUID string>

With the gateway's address entered there, the device finds the gateway by
itself — across subnets, without mDNS. This is NOT a HOME server: the request
to be allocated is never answered (the device keeps asking every few seconds,
as it does when no server is there at all). The gateway only takes the address
the connection comes from and the name, and adds the device as a Lawo device.
"""
import json
import re
import socket
import threading

PORT = 4222

_INFO = b"INFO " + json.dumps({
    "server_id": "LEGACY2NMOS", "server_name": "legacy2nmos", "version": "2.10.7",
    "proto": 1, "host": "0.0.0.0", "port": PORT, "headers": True,
    "max_payload": 1048576}).encode() + b"\r\n"

_TICKET = re.compile(rb"TicketID: #[^@\r\n]*@([^\r\n]+)")
_UUID = re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def parse(data):
    """What a device said about itself in what it sent so far:
    {"client", "hostname", "device_id"} — each only when it was in there."""
    found = {}
    connect = re.search(rb"CONNECT (\{[^\r\n]*\})", data)
    if connect:
        try:
            found["client"] = str(json.loads(connect.group(1)).get("name") or "")
        except ValueError:
            pass
    at = data.find(b"HPUB allocate.devices ")
    if at >= 0:
        ticket = _TICKET.search(data, at)
        if ticket:
            found["hostname"] = ticket.group(1).decode("utf-8", "replace").strip()
        uuid = _UUID.search(data, at)
        if uuid:
            found["device_id"] = uuid.group(0).decode()
    return found


class HomeListener:
    """Listens where a Lawo device looks for its HOME server and reports every
    device that turns up: on_device(ip, hostname, device_id)."""

    def __init__(self, on_device, log, port=PORT):
        self.on_device = on_device
        self.log = log
        self.port = port
        self._sock = None
        self._running = False

    def start(self):
        if self._running:
            return True
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", self.port))
            sock.listen(16)
            sock.settimeout(1.0)
        except OSError as e:
            self.log(f"Lawo: cannot listen on TCP {self.port} for devices that report "
                     f"themselves — {e}")
            return False
        self._sock, self._running = sock, True
        threading.Thread(target=self._accept, daemon=True, name="lawohome").start()
        return True

    def stop(self):
        self._running = False
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _accept(self):
        sock = self._sock
        while self._running:
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn, addr[0]), daemon=True,
                             name="lawohome-" + addr[0]).start()

    def _serve(self, conn, ip):
        """Keep the connection of one device: answer its PINGs so that it stays
        (it would otherwise come back every two seconds), and say who it is as
        soon as it has said so."""
        said, data, reported = {}, b"", False
        try:
            conn.settimeout(1.0)
            conn.sendall(_INFO)
            while self._running:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                if b"PING\r\n" in chunk:
                    conn.sendall(b"PONG\r\n")
                if reported:
                    continue                    # nothing more is read from it
                data = (data + chunk)[-16384:]
                said.update(parse(data))
                if "hostname" in said:
                    reported = True
                    data = b""
                    try:
                        self.on_device(ip, said["hostname"], said.get("device_id", ""))
                    except Exception as e:  # noqa: BLE001 — the listener goes on
                        self.log(f"Lawo: device {ip} reported itself, not added — {e}")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

