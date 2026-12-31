"""Preamp control of a Neutrik NA2-IO-DPRO (gain, 80 Hz high-pass, +48 V,
MIC/LINE). This is NOT Dante: the device has a second network address for it
and speaks an OCA-like protocol (AES70 framing, but little-endian) over TCP.

From Gain.pcapng (Neutrik's DPRO Controller, 2026-12-31):

  The device announces the address by mDNS as `_oca._tcp`, instance name = its
  Dante host name ("NA2-DPRO-0ca5c7"), TXT "IPv4 Address=192.168.97.119:49280".
  Its Dante address was 192.168.97.120, its MAC there ...c7, here ...c9.

  PDU:      3b | version u16 = 1 | size u32 (all but the 3b) | type u8 | count u16
            types: 1 command, 2 notification (levels, ~10/s), 3 response,
            4 keep-alive (the device sends one every 2 s; body = u16 seconds)
  command:  size u32 = 18 | handle u32 | object u32 | method u32 | 01 | value u8
  response: size u32 = 11 | handle u32 | status u8 (0 = ok) | 01 | value u8

  object  = 01 <channel> 00 <parameter>  (0x01010004 = gain of channel 1);
            the controller sends the object number as the handle too
  parameter 1 = 80 Hz high-pass (0/1, method 4)
            4 = gain (method 5); seen 0x00..0x12, the knob goes to 67 —
                taken as dB, not confirmed
            3 = +48 V phantom power (0/1, method 4; the device takes about
                0.35 s to answer)
            8 = MIC/LINE (0 = MIC, 1 = LINE, method 4)
            3 and 8 told apart by Gain2.pcapng (first MIC/LINE on both
            channels, both left on MIC, then +48 V on both, both left off).

  Pad (Pad.pcapng, both inputs: out, in, out): parameter 2 (0/1, 1 = pad in,
  method 4). That capture also starts with the TCP connection: the controller
  sends its first command right after the handshake, there is no login. Its
  first requests go to other objects; none of them reads a gain or a switch.

  Outputs (Ausgang.pcapng, output 1 only; the object is numbered like an
  input's, 01 <channel> 00 <parameter>):
  parameter 5 = mute (0/1, 1 = muted, method 4)
            7 = level (method 6); seen 0x04, 0xb7, 0xe5, 0xff while the fader
                was moved up. 0xff is taken as the top; what the steps are in
                dB is NOT known. Output 2 is unverified.

NOT in the capture: how the connection starts (it was already open) and how
the current values are read. set_value opens a connection, sends the one
command and waits for its response — whether the device wants more than that
on a fresh connection is not known. LIVE UNVERIFIED.
"""
from __future__ import annotations

import re
import socket
import struct
import time

DEFAULT_PORT = 49280

SYNC = 0x3B
COMMAND, NOTIFICATION, RESPONSE, KEEPALIVE = 1, 2, 3, 4

HIGHPASS = 1
PAD = 2
PHANTOM = 3
GAIN = 4
MUTE = 5            # output
OUT_LEVEL = 7       # output
LINE = 8
GAIN_MAX = 67
OUT_LEVEL_MAX = 255
_METHOD = {HIGHPASS: 4, PAD: 4, PHANTOM: 4, GAIN: 5, LINE: 4, MUTE: 4, OUT_LEVEL: 6}
_MAX = {GAIN: GAIN_MAX, OUT_LEVEL: OUT_LEVEL_MAX}


def object_number(channel: int, parameter: int) -> int:
    return 0x01000000 | channel << 16 | parameter


def _pdu(kind: int, body: bytes) -> bytes:
    return bytes([SYNC]) + struct.pack("<HIBH", 1, 9 + len(body), kind, 1) + body


def build_set(channel: int, parameter: int, value: int) -> bytes:
    """Set the gain (0..67) or a switch (0/1: high-pass, pad, +48 V, LINE
    instead of MIC) of an input channel, or the mute (0/1) or level (0..255) of an
    output channel."""
    if parameter not in _METHOD:
        raise ValueError("no such parameter")
    if not 1 <= channel <= 255:
        raise ValueError("channel must be 1..255")
    if not 0 <= value <= _MAX.get(parameter, 1):
        raise ValueError("value out of range")
    number = object_number(channel, parameter)
    return _pdu(COMMAND, struct.pack("<IIIIBB", 18, number, number,
                                     _METHOD[parameter], 1, value))


def split(buffer: bytes):
    """-> ([(type, body)], rest): the whole PDUs at the start of a TCP stream."""
    out = []
    while len(buffer) >= 10 and buffer[0] == SYNC:
        size, kind = struct.unpack_from("<IB", buffer, 3)
        if size < 9 or len(buffer) < size + 1:
            break
        out.append((kind, buffer[10:size + 1]))
        buffer = buffer[size + 1:]
    return out, buffer


def parse_response(body: bytes):
    """-> (handle, status, values) of a response body, None if it is not one."""
    if len(body) < 10:
        return None
    size, handle, status, count = struct.unpack_from("<IIBB", body)
    return handle, status, body[10:10 + count]


_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


def parse_address(text: str):
    """"host", "host:port" -> (host, port); a host name or an IPv4 address,
    without a port the one the device announced in the capture (49280)."""
    host, sep, port = (text or "").strip().rpartition(":")
    if not sep:
        host, port = port, str(DEFAULT_PORT)
    if not _HOST_RE.match(host) or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("address must be a host name or IP address, optionally with :port")
    return host, int(port)


def set_value(host: str, port: int, channel: int, parameter: int, value: int,
              timeout: float = 3.0):
    """Send one set command and wait for its response. -> (ok, message)."""
    command = build_set(channel, parameter, value)
    handle = object_number(channel, parameter)
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(command)
            deadline, buffer = time.time() + timeout, b""
            while time.time() < deadline:
                s.settimeout(max(0.05, deadline - time.time()))
                data = s.recv(4096)
                if not data:
                    return False, "the device closed the connection"
                pdus, buffer = split(buffer + data)
                for kind, body in pdus:
                    answer = parse_response(body) if kind == RESPONSE else None
                    if answer and answer[0] == handle:
                        if answer[1] == 0:
                            return True, "ok"
                        return False, f"the device refused (status {answer[1]})"
    except socket.timeout:
        pass
    except OSError as e:
        return False, f"{host}:{port}: {e}"
    return False, f"{host}:{port} did not answer the command"
