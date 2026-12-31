"""Dante-Steuerprotokoll: Kommando-Builder (Reverse Engineering aus pcap-Captures).

Quelle: Dante.pcapng / dante2.pcapng / Dante3.pcapng. Protokoll 0x2809 (AES67),
Port 4440 (ARC). Ansatz: Template-and-Patch -- unverstandene Bytes bleiben wie im
Original.

Feldkarte 0x3201 (112 B) "Quellkanal -> Ziel-Dante-Kanal mappen":
     @4:6    Transaction-ID
     @52:54  Kanalzahl des Streams (SDP rtpmap)  [bestaetigt: 8 bei L24/48000/8]
     @68:72  Source-IP (Sender, unicast)          [bestaetigt]
     @74:80  SDP-Session-ID (o=-Zeile, 48 Bit)    [bestaetigt via 8ch.pcapng]
     @96:98  Ziel-Dante-RX-Kanal                  [BESTAETIGT via Dante3.pcapng]
     @102    Quell-Stream-Kanal (1 Byte)          [bestaetigt: 1..6 beobachtet]
     @106:108 RTP-Port                            [bestaetigt]
     @108:112 Multicast-Adresse                   [bestaetigt]

@52:54 sagt dem Geraet, wie viele Kanaele im RTP-Paket verschachtelt sind. Ein
falscher Wert verteilt die Samples falsch: verzerrter Ton (bis v1.24.0 stand dort
immer 2, Mono-Streams klangen darum verzerrt).

0x3410 (28 B) "Flow-Bindung": @20:22 Ziel-Dante-RX-Kanal [HYPOTHESE]. In
Dante3.pcapng tauchte 0x3410 nicht auf (nur 0x3400-Queries), die Rolle des Bind
ist damit weiter offen; wir senden ihn wie in der funktionierenden ch1-Sequenz.
"""
from __future__ import annotations

import re
import socket
import threading

ARC_PORT = 4440
# A device may announce another control port in its mDNS record
# (_netaudio-arc._udp); every command to it then goes there.
ARC_PORTS: dict = {}          # device ip -> announced control port, if not 4440


def arc_port(device_ip: str) -> int:
    return ARC_PORTS.get(device_ip, ARC_PORT)


def note_arc_port(device_ip: str, port) -> None:
    if port and port != ARC_PORT:
        ARC_PORTS[device_ip] = int(port)
    else:
        ARC_PORTS.pop(device_ip, None)

TPL_3201 = bytes.fromhex(
    "280900700020320100000101001000000000420200000000000000000001000000"
    "000068000000000000000000030040000000000002006000000000000000001000"
    "000bc0a80164000000000001e2400000000000000000000000000000000000010002"
    "000001000802138cef010101"
)
# 0x3410 bind: 36-byte form from the real Dante Controller stereo capture
# (rx_stereo.pcap). @20:22 = target Dante RX channel. One bind per channel.
TPL_3410 = bytes.fromhex(
    "2809002400203410000000000000000008000201000100030000000000000000"
    "00000000"
)
assert len(TPL_3201) == 112 and len(TPL_3410) == 36

O_TXID, O_SRC, O_STREAMCH, O_PORT, O_MCAST = 4, 68, 102, 106, 108
O_DESTCH = 96                        # 16-bit dest Dante RX channel in 0x3201
O_TXID2, O_DANTECH = 4, 20           # 0x3410 target channel @20:22
O_STREAMCHS = 52                     # 16-bit channel count of the stream in 0x3201
O_SESSION = 74                       # 6-byte SDP o= session id in 0x3201 (Controller capture)


def build_bind(dante_channel: int, txid: int = 0x20) -> bytes:
    """0x3410: bindet einen Ziel-Dante-RX-Kanal (ein Bind pro Kanal)."""
    p = bytearray(TPL_3410)
    p[O_TXID2:O_TXID2 + 2] = txid.to_bytes(2, "big")
    p[O_DANTECH:O_DANTECH + 2] = dante_channel.to_bytes(2, "big")
    return bytes(p)


def build_map_channel(source_ip: str, multicast_ip: str, rtp_port: int,
                      stream_channel: int, dante_channel: int = 1,
                      txid: int = 0x20, *, stream_channels: int,
                      session_id: int | None = None) -> bytes:
    """0x3201: mappt einen Quell-Stream-Kanal auf einen Ziel-Dante-RX-Kanal.
    stream_channels = Kanalzahl des ganzen Streams laut SDP.
    session_id = SDP o= session id (6 Byte @74:80). Dante Controller schreibt
    sie dort; ohne sie bleibt der Template-Wert aus den alten Captures."""
    if not 1 <= stream_channels <= 0xFFFF:
        raise ValueError("stream_channels muss 1..65535 sein")
    p = bytearray(TPL_3201)
    if session_id is not None:
        if not 0 <= session_id < 1 << 48:
            raise ValueError("session_id muss 0..2^48-1 sein")
        p[O_SESSION:O_SESSION + 6] = session_id.to_bytes(6, "big")
    p[O_STREAMCHS:O_STREAMCHS + 2] = stream_channels.to_bytes(2, "big")
    p[O_TXID:O_TXID + 2] = txid.to_bytes(2, "big")
    p[O_SRC:O_SRC + 4] = socket.inet_aton(source_ip)
    if not 0 <= stream_channel <= 0xFF:
        raise ValueError("stream_channel muss 0..255 sein")
    if not 1 <= dante_channel <= 0xFFFF:
        raise ValueError("dante_channel muss 1..65535 sein")
    p[O_STREAMCH] = stream_channel
    p[O_DESTCH:O_DESTCH + 2] = dante_channel.to_bytes(2, "big")
    p[O_PORT:O_PORT + 2] = rtp_port.to_bytes(2, "big")
    p[O_MCAST:O_MCAST + 4] = socket.inet_aton(multicast_ip)
    return bytes(p)


def build_clear_channel(dante_channel: int, txid: int = 0x20) -> bytes:
    """Unsubscribe a Dante RX channel = the 0x3410 bind on its own, with no
    following 0x3201 map. Confirmed via unsubscribe_avio.pcapng: Dante Controller
    sends ONLY the bind (byte-identical to the subscribe bind) and the channel's
    subscription status drops to empty. The bind clears the channel; a map would
    re-assign a source."""
    return build_bind(dante_channel, txid)


def build_unsubscribe(dante_channel: int, txid: int = 0x20) -> bytes:
    """0x3014 (proto 0x27ff): the standard Dante "remove subscription" for one RX
    channel. Works on every device family tested (AVIO and Neutrik both ack and
    drop to status 0), unlike the AES67 bind which Neutrik rejects with 0x0030."""
    return (b"\x27\xff\x00\x10" + txid.to_bytes(2, "big") + b"\x30\x14\x00\x00"
            + b"\x00\x01\x00\x00" + dante_channel.to_bytes(2, "big"))


def acked(resp, opcode: int) -> bool:
    """True iff the device echoed the opcode with the success word 0x0001.
    An opcode echo alone is not enough: a rejected command comes back as a
    10-byte stub with an error code (e.g. `2809 000a <txid> 3410 0030`)."""
    return bool(resp and len(resp) >= 10
                and resp[6:8] == opcode.to_bytes(2, "big")
                and resp[8:10] == b"\x00\x01")


def clear_subscription(device_ip: str, dante_channel: int, txid: int = 0x20,
                       timeout: float = 2.0) -> bool:
    """Unsubscribe one RX channel; True iff the device confirmed it. Uses the
    standard 0x3014 and falls back to the AES67 bind (what Dante Controller
    sends to an AVIO) if a device does not take it."""
    if acked(send(device_ip, build_unsubscribe(dante_channel, txid), timeout=timeout),
             0x3014):
        return True
    return acked(send(device_ip, build_clear_channel(dante_channel, txid),
                      timeout=timeout), 0x3410)


def strip_txid(pkt: bytes) -> bytes:
    """Transaction-ID auf 0 setzen -- fuer stabile Byte-Vergleiche."""
    b = bytearray(pkt)
    b[O_TXID:O_TXID + 2] = b"\x00\x00"
    return bytes(b)


# ---------------------------------------------------------------------------
# AES67 multicast address prefix (per device): the range is 239.<prefix>.x.x.
# Reverse engineered from Dante Controller (prefix_l.pcap, 2026-07-16):
#   WRITE 0x1101 (20 B): byte @17 = prefix, preceded by 0xEF (=239).
#   READ  0x1100 query -> setting 0x8060 holds the offset of "ef <prefix> 00 00".
#         (Until v1.24.1 the prefix was taken by its position from the end,
#         guarded by the last bytes 1e 84 80. Those are setting 0x8321,
#         2 000 000 ns, which can be changed — on a device set to 3 ms the
#         prefix was not found.)
# ---------------------------------------------------------------------------

TPL_1101_PREFIX = bytes.fromhex("2809001400e211010000010180600010ef450000")  # ef,69
O_PREFIX = 17
TPL_1100_INFO_QUERY = bytes.fromhex(
    "2809003e00df1100000000190201820482050210021182188219830183028306"
    "031003110303802100f08060002200630064006502220212832100660214"
)


def build_set_aes67_prefix(prefix: int, txid: int = 0xE2) -> bytes:
    """0x1101: setzt den AES67-Multicast-Prefix (239.<prefix>.x.x)."""
    if not 0 <= prefix <= 255:
        raise ValueError("prefix muss 0..255 sein")
    p = bytearray(TPL_1101_PREFIX)
    p[O_TXID:O_TXID + 2] = txid.to_bytes(2, "big")
    p[O_PREFIX] = prefix
    return bytes(p)


def parse_aes67_prefix(response: bytes):
    """Prefix aus einer 0x1100-Info-Antwort lesen (None wenn nicht enthalten).
    Setting 0x8060 points at the four bytes `ef <prefix> 00 00`; a device
    without AES67 does not list the setting."""
    for code, offset in _info_pairs(response):
        if code == 0x8060 and offset + 2 <= len(response) and response[offset] == 0xEF:
            return response[offset + 1]
    return None


def read_aes67_prefix(device_ip: str, txid: int = 0xDF, timeout: float = 2.0):
    """Fragt den AES67-Multicast-Prefix eines Geraets ab."""
    q = bytearray(TPL_1100_INFO_QUERY)
    q[O_TXID:O_TXID + 2] = txid.to_bytes(2, "big")
    resp = send(device_ip, bytes(q), timeout=timeout)
    return parse_aes67_prefix(resp) if resp else None


def set_aes67_prefix(device_ip: str, prefix: int, timeout: float = 2.0):
    """Schreibt den AES67-Multicast-Prefix. Gibt True bei ACK zurueck."""
    resp = send(device_ip, build_set_aes67_prefix(prefix), timeout=timeout)
    return bool(resp and resp[6:8].hex() == "1101")


# ---------------------------------------------------------------------------
# AES67 receive latency (per device) — settings of the 0x1100 answer, values
# in nanoseconds. Worked out on an AVIO, 2026-12-18:
#   0x8321  the latency a received AES67 stream is played out with; 2 ms from
#           the factory. Dante Controller shows the value written here. It
#           applies to streams connected afterwards; a running one keeps its.
#   0x8306 / 0x8302  smallest and largest value the device takes (AVIO: 1 ms
#           and 10 979 167 ns, both included). A write outside is ignored:
#           the value stays as it was. The reply still says OK — it carries
#           the value in force, so that is what has to be compared.
#   WRITE 0x1101 (20 B): 2809 0014 <txid> 1101 0000 0101 8321 0010 <ns:4>
# ---------------------------------------------------------------------------
SET_AES67_LATENCY, SET_LATENCY_MIN, SET_LATENCY_MAX = 0x8321, 0x8306, 0x8302


def _info_u32(resp, wanted: int):
    for code, offset in _info_pairs(resp):
        if code == wanted and offset + 4 <= len(resp):
            return int.from_bytes(resp[offset:offset + 4], "big")
    return None


def parse_aes67_latency(resp):
    """-> (latency, smallest, largest) in nanoseconds from a 0x1100 answer;
    None when the device does not report the setting."""
    latency = _info_u32(resp, SET_AES67_LATENCY)
    if not latency:
        return None
    return latency, _info_u32(resp, SET_LATENCY_MIN) or 0, _info_u32(resp, SET_LATENCY_MAX) or 0


def read_aes67_latency(device_ip: str, timeout: float = 1.0):
    """Ask the device: -> (latency, smallest, largest) in ns, or None."""
    resp = send(device_ip, TPL_1100_INFO_QUERY, timeout=timeout)
    return parse_aes67_latency(resp) if resp else None


def build_set_aes67_latency(ns: int, txid: int = 0xE4) -> bytes:
    if not 0 <= ns <= 0xFFFFFFFF:
        raise ValueError("latency out of range")
    return (b"\x28\x09\x00\x14" + txid.to_bytes(2, "big") + b"\x11\x01\x00\x00"
            + b"\x01\x01" + SET_AES67_LATENCY.to_bytes(2, "big") + b"\x00\x10"
            + ns.to_bytes(4, "big"))


def parse_set_aes67_latency(resp):
    """The latency in force after the write (ns), from the device's reply;
    None when it did not answer with OK. A value outside its limits is not
    taken: the reply then carries the old value."""
    if (not resp or len(resp) < 20 or resp[6:8] != b"\x11\x01"
            or resp[8:10] != b"\x00\x01"
            or resp[12:14] != SET_AES67_LATENCY.to_bytes(2, "big")):
        return None
    return int.from_bytes(resp[16:20], "big")


def set_aes67_latency(device_ip: str, ns: int, timeout: float = 2.0):
    """Write the AES67 receive latency. Returns the value in force afterwards
    (unchanged when the device did not take the new one), or None without a
    confirmation."""
    return parse_set_aes67_latency(send(device_ip, build_set_aes67_latency(ns),
                                        timeout=timeout))


# ---------------------------------------------------------------------------
# AES67 multicast TX flow creation (0x2601) — RE'd from tx_ch.pcap (2026-07-16,
# Dante Controller creating flows on an AVIO USB). Controlled captures with the
# same multicast (239.69.236.153:5004): CH1, CH2 and CH1+2.
#   1-channel flow (112 B): source TX channel @96:98, port @106:108, mcast @108:112
#   2-channel flow (116 B): channel ids @96:98 and @98:100, port @110:112,
#                           mcast @112:116
# The internal count/length fields differ between the 1- and 2-channel templates
# but depend only on the channel COUNT (CH1 and CH2 captures are byte-identical
# except @97), so patching channel ids + mcast + port is byte-exact.
# ---------------------------------------------------------------------------

TPL_2601_1CH = bytes.fromhex(
    "2809007001252601000000000000000001010014162a0000000000030002000000000006000000000000000000000000000000000000000000000000000000000a14000000000000000300000000000000000000040a0100006800000406000100010000020000300802138cef45ec99"
)
TPL_2601_2CH = bytes.fromhex(
    "2809007401372601000000000000000001010014162b0000000000030002000000000006000000000000000000000000000000000000000000000000000000000a15000000000000000300000000000000000000040b0100006c0000050700020001000200000200003000000802138cef45ec99"
)
assert len(TPL_2601_1CH) == 112 and len(TPL_2601_2CH) == 116


MAX_FLOW_CHANNELS = 8       # Dante's limit per flow


def build_create_tx_flow(channels, multicast_ip: str, rtp_port: int = 5004,
                         txid: int = 0x0125, flow_id: int = 2) -> bytes:
    """0x2601: create an AES67 multicast TX flow of 1..8 source channels.

    @28 is the flow id, and the CONTROLLER picks it (as with the classic
    command). Every capture has 2 there because each created the device's
    first flow; sent again, it replaces the flow that has id 2. Checked on a
    Glensound Divine 2026-12-07: with id 1 a second flow is created next to
    the first. See free_aes67_flow_id.

    Four Dante Controller captures (1 and 2 channels on an AVIO, 3 and 4 on a
    Glensound Divine, 3ch4ch.pcapng 2026-12-07) differ only in what follows
    from the channel count n:
      @21 0x29+n · @65 0x13+n · @85 0x09+n · @92 0x03+n · @93 0x05+n
      @94 n, then the n channel ids, `0000 0200 0030`, padding to a multiple
      of 4, and the address block `0802 <port> <multicast>`
      @88 offset of the address block · @2 total length
    Byte-exact for n = 1..4; 5..8 follow the same rule and are untested (no
    device with that many TX channels was at hand)."""
    chans = [int(c) for c in channels]
    if not 1 <= len(chans) <= MAX_FLOW_CHANNELS:
        raise ValueError(f"1 bis {MAX_FLOW_CHANNELS} Kanaele werden unterstuetzt")
    if any(not 1 <= c <= 0xFFFF for c in chans):
        raise ValueError("Kanalnummern muessen 1..65535 sein")
    n = len(chans)
    p = bytearray(TPL_2601_1CH[:94])
    p[21], p[65], p[85], p[92], p[93] = 0x29 + n, 0x13 + n, 0x09 + n, 0x03 + n, 0x05 + n
    p[28:30] = flow_id.to_bytes(2, "big")
    p += n.to_bytes(2, "big") + b"".join(c.to_bytes(2, "big") for c in chans)
    p += bytes.fromhex("000002000030")
    p += b"\x00" * (-len(p) % 4)
    p[88:90] = len(p).to_bytes(2, "big")
    p += b"\x08\x02" + rtp_port.to_bytes(2, "big") + socket.inet_aton(multicast_ip)
    p[2:4] = len(p).to_bytes(2, "big")
    p[O_TXID:O_TXID + 2] = txid.to_bytes(2, "big")
    return bytes(p)


# The AES67-flow create (0x2601 / proto 0x2809) is used by Brooklyn/AVIO-based
# devices. Others (e.g. Neutrik NA2) use the classic flow create (0x2201 / proto
# 0x2801). Both echo their opcode on success.
#
# Classic create, 68 bytes, from three Dante Controller captures on a Neutrik
# NA2 (stereo 1+2; 1ch2ch.pcapng 2026-12-07: mono ch1, then mono ch2):
#   @12 0010            offset of the flow record
#   @16 flow id         the CONTROLLER picks it: 16 for the first flow, 15 for
#                       the next (counting down); the device answers
#                       `… 2201 0001 0001 0000 <id>`
#   @30 channel count   1 or 2
#   @32 003c            offset of the address block (@60)
#   @34 channel ids     one u16 each, then the u16 0x0028 (offset of the block
#                       at @40); a mono flow has one id, 0x0028 at @36 and a
#                       filler word at @38
#   @62 port, @64 multicast address
# The filler at @38 was 0x8021 in both mono captures and @14 was 0x8204 once —
# leftovers of the controller's buffer. @14 is sent as zero (as in two of the
# three captures), the filler as captured.
TPL_2201_2CH = bytes.fromhex(
    "280100440000220100000101001000000010000600000000000000000001000200"
    "3c0001000200280a000000000000000030000000000000000300000802138cef440000"
)
assert len(TPL_2201_2CH) == 68
CLASSIC_FIRST_FLOW_ID = 16


def build_create_tx_flow_classic(channels, multicast_ip: str, rtp_port: int = 5004,
                                 flow_id: int = CLASSIC_FIRST_FLOW_ID,
                                 txid: int = 0x2d) -> bytes:
    """0x2201 classic multicast TX flow of 1 or 2 channels, proto 0x2801."""
    chans = [int(c) for c in channels]
    if not chans or len(chans) > 2:
        raise ValueError("nur 1 oder 2 Kanaele werden unterstuetzt")
    p = bytearray(TPL_2201_2CH)
    p[O_TXID:O_TXID + 2] = txid.to_bytes(2, "big")
    p[16:18] = flow_id.to_bytes(2, "big")
    p[30:32] = len(chans).to_bytes(2, "big")
    p[34:36] = chans[0].to_bytes(2, "big")
    if len(chans) == 2:
        p[36:38] = chans[1].to_bytes(2, "big")
        p[38:40] = b"\x00\x28"
    else:
        p[36:38] = b"\x00\x28"
        p[38:40] = b"\x80\x21"
    p[62:64] = rtp_port.to_bytes(2, "big")
    p[64:68] = socket.inet_aton(multicast_ip)
    return bytes(p)


def _create_ok(resp, opcode: str) -> bool:
    """A create succeeded if the device echoes the opcode with a full response.
    An unsupported opcode gets a 10-byte error stub (header + 2-byte error code),
    e.g. Neutrik answers 0x2601 with `2809 000a <txid> 2601 0030`."""
    return bool(resp and resp[6:8].hex() == opcode and len(resp) > 10)


def create_tx_flow(device_ip: str, channels, multicast_ip: str,
                   rtp_port: int = 5004, timeout: float = 2.0):
    """Create a multicast TX flow next to the ones the device already has.
    With either command the controller picks the flow id; the gateway takes
    the highest free one, as Dante Controller does. Devices that take the
    AES67 flow commands get 0x2601, the others (Neutrik NA2) the classic
    0x2201. Returns (ok, variant) — on failure the second value says why
    (see CREATE_REFUSED) or is None."""
    capacity = aes67_flow_capacity(device_ip)
    if capacity:
        flow_id = _free_flow_id(device_ip, capacity)
        if flow_id is None:
            return False, "no-slot"
        pkt = build_create_tx_flow(channels, multicast_ip, rtp_port, flow_id=flow_id)
        if _create_ok(send(device_ip, pkt, timeout=timeout), "2601"):
            return True, "aes67"
        return False, None
    if len(list(channels)) > 2:
        return False, "classic-channels"
    flow_id = _free_flow_id(device_ip, CLASSIC_FIRST_FLOW_ID)
    if flow_id is None:
        return False, "no-slot"
    resp = send(device_ip, build_create_tx_flow_classic(channels, multicast_ip, rtp_port,
                                                        flow_id), timeout=timeout)
    if _create_ok(resp, "2201"):
        return True, "classic"
    return False, None


def _free_flow_id(device_ip: str, highest: int, timeout: float = 0.5):
    """The id for the next flow, picked the way Dante Controller does: the
    highest one from `highest` down that the device does not use. None when
    the device cannot be asked or all are taken."""
    flows = list_flows(device_ip, max_slots=highest, timeout=timeout)
    if flows is None:
        return None
    return next((i for i in range(highest, 0, -1) if i not in flows), None)


def free_classic_flow_id(device_ip: str, timeout: float = 0.5):
    return _free_flow_id(device_ip, CLASSIC_FIRST_FLOW_ID, timeout)


def free_aes67_flow_id(device_ip: str, timeout: float = 0.5):
    capacity = aes67_flow_capacity(device_ip)
    return _free_flow_id(device_ip, capacity, timeout) if capacity else None


def aes67_flow_capacity(device_ip: str, timeout: float = 1.0):
    """How many multicast TX flows a device that takes the AES67 flow commands
    has room for; None for a device that does not take them (Neutrik NA2:
    error stub 0x0030) or does not answer. From the read-only flow query
    0x2600: byte 16 of the answer was 2 on a Glensound Divine with no, one and
    two flows (byte 17 counted them) and 2 on an AVIO USB-C."""
    pkt = bytes.fromhex("28090022" "0095" "2600" "0000" + "00" * 6
                        + "0001000100010000" + "00" * 10)
    resp = _send_to(device_ip, arc_port(device_ip), pkt, timeout)
    if (not resp or resp[6:8] != b"\x26\x00" or len(resp) < 17
            or resp[8:10] != b"\x00\x01"):
        return None
    return resp[16] or None


CREATE_REFUSED = {
    "classic-channels": ("this device does not take the AES67 flow command, and with its "
                         "classic one the gateway can create flows of 1 or 2 channels only"),
    "no-slot": ("the device has no room for another multicast flow (or could not be asked "
                "which flows it has) — remove a flow first"),
}


# -- delete / query a multicast TX flow (confirmed via delete_flow_neutrik.pcapng)
# Flow management uses the classic proto 0x2801 for every device (even AES67
# flows created via 0x2601): 0x2200 flow-summary, 0x2204 flow-SDP, 0x2202 delete.
TPL_2202_DELETE = bytes.fromhex("28010010000022020000000100000000")
assert len(TPL_2202_DELETE) == 16
O_DEL_FLOWID = 12                        # 32-bit flow id @12:16

TPL_2204_QUERY = bytes.fromhex("28010010000022040000000100000000")
assert len(TPL_2204_QUERY) == 16
O_Q_SLOT = 12                            # 32-bit flow slot @12:16


def build_delete_tx_flow(flow_id: int, txid: int = 0x91) -> bytes:
    """0x2202 delete of a multicast TX flow by its device flow id."""
    p = bytearray(TPL_2202_DELETE)
    p[O_TXID:O_TXID + 2] = txid.to_bytes(2, "big")
    p[O_DEL_FLOWID:O_DEL_FLOWID + 4] = flow_id.to_bytes(4, "big")
    return bytes(p)


def build_query_flow_sdp(slot: int, txid: int = 0x90) -> bytes:
    """0x2204 query the SDP of the flow in a given slot (1-based)."""
    p = bytearray(TPL_2204_QUERY)
    p[O_TXID:O_TXID + 2] = txid.to_bytes(2, "big")
    p[O_Q_SLOT:O_Q_SLOT + 4] = slot.to_bytes(4, "big")
    return bytes(p)


def _delete_ok(resp) -> bool:
    """Delete succeeded if the device echoes 0x2202 with the OK status word.
    Capture: request `... 2202 0000 0001 0000 0010`, ACK `2801 000a <txid> 2202
    0001 …` — the 0x0001 at bytes 8:10 is the generic ARC success marker."""
    return bool(resp and resp[6:8].hex() == "2202" and resp[8:10] == b"\x00\x01")


def flow_id_from_name(name: str):
    """Dante labels a multicast flow 'DeviceName : <flowid>' in its SDP session
    name; that trailing number is the flow id used to delete it. Confirmed:
    's=Neutrik2IN2OUT-2 : 16' <-> delete flow id 16."""
    if not name:
        return None
    m = re.search(r":\s*(\d+)\s*$", name)
    return int(m.group(1)) if m else None


def query_flow_sdp(device_ip: str, slot: int, timeout: float = 1.0):
    """Return the SDP text of the flow in `slot`, or None if empty/unreachable."""
    resp = send(device_ip, build_query_flow_sdp(slot), timeout=timeout)
    if not resp or resp[6:8].hex() != "2204":
        return None
    i = resp.find(b"v=0")
    if i < 0:
        return None
    return resp[i:].split(b"\x00", 1)[0].decode("ascii", "replace")


FLOW_SLOTS = 32


def list_flows(device_ip: str, max_slots: int = FLOW_SLOTS, timeout: float = 0.5):
    """SDPs of the device's multicast TX flows, by flow slot — straight from the
    device, no SAP involved. The slot is the flow id; devices number them
    differently (AVIO starts at 2, Neutrik at 16), so every slot is asked — an
    empty one answers at once. Returns None when the device does not answer
    flow queries at all (as opposed to {} = it has no flows)."""
    out = {}
    for slot in range(1, max_slots + 1):
        pkt = build_query_flow_sdp(slot, 0x90)
        resp = send(device_ip, pkt, timeout=timeout) or send(device_ip, pkt, timeout=timeout)
        if resp is None:
            if slot == 1:
                return None
            continue
        if resp[6:8] != b"\x22\x04":
            continue
        i = resp.find(b"v=0")
        if i >= 0:
            out[slot] = resp[i:].split(b"\x00", 1)[0].decode("ascii", "replace")
    return out


def find_flow(device_ip: str, multicast_ip: str, max_slots: int = FLOW_SLOTS,
              timeout: float = 1.0):
    """Ask the device (not SAP) which flow carries a multicast. Returns
    (flow_id, sdp) or (None, None)."""
    want = f"IN IP4 {multicast_ip}/"
    for slot in range(1, max_slots + 1):
        sdp = query_flow_sdp(device_ip, slot, timeout=timeout)
        if not sdp or want not in sdp + "/":
            continue
        for line in sdp.splitlines():
            if line.startswith("s="):
                fid = flow_id_from_name(line[2:])
                if fid is not None:
                    return fid, sdp
    return None, None


def find_flow_id(device_ip: str, multicast_ip: str, max_slots: int = FLOW_SLOTS,
                 timeout: float = 1.0):
    return find_flow(device_ip, multicast_ip, max_slots, timeout)[0]


def flow_channel_names(sdp: str):
    """Channel names of a flow from its SDP: 'i=2 channels: 01, 02'."""
    for line in (sdp or "").splitlines():
        m = re.match(r"i=\d+ channels?:\s*(.+)$", line.strip())
        if m:
            return [n.strip() for n in m.group(1).split(",") if n.strip()]
    return []


# TX channel list: 0x2000 = names (8-byte records: number, flags, format
# offset, name offset), 0x2010 = user labels (6-byte records: number, number,
# label offset). Byte 11 = records in this answer, 32 channels per page.
TX_PAGE_SIZE = 32


def build_tx_channels_query(page: int = 0, labels: bool = False, txid: int = 0) -> bytes:
    start = page * TX_PAGE_SIZE + 1
    return (b"\x27\xff\x00\x10" + txid.to_bytes(2, "big")
            + (b"\x20\x10" if labels else b"\x20\x00") + b"\x00\x00"
            + b"\x00\x01" + start.to_bytes(2, "big") + b"\x00\x00")


def parse_tx_channels(resp, labels: bool = False):
    """-> {channel number: name (or label)}"""
    opcode, size, name_at = (0x2010, 6, 4) if labels else (0x2000, 8, 6)
    if not _arc_ok(resp, opcode) or len(resp) < 12:
        return {}
    out = {}
    for i in range(resp[11]):
        rec = 12 + i * size
        if rec + size > len(resp):
            break
        number = int.from_bytes(resp[rec:rec + 2], "big")
        name = _cstr(resp, int.from_bytes(resp[rec + name_at:rec + name_at + 2], "big"))
        if number and name:
            out[number] = name
    return out


def tx_channel_numbers(device_ip: str, names, port: int = None, timeout: float = 1.0):
    """Map TX channel names (as a flow's SDP lists them — device names or user
    labels) to channel numbers. Returns None if any name is unknown."""
    port = port or arc_port(device_ip)
    by_name = {}
    for labels in (False, True):
        for page in range(8):
            got = parse_tx_channels(
                _send_to(device_ip, port, build_tx_channels_query(page, labels, 0x58 + page),
                         timeout), labels)
            for number, name in got.items():
                by_name.setdefault(name, number)
            if len(got) < TX_PAGE_SIZE:
                break
    numbers = [by_name.get(n) for n in names]
    return numbers if names and all(numbers) else None


def delete_tx_flow(device_ip: str, flow_id: int, txid: int = 0x91,
                   timeout: float = 2.0) -> bool:
    """Delete a multicast TX flow on the device; True iff the device ACKs."""
    return _delete_ok(send(device_ip, build_delete_tx_flow(flow_id, txid),
                           timeout=timeout))


# -- device settings (conmon, UDP 8700): AES67 mode + reboot ------------------
# Format as implemented by netaudio 0.2.5 (byte-exact test against its builder):
#   ffff 0024 <seq:2> 0000 <controller-mac:6> 0000 "Audinate" <op:4> 0000 0064
#   0001 <value:2>
# AES67 mode: op 0734 1006, value 0001/0000. Reboot: op 073a 0090, value 0000.
# A changed AES67 mode only takes effect after the device reboots.
SETTINGS_PORT = 8700
_SETTINGS_MAGIC = b"Audinate"


def host_mac(device_ip: str | None = None) -> bytes:
    """MAC the controller identifies itself with in settings packets: the MAC of
    the local interface that routes to the device (falls back to any host MAC)."""
    mac = _iface_mac_for(device_ip or "224.0.0.231")
    if mac:
        return mac
    import uuid
    return uuid.getnode().to_bytes(6, "big")


def _iface_mac_for(target_ip: str) -> bytes | None:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((target_ip, 1))
            local_ip = s.getsockname()[0]
        finally:
            s.close()
        import ifaddr
        name = next((a.name for a in ifaddr.get_adapters()
                     for ip in a.ips if ip.ip == local_ip), None)
        if not name:
            return None
        try:                                    # Linux
            with open(f"/sys/class/net/{name}/address") as f:
                text = f.read().strip()
        except OSError:                         # macOS / BSD
            import subprocess
            out = subprocess.run(["ifconfig", name], capture_output=True,
                                 text=True, timeout=2).stdout
            m = re.search(r"ether\s+([0-9a-fA-F:]{17})", out)
            text = m.group(1) if m else ""
        mac = bytes.fromhex(text.replace(":", ""))
        return mac if len(mac) == 6 and any(mac) else None
    except Exception:  # noqa: BLE001 - best effort, caller falls back
        return None


# -- device name (ARC, UDP 4440): opcode 0x1001, proto 0x27ff ----------------
#   27ff <len:2> <txid:2> 1001 0000 <ascii name> 00      (as built by netaudio)
_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,29}[A-Za-z0-9])?$")


def valid_device_name(name: str) -> bool:
    """Dante device names: 1-31 chars, A-Z a-z 0-9 and '-', no leading or
    trailing hyphen."""
    return bool(_NAME_RE.match(name or ""))


def build_set_name(name: str, txid: int = 0) -> bytes:
    if not valid_device_name(name):
        raise ValueError("invalid Dante device name (1-31 chars: A-Z a-z 0-9 -, "
                         "no leading/trailing hyphen)")
    body = name.encode("ascii") + b"\x00"
    length = 10 + len(body)
    return (b"\x27\xff" + length.to_bytes(2, "big") + txid.to_bytes(2, "big")
            + b"\x10\x01\x00\x00" + body)


def set_device_name(device_ip: str, name: str, timeout: float = 2.0) -> bool:
    """Rename the device; True iff it acks (opcode echoed + 0x0001 status)."""
    resp = send(device_ip, build_set_name(name, txid=0x77), timeout=timeout)
    return bool(resp and resp[6:8] == b"\x10\x01" and resp[8:10] == b"\x00\x01")


def _build_settings(seq: int, op: bytes, value: int, mac: bytes | None) -> bytes:
    mac = mac or host_mac()
    if len(mac) != 6:
        raise ValueError("mac muss 6 Bytes sein")
    p = (b"\xff\xff\x00\x24" + seq.to_bytes(2, "big") + b"\x00\x00" + mac
         + b"\x00\x00" + _SETTINGS_MAGIC + op + b"\x00\x00\x00\x64\x00\x01"
         + value.to_bytes(2, "big"))
    assert len(p) == 36
    return p


def build_enable_aes67(enabled: bool, mac: bytes | None = None) -> bytes:
    return _build_settings(0x22DC, bytes.fromhex("07341006"), 1 if enabled else 0, mac)


def build_reboot(mac: bytes | None = None) -> bytes:
    return _build_settings(0x0000, bytes.fromhex("073a0090"), 0, mac)


def send_settings(device_ip: str, pkt: bytes, repeats: int = 3, delay: float = 0.1):
    """Send a settings packet to UDP 8700. The device does not answer on this
    socket (it reports changes as multicast notifications), so — like Dante
    Controller / netaudio — the packet is simply sent a few times."""
    import time
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for i in range(repeats):
            s.sendto(pkt, (device_ip, SETTINGS_PORT))
            if i < repeats - 1:
                time.sleep(delay)
    finally:
        s.close()


def set_aes67_mode(device_ip: str, enabled: bool):
    send_settings(device_ip, build_enable_aes67(enabled, host_mac(device_ip)))


def reboot_device(device_ip: str):
    send_settings(device_ip, build_reboot(host_mac(device_ip)))


def send(device_ip: str, pkt: bytes, timeout: float = 2.0):
    """Sendet ein Kommando an das Geraet (UDP, Port 4440 oder der per mDNS
    angekuendigte) und wartet auf Antwort."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (device_ip, arc_port(device_ip)))
        return s.recvfrom(2048)[0]
    except socket.timeout:
        return None
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Read path: device queries (ARC, proto 0x27ff) — replaces the netaudio library.
# Layouts derived on real devices (AVIO USB-C, AVIO analog out, Neutrik NA2,
# QSC Core) and cross-checked against netaudio 0.2.5's parser, 2026-12-07.
#
#   0x1002 device name    resp: name as NUL-terminated ASCII from byte 10
#   0x1000 channel count  resp: tx count u16 @12, rx count u16 @14,
#                               (word @34 is a model flag, NOT the lock state)
#   0x3000 rx channels    req:  27ff 0010 <txid> 3000 0000 0001 <start> 0000
#                               start = page*16 + 1, 16 channels per page
#                         resp: 20-byte records from byte 12:
#                               +0 channel number, +4 offset of the format
#                               block (= end of the records), +6 offset of the
#                               tx channel name, +8 offset of the tx device
#                               name, +10 offset of the rx channel name,
#                               +12 rx status, +14 subscription status
#   0x1100 device settings resp: byte 10 = number of (code:2, value:2) pairs
#                               from byte 12; code 0x8020 points at the u32
#                               sample rate
#   0x1100 / proto 0x2809  same pair list; code 0x0063 = 3 with AES67
#                               enabled (1 is also sent by devices that have
#                               no AES67 mode, so it proves nothing)
# ---------------------------------------------------------------------------
RX_PAGE_SIZE = 16
SUBSCRIPTION_STATUS_LABELS = {0: "none", 9: "connected (unicast)",
                              10: "connected", 14: "no audio"}


def build_arc_query(opcode: int, txid: int = 0) -> bytes:
    return (b"\x27\xff\x00\x0a" + txid.to_bytes(2, "big")
            + opcode.to_bytes(2, "big") + b"\x00\x00")


def build_rx_channels_query(page: int = 0, txid: int = 0) -> bytes:
    start = page * RX_PAGE_SIZE + 1
    return (b"\x27\xff\x00\x10" + txid.to_bytes(2, "big") + b"\x30\x00\x00\x00"
            + b"\x00\x01" + start.to_bytes(2, "big") + b"\x00\x00")


def _arc_ok(resp, opcode: int, proto: bytes = b"\x27\xff") -> bool:
    return bool(resp and len(resp) >= 10 and resp[0:2] == proto
                and resp[6:8] == opcode.to_bytes(2, "big")
                and resp[8:10] == b"\x00\x01")


def _cstr(data: bytes, offset: int):
    if not 0 < offset < len(data):
        return None
    end = data.find(b"\x00", offset)
    raw = data[offset:end if end >= 0 else len(data)]
    return raw.decode("utf-8", "replace") or None


def parse_device_name(resp):
    return _cstr(resp, 10) if _arc_ok(resp, 0x1002) else None


def parse_channel_count(resp):
    """-> (tx_count, rx_count, locked) or None.

    locked is always False: the word at @34 was once read as a lock state, but
    that was wrong — an AVIO USB-C reports 0x0008 there while Dante Controller
    shows it unlocked, so @34 is some model flag, not the lock. The real Dante
    Device Lock is a separate encrypted exchange on UDP 8002 (PIN + secretbox),
    which we do not read. So we do not claim to know the lock state."""
    if not _arc_ok(resp, 0x1000) or len(resp) < 16:
        return None
    tx = int.from_bytes(resp[12:14], "big")
    rx = int.from_bytes(resp[14:16], "big")
    return tx, rx, False


def parse_rx_channels(resp):
    """-> list of {number, name, tx_channel, tx_device, rx_status, status}."""
    if not _arc_ok(resp, 0x3000) or len(resp) < 32:
        return []
    u16 = lambda o: int.from_bytes(resp[o:o + 2], "big")   # noqa: E731
    end = u16(12 + 4)                    # format block follows the records
    if end < 32 or end > len(resp):
        return []
    out = []
    for rec in range(12, end - 19, 20):
        number = u16(rec)
        if not number:
            continue
        out.append({
            "number": number,
            "name": _cstr(resp, u16(rec + 10)),
            "tx_channel": _cstr(resp, u16(rec + 6)),
            "tx_device": _cstr(resp, u16(rec + 8)),
            "rx_status": u16(rec + 12),
            "status": u16(rec + 14),
        })
    return out


def _info_pairs(resp):
    """(code, value) pairs of a 0x1100 response."""
    if not resp or len(resp) < 12 or resp[6:8] != b"\x11\x00":
        return []
    count = resp[10]
    return [(int.from_bytes(resp[o:o + 2], "big"), int.from_bytes(resp[o + 2:o + 4], "big"))
            for o in range(12, min(12 + 4 * count, len(resp) - 3), 4)]


def parse_sample_rate(resp):
    for code, value in _info_pairs(resp):
        if code == 0x8020 and value + 4 <= len(resp):
            rate = int.from_bytes(resp[value:value + 4], "big")
            return rate or None
    return None


def parse_aes67_mode(resp):
    """AES67 mode from the 0x1100 / proto 0x2809 info response: True = enabled.
    False / None do NOT tell whether the device supports AES67 at all — an AVIO
    analog out without any AES67 mode reports the same value 1 a switched-off
    device would. Support is judged by the conmon probe (see aes67_state)."""
    for code, value in _info_pairs(resp):
        if code == 0x0063:
            return {3: True, 1: False}.get(value)
    return None


def parse_aes67_absent(resp):
    """True when the device itself reports that it has no AES67 mode: code
    0x0063 = 0 (QSC Core, Dante Virtual Soundcard). This comes by unicast, so
    it also holds for devices in another subnet. Value 1 stays ambiguous: a
    device with AES67 switched off reports it, and so does an AVIO analog out
    that offers no AES67 mode at all."""
    for code, value in _info_pairs(resp):
        if code == 0x0063:
            return value == 0
    return False


# -- RX flows (ARC 0x3200) -----------------------------------------------------
# Which RX flow carries which RX channels. Request like the RX channel query:
#   27ff 0010 <txid> 3200 0000 0001 <first flow> 0000
# Answer (Glensound Divine, AVIO, Neutrik NA2, 2026-12-18): byte 10 = flow
# slots of the device (2 on Ultimo devices, 16 on the NA2), byte 11 = flows on
# this page, then one u16 pointer per slot (0 = empty) to a record:
#   +0 u16 flow number · +2 u16 flags · +12 u16 interfaces · +14 u16 channels
#   of the flow · +16 u16 bitmap size in words · +18 pointers: one endpoint per
#   interface, one bitmap per flow channel (bit n of word w = RX channel
#   w*16+n+1), one status block
# Layout and field names cross-checked with netaudio (responses/flows.rs). A
# record with flag 0x4000 has another layout (not seen here) and is skipped.
def build_rx_flows_query(first: int = 1, txid: int = 0x58) -> bytes:
    return (b"\x27\xff\x00\x10" + txid.to_bytes(2, "big") + b"\x32\x00\x00\x00"
            + b"\x00\x01" + first.to_bytes(2, "big") + b"\x00\x00")


def parse_rx_flows(resp):
    """-> (flow slots, {flow number: [RX channel numbers]}) or None."""
    if not _arc_ok(resp, 0x3200) or len(resp) < 12:
        return None
    u16 = lambda o: int.from_bytes(resp[o:o + 2], "big")   # noqa: E731
    slots, flows = resp[10], {}
    for i in range(max(slots, resp[11])):
        if 12 + i * 2 + 2 > len(resp):
            break
        rec = u16(12 + i * 2)
        if not rec or rec + 18 > len(resp) or u16(rec + 2) & 0x4000:
            continue
        number, ifaces, chans, words = u16(rec), u16(rec + 12), u16(rec + 14), u16(rec + 16)
        if not number or not 0 < chans <= 64 or not 0 < words <= 32 or ifaces > 8:
            continue
        table = rec + 18 + ifaces * 2
        channels = []
        for c in range(chans):
            if table + c * 2 + 2 > len(resp):
                break
            bitmap = u16(table + c * 2)
            if not bitmap or bitmap + words * 2 > len(resp):
                continue
            for w in range(words):
                word = u16(bitmap + w * 2)
                channels += [w * 16 + bit + 1 for bit in range(16) if word >> bit & 1]
        flows[number] = sorted(set(channels))
    return slots, flows


# -- Receive health (heartbeat, 224.0.0.233:8708) -------------------------------
# Every second a device multicasts a heartbeat: fffe <len> <seq> 0000 <eui:8>
# "Audinate", then records <len:2> <type:2> <subheader len:2> <payload len:2>
# <subheader> <payload>. Record 0x8004 counts late packets per receive path:
# payload = u16 count, u16 first index, u16 offset of the values (from the
# start of the record), then one u32 per path. The count only goes up — the
# device has no reset, Dante Controller's Clear zeroes its own display — and
# starts at 0 after a reboot (capture latepakets.pcapng, 2026-12-18: 777 -> 797
# in 30 s on a Glensound). Record 0x8003 is the measured latency, same shape.
# The group is link-local; a gateway in another subnet gets the same heartbeats
# by unicast when it subscribes to channel 8 (see build_subscription).
# Path index = interface * flow slots + (RX flow number - 1), as netaudio
# resolves it (heartbeat_connection_health.rs). Seen on AVIO and Glensound
# Divine (2 paths), QSC Core (4) and Neutrik NA2 (16); devices alternate
# between heartbeats with and without these records.
HEARTBEAT_GROUP, HEARTBEAT_PORT = "224.0.0.233", 8708
LATE_PACKETS: dict = {}      # device ip -> (time, {path index: late packets})
LATE_MAX_AGE = 30            # s after which the counts are unknown again


def parse_late_packets(data: bytes):
    """-> {path index: late packet count} of a heartbeat, or None when it
    carries no late packet record."""
    if (len(data) < 24 or data[:2] != b"\xff\xfe" or data[16:24] != _SETTINGS_MAGIC
            or int.from_bytes(data[2:4], "big") != len(data)):
        return None
    u16 = lambda o: int.from_bytes(data[o:o + 2], "big")   # noqa: E731
    pos, counts = 24, None
    while pos + 8 <= len(data):
        size = u16(pos)
        if size < 4 or size % 4 or pos + size > len(data):
            return None
        if u16(pos + 2) == 0x8004:
            payload = pos + 8 + u16(pos + 4)
            if payload + 6 > pos + size:
                return None
            count, first, values = u16(payload), u16(payload + 2), pos + u16(payload + 4)
            if not count or values < payload + 6 or values + count * 4 > pos + size:
                return None
            counts = counts or {}
            for i in range(count):
                counts[first + i] = int.from_bytes(data[values + i * 4:values + i * 4 + 4], "big")
        pos += size
    return counts


def note_heartbeat(source_ip: str, data: bytes) -> bool:
    """Feed a heartbeat; True when it carried late packet counts."""
    import time
    note_device_mac(source_ip, data)
    counts = parse_late_packets(data)
    if counts is None:
        return False
    LATE_PACKETS[source_ip] = (time.time(), counts)
    return True


def late_packets(device_ip: str):
    """{path index: late packets} as the device last reported, or None."""
    import time
    ts, counts = LATE_PACKETS.get(device_ip, (0, None))
    return counts if time.time() - ts <= LATE_MAX_AGE else None


# -- Device identity (MAC) -----------------------------------------------------
# Every status message (ffff) and heartbeat (fffe) a device sends carries its
# 8-byte device id at @8:16, in front of "Audinate" (@16:24). Two spellings,
# checked against the Ethernet source address of the same frames
# (docs/metering_avio_dc.pcap, docs/delete_flow_neutrik.pcapng):
#   001dc1 fffe 5266a3   EUI-64: the MAC with ff fe put in the middle
#                        (AVIO, QSC Core)
#   40d855 0ca5c7 0000   the MAC followed by two zero bytes (Neutrik NA2)
# The id belongs to the device, not to a port: it is what tells a device from
# another one with the same name, and finds it again on a new address.
DEVICE_MAC: dict = {}        # device ip -> (time, "aa:bb:cc:dd:ee:ff")


def parse_device_mac(data: bytes):
    """-> the MAC of the device that sent this status message / heartbeat
    ("aa:bb:cc:dd:ee:ff"), or None when the packet carries none."""
    if (len(data) < 24 or data[:2] not in (b"\xff\xff", b"\xff\xfe")
            or data[16:24] != _SETTINGS_MAGIC):
        return None
    did = data[8:16]
    if did[3:5] == b"\xff\xfe":
        mac = did[:3] + did[5:]
    elif did[6:8] == b"\x00\x00":
        mac = did[:6]
    else:
        return None
    if not any(mac) or mac == b"\xff" * 6:
        return None
    return ":".join(f"{b:02x}" for b in mac)


def note_device_mac(source_ip: str, data: bytes) -> bool:
    """Feed a status message or heartbeat; True when it told us a MAC for this
    address that we did not have (a new device, or another one than before)."""
    import time
    mac = parse_device_mac(data)
    if mac is None:
        return False
    known = DEVICE_MAC.get(source_ip)
    DEVICE_MAC[source_ip] = (time.time(), mac)
    return known is None or known[1] != mac


def device_mac(device_ip: str, max_age: float | None = None) -> str:
    """The MAC the device on this address last reported, or "" — with max_age
    only when it was heard that recently (is it still there?)."""
    import time
    known = DEVICE_MAC.get(device_ip)
    if not known or (max_age is not None and time.time() - known[0] > max_age):
        return ""
    return known[1]


# -- Clock status (conmon type 0x0020) ----------------------------------------
# What Dante Controller shows under Clock Status. Asked with a settings message
# 0x0021 whose change mask is empty (it changes nothing); the device answers on
# the status channel. Offsets from the start of the packet, fixed across
# Neutrik NA2, AVIO and QSC Core (240/220/292 bytes):
#   0x20 u16 clock state   0 none, 1 listening, 2 leader on its own, 3 following
#   0x22 u16 servo         2 synchronising, 3 locked, 6 not running
#   0x26 u8  preferred leader
#   0x2c own clock id (6 B) · 0x34 the clock it follows · 0x3c grandmaster
#   0x48 u16 PTP port state of the first port (4 listening, 6 leader, 9 follower)
#   0x55 u8  PTP domain number (0 unless the device is told otherwise)
#   0x6c u16 where the port list starts, counted from 0x18: u16 count, u16 ?,
#            u16 first record (again from 0x18), u16 record size (16; an AVIO
#            writes it byte-swapped). One record per PTP port:
#              +2 u16 port id · +4 u8 PTP version (1 | 2) · +6 u8 network
#              interface (1 primary, 2 secondary) · +12 u16 port state
#            An AES67 device has a PTPv1 and a PTPv2 port per interface; with
#            PTPv1 switched off its port reads "Disabled" while the clock stays
#            locked over the PTPv2 port (capture of 2026-12-18, five devices).
#            Field names cross-checked with netaudio (responses/clock.rs).
# The states were read off an AVIO boot (noreach capture): 1/6 listening ->
# 3/2 following, synchronising -> 3/3 locked two seconds later.
CLOCK_STATUS: dict = {}      # device ip -> (time, parsed clock status)
CLOCK_MAX_AGE = 90           # s after which a clock status counts as unknown
PTP_PORT_STATES = {1: "Initializing", 2: "Faulty", 3: "Disabled", 4: "Listening",
                   5: "Pre-leader", 6: "Leader", 7: "Passive", 8: "Uncalibrated",
                   9: "Follower"}


def build_probe_clock(mac: bytes | None = None) -> bytes:
    mac = mac or host_mac()
    return (b"\xff\xff\x00\x5c\x00\x21\x00\x00" + mac + b"\x00\x00" + _SETTINGS_MAGIC
            + bytes.fromhex("073a0021") + b"\x00\x00\x00\x64" + bytes(60))


# ---------------------------------------------------------------------------
# Clock control (ConMon, UDP 8700): enable/disable PTPv1 and PTPv2.
# Record format from the open-source netaudio project (commands/clock.rs):
#   ffff <len> <seq> <2 zero> <mac:6> 0000 "Audinate" <68-byte record>
#   record[0:2] = control profile 0x073a
#   record[2:4] = 0x0021,  record[4:8] = 0x00000064
#   record[32:34] = extended mask,  record[34:36] = values
#     PTPv1 enable: mask/value bit 0x0008,  PTPv2 enable: bit 0x0010
# Confirmed on an AVIO (2026-12-18): clearing the PTPv1 bit disables PTPv1 and
# the port goes to "disabled"; setting it again brings the clock back.
# WARNING: disabling PTPv1 on a Dante-clocked island stops its sync.
# ---------------------------------------------------------------------------
def build_clock_control(mac: bytes | None = None, *, ptpv1: bool | None = None,
                        ptpv2: bool | None = None, seq: int = 0x20) -> bytes:
    mac = mac or host_mac()
    rec = bytearray(68)
    rec[0:2] = b"\x07\x3a"
    rec[2:4] = b"\x00\x21"
    rec[4:8] = b"\x00\x00\x00\x64"
    extended = values = 0
    if ptpv1 is not None:
        extended |= 0x0008
        if ptpv1:
            values |= 0x0008
    if ptpv2 is not None:
        extended |= 0x0010
        if ptpv2:
            values |= 0x0010
    rec[32:34] = extended.to_bytes(2, "big")
    rec[34:36] = values.to_bytes(2, "big")
    body = b"\x00\x00" + mac + b"\x00\x00" + _SETTINGS_MAGIC + bytes(rec)
    return b"\xff\xff" + (6 + len(body)).to_bytes(2, "big") + (seq & 0xFFFF).to_bytes(2, "big") + body


def set_ptp_version(device_ip: str, *, ptpv1: bool | None = None,
                    ptpv2: bool | None = None, repeats: int = 3):
    """Enable/disable PTPv1 and/or PTPv2 on a device (UDP 8700). The device does
    not answer on this socket, so the packet is sent a few times. Returns True
    once sent (there is no device ACK to confirm)."""
    import os
    seq = int.from_bytes(os.urandom(2), "big")
    pkt = build_clock_control(host_mac(device_ip), ptpv1=ptpv1, ptpv2=ptpv2, seq=seq)
    try:
        send_settings(device_ip, pkt, repeats=repeats)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Identify — the "Identify" button in Dante Controller (flash the ID LED).
# Reverse engineered from Ident.pcapng (2026-12-31): a settings write (UDP 8700,
# unicast) whose 8-byte control record is
#     073e 0063 00000064   (type 0x073e, subtype 0x0063, the 0x64 control word
#                           also seen in the 0x073a clock control)
# There is no off/duration: the device flashes for a few seconds, so Dante
# Controller repeats the command to keep it going. Every one makes the device
# announce 0x0738/0x0062 to the notification group. No device ACK on 8700.
# Verified byte-exact against the capture (tests/test_dante_read.py).
# ---------------------------------------------------------------------------
IDENTIFY_RECORD = b"\x07\x3e\x00\x63\x00\x00\x00\x64"


def build_identify(mac: bytes | None = None, seq: int = 0) -> bytes:
    """0x073e: ask a device to flash its identify LED (settings port 8700).
    ``mac`` is the controller's MAC, as in build_clock_control."""
    mac = mac or host_mac()
    body = b"\x00\x00" + mac + b"\x00\x00" + _SETTINGS_MAGIC + IDENTIFY_RECORD
    return (b"\xff\xff" + (6 + len(body)).to_bytes(2, "big")
            + (seq & 0xFFFF).to_bytes(2, "big") + body)


# ---------------------------------------------------------------------------
# Analog level of an AVIO adapter. From Pegelpgel.pcapng (Dante Controller and
# an AVIO-DAO1, one output, 2026-12-31):
#
#   set (to the device, UDP 8700), message 0x100a:
#     ffff 0034 <seq> cdfa <controller MAC> 0000 "Audinate" 073e 100a
#     0000 0000 0001 0001 000c 0010 02 01 0000 0000 0001 <level u32>
#   the device then announces (224.0.0.231:8702, and by unicast on the status
#   channel), message 0x100b, about a second later:
#     ffff 0034 <seq> 0000 <device id 8> "Audinate" 0738 100b
#     0000 0000 0000 0001 0008 0010 02 01 0001 0004 0018 <level u32>
#
#   level 1..5 = the entries of Dante Controller's list, 1 = +18 dBu,
#   2 = +4 dBu (both confirmed by the operator), then 0 dBu, 0 dBV, -10 dBV.
#   "02" is taken as "output" (netaudio has 01 for an input adapter) and the
#   0001 before the level as the channel — the capture has one output only, so
#   an input adapter and a second channel are UNVERIFIED. "cdfa" before the
#   MAC is sent as captured; what it means is not known.
#   netaudio's bytes for this command are shifted by one byte in the record
#   and the AVIO-DAO1 ignored them.
#
# How the level is asked for is not in the capture: it is known once the
# device announced it (after a change, by whoever made it).
# ---------------------------------------------------------------------------
AVIO_LEVELS = {
    "in": {1: "+24 dBu", 2: "+4 dBu", 3: "0 dBu", 4: "0 dBV", 5: "-10 dBV"},
    "out": {1: "+18 dBu", 2: "+4 dBu", 3: "0 dBu", 4: "0 dBV", 5: "-10 dBV"},
}
AVIO_LEVEL = {}       # device ip -> {channel: level} as the device announced it


def build_avio_level(direction: str, channel: int, level: int,
                     mac: bytes | None = None, seq: int = 0) -> bytes:
    """Set the analog level (1..5, see AVIO_LEVELS) of an AVIO input ('in') or
    output ('out') channel."""
    if direction not in AVIO_LEVELS:
        raise ValueError("direction must be in or out")
    if level not in AVIO_LEVELS[direction]:
        raise ValueError("level must be 1..5")
    if not 1 <= channel <= 255:
        raise ValueError("channel must be 1..255")
    mac = mac or host_mac()
    record = (bytes.fromhex("073e100a00000000000100010" "00c0010")
              + bytes([1 if direction == "in" else 2, 1]) + b"\x00" * 4
              + channel.to_bytes(2, "big") + level.to_bytes(4, "big"))
    body = b"\xcd\xfa" + mac + b"\x00\x00" + _SETTINGS_MAGIC + record
    return (b"\xff\xff" + (6 + len(body)).to_bytes(2, "big")
            + (seq & 0xFFFF).to_bytes(2, "big") + body)


def build_avio_level_query(mac: bytes | None = None, seq: int = 0,
                           session: bytes = b"\xcd\xfa") -> bytes:
    """Ask an AVIO adapter for its analog level: message 0x100a with an empty
    body. The device answers with the same 0x100b it sends after a change.
    From DVS.pcapng (Dante Controller and an AVIO-DAO1, 2027-01-01):
      ffff 0028 <seq> 0b9a <controller MAC> 0000 "Audinate" 073e 100a + 12 x 00
    The two bytes in front of the MAC differ from capture to capture."""
    mac = mac or host_mac()
    body = session + mac + b"\x00\x00" + _SETTINGS_MAGIC + bytes.fromhex("073e100a") + bytes(12)
    return (b"\xff\xff" + (6 + len(body)).to_bytes(2, "big")
            + (seq & 0xFFFF).to_bytes(2, "big") + body)


def parse_avio_level(data: bytes):
    """-> (direction, channel, level) from a device's 0x100b announcement,
    None for anything else. The channel is taken from the same place as in the
    set command's answer — unverified beyond channel 1."""
    if (len(data) < 52 or data[:2] != b"\xff\xff" or data[16:24] != _SETTINGS_MAGIC
            or data[26:28] != b"\x10\x0b"):
        return None
    direction = {1: "in", 2: "out"}.get(data[40])
    level = int.from_bytes(data[48:52], "big")
    if direction is None or level not in AVIO_LEVELS[direction]:
        return None
    return direction, int.from_bytes(data[42:44], "big") or 1, level


def note_avio_level(source_ip: str, data: bytes) -> bool:
    """Feed a status packet; True when it announced an analog level."""
    got = parse_avio_level(data)
    if got is None:
        return False
    AVIO_LEVEL.setdefault(source_ip, {})[got[1]] = got[2]
    return True


def avio_direction(product: str) -> str:
    """'in' for an AVIO analog input adapter (AVIO-DAI1/2), 'out' for an
    analog output adapter (AVIO-DAO1/2), "" for anything else."""
    product = (product or "").upper()
    return "in" if product.startswith("AVIO-DAI") else \
        "out" if product.startswith("AVIO-DAO") else ""


def set_avio_level(device_ip: str, direction: str, channel: int, level: int):
    """Set the analog level of an AVIO channel. The device does not answer."""
    import os
    seq = int.from_bytes(os.urandom(2), "big")
    send_settings(device_ip, build_avio_level(direction, channel, level,
                                              host_mac(device_ip), seq))


def ask_avio_level(device_ip: str):
    """Ask an AVIO adapter for its analog level; the answer comes as a status
    message (note_avio_level)."""
    import os
    seq = int.from_bytes(os.urandom(2), "big")
    send_settings(device_ip, build_avio_level_query(host_mac(device_ip), seq), repeats=1)


def identify(device_ip: str, repeats: int = 4) -> bool:
    """Flash a device's identify LED. Sent a few times (the LED flashes for a
    few seconds; the device does not ACK on this socket). Returns True once sent."""
    import os
    seq = int.from_bytes(os.urandom(2), "big")
    try:
        send_settings(device_ip, build_identify(host_mac(device_ip), seq), repeats=repeats)
        return True
    except OSError:
        return False


def _clock_id(data: bytes, offset: int) -> str:
    """Clock identity as EUI-64 text. The fixed field holds 6 bytes; the full
    8 bytes stand in the list at the end of the message."""
    six = data[offset:offset + 6]
    if not any(six):
        return ""
    for o in range(0x60, len(data) - 7):
        if data[o:o + 3] == six[:3] and data[o + 5:o + 8] == six[3:]:
            return data[o:o + 8].hex("-")
    return (six[:3] + b"\xff\xfe" + six[3:]).hex("-")


def _clock_ports(data: bytes) -> list:
    """The PTP ports of a clock status: [{"version", "interface", "state"}].
    Empty when the message has no port list we can read."""
    u16 = lambda o: int.from_bytes(data[o:o + 2], "big")
    if len(data) < 0x6E:
        return []
    head = u16(0x6C) + 0x18
    if head + 8 > len(data):
        return []
    count, first, size = u16(head), u16(head + 4) + 0x18, u16(head + 6)
    if size not in (0x0010, 0x1000) or not 0 < count <= 16 or first + count * 16 > len(data):
        return []
    ports = []
    for i in range(count):
        rec = data[first + i * 16:first + i * 16 + 16]
        if rec[4] in (1, 2):
            ports.append({"version": rec[4], "interface": rec[6],
                          "state": int.from_bytes(rec[12:14], "big")})
    return ports


def ptp_version_state(clock, version: int) -> str:
    """What a device's PTPv1 or PTPv2 does, over all its interfaces, as a word:
    'follower', 'leader', 'listening', 'off' (every port of that version is
    disabled) — or '' when the device does not say."""
    states = [p["state"] for p in (clock or {}).get("ports", ()) if p["version"] == version]
    if not states:
        return ""
    for state, word in ((9, "follower"), (6, "leader")):
        if state in states:
            return word
    live = [s for s in states if s != 3]
    if not live:
        return "off"
    return PTP_PORT_STATES.get(live[0], "").lower()


def clock_role(clock) -> str:
    """The state of the port the clock runs on ("Follower", "Leader", ...):
    the following port if there is one, else a leading one, else the first."""
    if not clock:
        return ""
    states = [p["state"] for p in clock.get("ports", ())]
    for state in (9, 6):
        if state in states:
            return PTP_PORT_STATES[state]
    return PTP_PORT_STATES.get(clock["port_state"], "")


def parse_clock_status(data: bytes):
    if (data[:2] != b"\xff\xff" or data[16:24] != _SETTINGS_MAGIC
            or data[26:28] != b"\x00\x20" or len(data) < 0x4A):
        return None
    return {
        "ports": _clock_ports(data),
        "state": int.from_bytes(data[0x20:0x22], "big"),
        "servo": int.from_bytes(data[0x22:0x24], "big"),
        "preferred": bool(data[0x26]),
        "clock_id": _clock_id(data, 0x2C),
        "parent_id": _clock_id(data, 0x34),
        "grandmaster_id": _clock_id(data, 0x3C),
        "port_state": int.from_bytes(data[0x48:0x4A], "big"),
        "domain": data[0x55] if len(data) > 0x55 else None,
    }


def clock_sync(clock) -> str:
    """Dante Controller's Sync light as a word: 'locked' (following a clock
    and locked to it), 'syncing' (following, not locked yet), 'leader' (it is
    the clock itself) or 'unlocked' (no clock to follow)."""
    if not clock:
        return ""
    if clock["state"] == 3:
        return "locked" if clock["servo"] == 3 else "syncing"
    if clock["state"] == 2:
        return "leader"
    return "unlocked"


def note_clock(source_ip: str, data: bytes) -> bool:
    """Feed a status packet; True when it was a clock status."""
    import time
    clock = parse_clock_status(data)
    if clock is None:
        return False
    CLOCK_STATUS[source_ip] = (time.time(), clock)
    CLOCK_FIRST.setdefault(source_ip, time.time())
    return True


CLOCK_FIRST: dict = {}       # device ip -> when its first clock status arrived


# -- Manufacturer and model (conmon type 0x00c0) ------------------------------
# Asked with the query 0731 00c1; the answer comes on the status channel, 368
# bytes on every device seen (Neutrik NA2, AVIO USB-C, AVIO analog out, QSC
# Core): short ids at 0x20 / 0x28, then two 128-byte strings — the
# manufacturer's name at 0x4c and the model name at 0xcc ("NA2-IO-DPRO",
# "Q-SYS Core 8 Flex", "AVIO-A-2OUT-EB").
MODEL_INFO: dict = {}        # device ip -> (manufacturer, model name)


def build_probe_model(mac: bytes | None = None) -> bytes:
    mac = mac or host_mac()
    return (b"\xff\xff\x00\x20\x0f\xdb\x00\x00" + mac + b"\x00\x00" + _SETTINGS_MAGIC
            + bytes.fromhex("073100c1") + bytes(4))


def parse_make_model(data: bytes):
    """-> (manufacturer, model name) or None."""
    if (data[:2] != b"\xff\xff" or data[16:24] != _SETTINGS_MAGIC
            or data[26:28] != b"\x00\xc0" or len(data) < 0xCC + 128):
        return None

    def text(offset):
        raw = data[offset:offset + 128].split(b"\x00", 1)[0]
        return raw.decode("utf-8", "replace").strip()
    return text(0x4C), text(0xCC)


def note_model(source_ip: str, data: bytes) -> bool:
    """Feed a status packet; True when it was a make/model answer."""
    info = parse_make_model(data)
    if info is None:
        return False
    MODEL_INFO[source_ip] = info
    return True


def model_info(device_ip: str):
    return MODEL_INFO.get(device_ip, ("", ""))


def status_reaches_us(device_ip: str, settle: float = 2.0) -> bool:
    """True once this device's status answers demonstrably reach us: a clock
    status has arrived — and long enough ago that the answer to the AES67 probe
    sent together with the clock request would be here as well. Then silence on
    the AES67 probe means the device has no AES67 mode."""
    import time
    first = CLOCK_FIRST.get(device_ip)
    return (first is not None and time.time() - first >= settle
            and clock_status(device_ip) is not None)


def clock_status(device_ip: str):
    import time
    ts, clock = CLOCK_STATUS.get(device_ip, (0, None))
    return clock if time.time() - ts <= CLOCK_MAX_AGE else None


# -- AES67 running state (conmon) --------------------------------------------
# Probe: settings packet op 073a 1006 with sequence 0x1007 to UDP 8700. The
# device answers on the notification group (224.0.0.231:8702) with message type
# 0x1007; byte 0x21 is a bit field: bit 0 = running now, bit 1 = configured.
# The two differ after the mode was switched and before the device rebooted.
AES67_STATE: dict = {}      # device ip -> state byte, fed by the notify listener


def build_probe_aes67(mac: bytes | None = None) -> bytes:
    p = _build_settings(0x1007, bytes.fromhex("073a1006"), 0, mac)
    return p[:-4] + b"\x00\x00\x00\x00"


def note_conmon(source_ip: str, data: bytes):
    """Feed a packet from the notification group; returns True when it was an
    AES67 state message (and updates AES67_STATE), else False."""
    i = data.find(b"Audinate")
    if i < 0 or data[i + 10:i + 12] != b"\x10\x07" or len(data) <= 0x21:
        return False
    AES67_STATE[source_ip] = data[0x21]
    return True


def aes67_state(device_ip: str):
    """-> (running, configured) from the last conmon answer, or (None, None)."""
    b = AES67_STATE.get(device_ip)
    if b is None:
        return None, None
    return bool(b & 1), bool(b & 2)


def probe_aes67(device_ip: str):
    """Ask the device to announce its AES67 state (answer arrives via multicast)."""
    try:
        send_settings(device_ip, build_probe_aes67(host_mac(device_ip)), repeats=1)
    except OSError:
        pass


def query_device(device_ip: str, port: int = None, timeout: float = 1.0):
    """Read everything the gateway shows about a Dante device straight from the
    device. Returns None when it does not answer the name query."""
    port = port or arc_port(device_ip)
    def ask(pkt):
        for _ in range(2):                       # one retry, UDP is lossy
            resp = _send_to(device_ip, port, pkt, timeout)
            if resp:
                return resp
        return None

    name = parse_device_name(ask(build_arc_query(0x1002, 0x51)))
    if name is None:
        return None
    counts = parse_channel_count(ask(build_arc_query(0x1000, 0x52))) or (0, 0, False)
    tx_count, rx_count, locked = counts
    rx = []
    for page in range((max(rx_count, 1) + RX_PAGE_SIZE - 1) // RX_PAGE_SIZE):
        records = parse_rx_channels(ask(build_rx_channels_query(page, 0x53 + page)))
        rx.extend(records)
        if len(records) < RX_PAGE_SIZE:
            break
    info = ask(TPL_1100_INFO_QUERY)
    return {
        "name": name,
        "tx_count": tx_count,
        "rx_count": rx_count,
        "locked": locked,
        "rx": rx,
        "sample_rate": parse_sample_rate(ask(build_arc_query(0x1100, 0x54))) or 0,
        "aes67": parse_aes67_mode(info),
        "aes67_absent": parse_aes67_absent(info),
        "mcast_prefix": parse_aes67_prefix(info) if info else None,
        # (latency, smallest, largest) in ns, or None
        "aes67_latency": parse_aes67_latency(info) if info else None,
        # TX flows as the device itself reports them (None = it cannot be asked)
        "flows": list_flows(device_ip, timeout=min(timeout, 0.5)) if tx_count else {},
        # (flow slots, {RX flow number: [RX channels]}) or None
        "rx_flows": parse_rx_flows(ask(build_rx_flows_query())) if rx_count else None,
        # TX channel names ("Left", "MIC / LINE Input 1") for the Create TX dialog
        "tx_names": parse_tx_channels(ask(build_tx_channels_query())) if tx_count else {},
    }


def control_port_state(device_ip: str, port: int = None, timeout: float = 1.0):
    """Why a device does not answer the control query:
    'open'    — it does answer,
    'refused' — it rejects the packet with ICMP port unreachable: nothing
                listens on its control port. A device enrolled in a Dante
                Domain closes UDP 4440/8700/8800 this way (seen on an AVIO
                enrolled in a Domain Manager, noreach capture 2026-12-07),
    'silent'  — nothing comes back at all (no route, firewall, device off)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        # connected: the ICMP error reaches us
        s.connect((device_ip, port or arc_port(device_ip)))
        s.send(build_arc_query(0x1002, 0x51))
        s.recv(4096)
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except (socket.timeout, OSError):
        return "silent"
    finally:
        s.close()


def _send_to(device_ip: str, port: int, pkt: bytes, timeout: float):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (device_ip, port))
        return s.recvfrom(4096)[0]
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Metering — the signal indicator (Dante Controller's speaker icon).
# Subscribe: control packet to UDP 8800, repeated every ~3 s as a keep-alive
# (byte-exact with Dante Controller, delete_flow_neutrik.pcapng):
#   1200 <len> <seq> 3010 0000 0000 <controller mac> 0000
#   0004 <n+8> 0002 <n+10> 000a <device name, NUL, padded to 4> 0001 <n+14> 0001
#   <port> 0001 0000 <controller ip> <port> 000000000000 <port> 0000
#   (n = padded name length; the tail is all zero to unsubscribe)
# The device then sends its levels to <controller ip>:<port> every 100 ms:
#   ffff <len> <seq> 0000 <device mac> 0000 "Audinate" 0300 <tx:2> <rx:2>
#   followed by one level byte per TX and per RX channel; 0xfe = silence.
# Works on Neutrik NA2. AVIO acks with an empty answer and sends nothing —
# that family needs a different subscription, not known yet.
# ---------------------------------------------------------------------------
METERING_PORT = 8800
LEVEL_SILENCE = 0xFE
# A level byte is the level below full scale in dB: 0x17 = -23 dBFS. Silence is
# 0xfe; idle channels of AVIO and Genelec also read 0xfd (Ident.pcapng), which
# as a level would be -253 dBFS — taken as silence too.
LEVEL_FLOOR = 0xFD


def level_db(value: int):
    """A level byte as dBFS (0 = full scale), None for silence."""
    return None if value >= LEVEL_FLOOR else -value


CHANNEL_METERING = 1        # levels, every 100 ms
CHANNEL_STATUS = 2          # everything the device otherwise multicasts to
                            # 224.0.0.231:8702: clock status, AES67 state,
                            # change notifications
CHANNEL_HEARTBEAT = 8       # the heartbeats it otherwise multicasts to
                            # 224.0.0.233:8708, with the late packet counts.
                            # Found by trying channels 3-8 on an AVIO USB-C
                            # (2026-12-18); delivers into another subnet on
                            # AVIO, Glensound Divine, Neutrik NA2 and QSC Core.


def build_metering(device_name: str, local_ip: str, port: int, mac: bytes,
                   seq: int = 0, enable: bool = True) -> bytes:
    return build_subscription(device_name, local_ip, port, mac, seq,
                              CHANNEL_METERING, enable)


def build_subscription(device_name: str, local_ip: str, port: int, mac: bytes,
                       seq: int = 0, channel: int = CHANNEL_METERING,
                       enable: bool = True) -> bytes:
    """Ask a device (control port 8800) to send one of its channels to
    local_ip:port by unicast. The word after the record offset selects the
    channel: 1 = metering (what Dante Controller sends), 2 = status,
    8 = heartbeat.
    Measured 2026-12-07 on Neutrik NA2, AVIO USB-C, AVIO analog out and QSC
    Core: with channel 2 the device sends its status messages to that address
    as well — also into another subnet — and keeps doing so for 15-45 s
    without renewal."""
    name = device_name.encode("ascii", "replace") + b"\x00"
    name += b"\x00" * (-len(name) % 4)
    n = len(name)
    body = (b"\x00\x04" + (n + 8).to_bytes(2, "big") + b"\x00\x02"
            + (n + 10).to_bytes(2, "big") + b"\x00\x0a" + name
            + b"\x00\x01" + (n + 14).to_bytes(2, "big") + channel.to_bytes(2, "big"))
    if enable:
        p = port.to_bytes(2, "big")
        body += (p + b"\x00\x01\x00\x00" + socket.inet_aton(local_ip) + p
                 + b"\x00" * 6 + p + b"\x00\x00")
    else:
        body += b"\x00" * 20
    return (b"\x12\x00" + (20 + len(body)).to_bytes(2, "big")
            + (seq & 0xFFFF).to_bytes(2, "big") + b"\x30\x10" + b"\x00" * 4
            + mac + b"\x00\x00" + body)


def parse_metering(data: bytes):
    """-> (tx_levels, rx_levels) as lists of level bytes, or None."""
    i = data.find(_SETTINGS_MAGIC)
    if data[:2] != b"\xff\xff" or i < 0 or len(data) < i + 14:
        return None
    tx = int.from_bytes(data[i + 10:i + 12], "big")
    rx = int.from_bytes(data[i + 12:i + 14], "big")
    levels = data[i + 14:]
    if len(levels) != tx + rx:
        return None
    return list(levels[:tx]), list(levels[tx:])


# AVIO-family devices need no subscription: they multicast their levels in the
# heartbeat (224.0.0.233:8708, about once a second):
#   fffe <len> <seq> 0000 <device mac> "Audinate" <8 bytes>, then sub-blocks
#   <size:2> <type:2> <data>. Block 0x8002 carries, after its 24-byte header,
#   one level byte per TX then per RX channel (0xfe = silence).
# Seen on AVIO USB-C with Dante Controller's speaker icon green: fe fe 17 17
# = TX silent, both RX channels with signal.
HEARTBEAT_GROUP, HEARTBEAT_PORT = "224.0.0.233", 8708
_HB_LEVEL_BLOCK = 0x8002


def parse_heartbeat_levels(data: bytes, tx_count: int, rx_count: int):
    """-> (tx_levels, rx_levels) from a heartbeat, or None if it has none."""
    total = tx_count + rx_count
    if data[:2] != b"\xff\xfe" or data[16:24] != _SETTINGS_MAGIC or total <= 0:
        return None
    o = 32
    while o + 4 <= len(data):
        size = int.from_bytes(data[o:o + 2], "big")
        if size < 4 or o + size > len(data):
            break
        if int.from_bytes(data[o + 2:o + 4], "big") == _HB_LEVEL_BLOCK:
            levels = data[o + 24:o + size]
            if len(levels) < total:
                return None
            return list(levels[:tx_count]), list(levels[tx_count:total])
        o += size
    return None


def local_ip_for(device_ip: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((device_ip, 1))
        return s.getsockname()[0]
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Cross-subnet discovery: devices that look for a Dante Domain Manager.
# A Dante device resolves default._dante-ddm-d._udp.<its DNS search domain>
# (SRV, UDP 8000) and then announces itself to that address by unicast — every
# few seconds, from any subnet, for as long as nobody enrols it:
#   1001 <len:2> <4 bytes> <device id: 8> ...        (148 B AVIO, 156 B QSC)
# We never answer (the device stays unmanaged); the sender address is all we
# need — the device is then queried like one found by mDNS.
# Seen 2026-12-07 with only the SRV record in place, target given as an IP.
# ---------------------------------------------------------------------------
DDM_PORT = 8000
ANNOUNCED: dict = {}        # device ip -> time of its last announcement
_ANNOUNCE_LOCK = threading.Lock()   # the listener and the scan both write the tables


def note_announcement(source_ip: str, data: bytes) -> bool:
    """Record a device announcing itself to 'the Domain Manager'. Returns True
    when this address was not known (recently) before."""
    if (len(data) < 16 or data[:2] != b"\x10\x01"
            or int.from_bytes(data[2:4], "big") != len(data)):
        return False
    import time
    now = time.time()
    with _ANNOUNCE_LOCK:
        is_new = now - max(ANNOUNCED.get(source_ip, 0),
                           ANSWERED.get(source_ip, 0)) > ANNOUNCE_MAX_AGE
        ANNOUNCED[source_ip] = now
    return is_new


# A device announces itself only for a few minutes after it resolved the DNS
# record (measured 2026-12-07: about five and a half minutes, then silence), so
# an announcement is how a device is FOUND, not a sign of life. From then on it
# is kept for as long as it answers the control query. Nothing is stored: after
# a restart of the gateway a device is known again when it next announces itself.
ANNOUNCE_MAX_AGE = 300        # s: a device counts as there this long after it was
                              # last heard (announcement or answer)
ANSWERED: dict = {}           # device ip -> last time it answered the control query


def announced_devices():
    """Addresses to ask: devices that announced themselves or answered within
    ANNOUNCE_MAX_AGE. Others are forgotten."""
    import time
    now = time.time()
    for table in (ANNOUNCED, ANSWERED):
        for ip in [ip for ip, ts in table.items() if now - ts > ANNOUNCE_MAX_AGE]:
            del table[ip]
    return sorted(set(ANNOUNCED) | set(ANSWERED))


def forget_announced(ip):
    """Stop asking this address. A device found by its announcement that no
    longer answers may have gone to another gateway (its DNS record points
    elsewhere now) or to another address; it is asked again when it next
    announces itself here."""
    with _ANNOUNCE_LOCK:
        ANNOUNCED.pop(ip, None)
        ANSWERED.pop(ip, None)


def announcement_ages():
    """For diagnosis: [{ip, announced, answered}] — seconds since each address
    last announced itself / last answered (None = not on record)."""
    import time
    now = time.time()
    with _ANNOUNCE_LOCK:
        return [{"ip": ip,
                 "announced": round(now - ANNOUNCED[ip]) if ip in ANNOUNCED else None,
                 "answered": round(now - ANSWERED[ip]) if ip in ANSWERED else None}
                for ip in sorted(set(ANNOUNCED) | set(ANSWERED))]


def announcing_now(ip):
    import time
    return time.time() - ANNOUNCED.get(ip, 0) <= ANNOUNCE_MAX_AGE


def note_alive(ip):
    """The device answered the control query: keep asking it."""
    import time
    ANSWERED[ip] = time.time()
