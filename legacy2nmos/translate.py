"""Uebersetzung: NMOS-Verbindung (SDP) -> Dante-Steuerkommandos.

Modell: 1 NMOS-Receiver = N Dante-RX-Kanaele (Default 2).
  Je Dante-Kanal 1x 0x3410 (Bind) + 1x 0x3201 (Map). Welcher Stream-Kanal
  auf welchen Dante-Kanal geht, sagt `stream_channels` (Default: der Reihe nach).
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from . import dante
from .dante_sdp import SdpParams


@dataclass
class ReceiverMap:
    label: str
    dante_device_ip: str
    dante_base_channel: int
    channels: int = 2
    nmos_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    # The stream channel (1..) each Dante channel of the receiver takes, in
    # the order of the Dante channels; 0 = none. Empty = in order (1, 2, ...).
    # Two loudspeakers on one stereo stream: [1] on the left, [2] on the right.
    stream_channels: list = field(default_factory=list)
    # A virtual receiver: no Dante device of its own (dante_device_ip is ""),
    # but the ids of ordinary receivers — on any devices — that it connects
    # together. `channels` is then the channel count of the stream it takes.
    members: list = field(default_factory=list)
    # A receiver on a Lawo device (an Rx stream read over Ember+): {host, port,
    # interface, stream, outputs}. It has no Dante device (dante_device_ip is
    # "") and is not kept in the config — the device is where it lives.
    lawo: dict = field(default_factory=dict)
    # A receiver on a Cymatic / Archwave device: {host, first, delay}. `first`
    # is the index of its first output channel, `channels` how many it has.
    # Fixed by the hardware, not kept in the config either.
    cymatic: dict = field(default_factory=dict)

    @property
    def foreign(self):
        """Not on a Dante device: nothing Dante is asked of it or sent to it."""
        return bool(self.lawo or self.cymatic)

    def sources(self):
        """Stream channel per Dante channel, one entry for each of them."""
        chosen = list(self.stream_channels)[:self.channels]
        return chosen + list(range(len(chosen) + 1, self.channels + 1))


def check_stream_channels(value, channels):
    """A channel map as it may be stored: one whole number >= 0 per Dante
    channel (at most 64), [] for the default order. Raises ValueError."""
    if not isinstance(value, (list, tuple)):
        raise ValueError("stream_channels must be a list")
    if not value:
        return []
    if len(value) != channels:
        raise ValueError(f"stream_channels needs {channels} entries, one per Dante channel")
    if any(isinstance(c, bool) or not isinstance(c, int) or not 0 <= c <= 64 for c in value):
        raise ValueError("stream_channels are whole numbers from 0 (none) to 64")
    value = list(value)
    return [] if value == list(range(1, channels + 1)) else value


def translate(rx: ReceiverMap, sdp: SdpParams, send: bool = False):
    """Baut (und sendet optional) die Dante-Kommandos fuer eine Verbindung.

    `send=False` baut die Pakete nur (fuer Tests); `send=True` schickt sie live.

    Je Kanal: ein 0x3410-Bind auf den Ziel-Dante-RX-Kanal (dante_base_channel+i)
    PLUS ein 0x3201-Mapping (Quell-Stream-Kanal i+1 -> selber Ziel-Kanal). Dante
    Controller bindet jeden Kanal einzeln; frueher banden wir nur den Basiskanal,
    darum wurde nur Kanal 1 empfangen.

    Welcher Stream-Kanal auf welchen Dante-Kanal geht, sagt rx.sources()
    (Default der Reihe nach). Ein Dante-Kanal ohne Stream-Kanal (0) oder mit
    einem, den der Stream nicht hat, wird abgemeldet, sonst spielt er den
    vorherigen Stream weiter.
    """
    pairs = [(rx.dante_base_channel + i, src) for i, src in enumerate(rx.sources())]
    mapped = [(dante_ch, src) for dante_ch, src in pairs if 1 <= src <= sdp.channels]
    out = []
    txid = 0x20
    for dante_ch, src in pairs:
        if 1 <= src <= sdp.channels:
            continue
        txid += 5
        why = "no stream channel" if not src else "stream has %d ch" % sdp.channels
        e = {"step": "clear dante-ch %d (%s)" % (dante_ch, why),
             "hex": dante.build_unsubscribe(dante_ch, txid).hex(), "required": False}
        if send:
            e["ack"] = dante.clear_subscription(rx.dante_device_ip, dante_ch, txid)
        out.append(e)
    packets = []
    for dante_ch, _ in mapped:
        txid += 5
        packets.append(("bind -> dante-ch %d" % dante_ch,
                        dante.build_bind(dante_ch, txid), 0x3410, False))
    for dante_ch, stream_ch in mapped:
        txid += 5
        packets.append((
            "map stream-ch %d -> dante-ch %d" % (stream_ch, dante_ch),
            dante.build_map_channel(sdp.source_ip, sdp.multicast_ip, sdp.port,
                                    stream_ch, dante_ch, txid,
                                    stream_channels=sdp.channels,
                                    session_id=sdp.session_id or None), 0x3201, True))
    for label, pkt, opcode, required in packets:
        # The 0x3410 bind is AES67-family only: Neutrik answers it with error
        # 0x0030 and still subscribes through the 0x3201 map. So only the map
        # decides whether the patch reached the device ("required").
        e = {"step": label, "hex": pkt.hex(), "required": required}
        if send:
            resp = dante.send(rx.dante_device_ip, pkt)
            e["response"] = resp.hex() if resp else None
            e["ack"] = dante.acked(resp, opcode)
        out.append(e)
    return out


def params_to_sdp(transport_params, channels: int = 2) -> SdpParams:
    """Fallback, wenn IS-05 nur transport_params (kein SDP) liefert. Die sagen
    nichts ueber die Kanalzahl (die Liste sind die Legs): `channels` annehmen."""
    tp = transport_params or [{}]
    leg0 = tp[0] if tp else {}
    return SdpParams(
        multicast_ip=leg0.get("multicast_ip", ""),
        source_ip=leg0.get("source_ip", ""),
        port=int(leg0.get("destination_port", 5004)),
        channels=channels,
    )
