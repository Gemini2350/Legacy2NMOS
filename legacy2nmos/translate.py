"""Uebersetzung: NMOS-Verbindung (SDP) -> Dante-Steuerkommandos.

Modell: 1 NMOS-Receiver = N Dante-RX-Kanaele (Default 2).
  1x 0x3410 (Bind auf Basis-Kanal) + je Quellkanal 1x 0x3201.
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


def translate(rx: ReceiverMap, sdp: SdpParams, send: bool = False):
    """Baut (und sendet optional) die Dante-Kommandos fuer eine Verbindung.

    `send=False` baut die Pakete nur (fuer Tests); `send=True` schickt sie live.

    Je Kanal: ein 0x3410-Bind auf den Ziel-Dante-RX-Kanal (dante_base_channel+i)
    PLUS ein 0x3201-Mapping (Quell-Stream-Kanal i+1 -> selber Ziel-Kanal). Dante
    Controller bindet jeden Kanal einzeln; frueher banden wir nur den Basiskanal,
    darum wurde nur Kanal 1 empfangen.

    Hat der Stream weniger Kanaele als der Receiver, werden die uebrigen
    Dante-Kanaele abgemeldet, sonst spielen sie den vorherigen Stream weiter.
    """
    n = min(rx.channels, sdp.channels)
    out = []
    txid = 0x20
    for i in range(n, rx.channels):
        dante_ch = rx.dante_base_channel + i
        txid += 5
        e = {"step": "clear dante-ch %d (stream has %d ch)" % (dante_ch, sdp.channels),
             "hex": dante.build_unsubscribe(dante_ch, txid).hex(), "required": False}
        if send:
            e["ack"] = dante.clear_subscription(rx.dante_device_ip, dante_ch, txid)
        out.append(e)
    packets = []
    for i in range(n):
        dante_ch = rx.dante_base_channel + i
        txid += 5
        packets.append(("bind -> dante-ch %d" % dante_ch,
                        dante.build_bind(dante_ch, txid), 0x3410, False))
    for i in range(n):
        stream_ch = i + 1
        dante_ch = rx.dante_base_channel + i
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
