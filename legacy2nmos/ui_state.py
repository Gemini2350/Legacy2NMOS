"""What the web UI shows: the state of the gateway as one JSON document.

This is the read side of the UI API (GET /api/state, see docs/ui-api.md). It
only reads from the engine and puts the answer together; nothing in the engine
depends on it, and nothing here changes what the gateway does. A field the UI
needs is added here — not in the engine.
"""
import time

from . import __version__, dante
from .annotation import short_tags
from .sdp import parse_sdp


def build(engine):
    """The whole state as /api/state hands it out."""
    with engine.lock:
        streams = sorted(engine.streams.values(), key=lambda s: (s["name"] or "").lower())
        receivers_api = engine.receivers.as_api()
        return {
            "version": __version__,
            "sap_enabled": bool(engine.config["sap_enabled"]),
            "dante_enabled": bool(engine.config["dante_enabled"]),
            "lawo_enabled": bool(engine.config["lawo_enabled"]),
            "cymatic_enabled": bool(engine.config["cymatic_enabled"]),
            "running": engine.running,
            "registry_ok": engine.registry_ok,
            "registry_error": engine.registry_error,
            "registrar": engine._registrar(),
            "registrar_source": "manual" if engine.config["registrar"]
                                else ("discovered" if engine.discovered_registrar else "none"),
            "auto_registrar": bool(engine.config["auto_registrar"]),
            "search_domains": engine._search_domains(),
            "search_domain_source": "settings" if engine.config["dns_sd_domain"].strip()
                                    else "system",
            "registrar_domain": "" if engine.config["registrar"]
                                else engine.discovered_domain,
            "sap_packets": engine.sap_packets,
            "streams": [
                dict({k: v for k, v in s.items() if k not in ("sdp", "channels_set")},
                     signal=stream_signal(engine, s),
                     **notes(engine, engine._sender_notes_key(s),
                             s.get("device_id") or engine.config["device_id"]),
                     tx_channels=engine.sender_channels(s)) for s in streams
            ],
            "dante": dante_view(engine, dict(
                receivers_api, receivers=[{k: v for k, v in r.items()
                                           if k not in ("lawo", "cymatic")}
                                          for r in receivers_api["receivers"]
                                          if not r["lawo"] and not r["cymatic"]])),
            "lawo": lawo_view(engine, [r for r in receivers_api["receivers"] if r["lawo"]]),
            "cymatic": cymatic_view(engine, [r for r in receivers_api["receivers"]
                                             if r["cymatic"]]),
            "log": list(engine.log),
        }


def notes(engine, key, device_id=None):
    """What was noted on a resource (IS-13 or the UI): its description ("" =
    the default text), its own tags and the tags it inherits from its device —
    without those a tag of its own replaces."""
    own = engine.config["annotations"].get(key) or {}
    tags = short_tags(own.get("tags"))
    inherited = {name: values for name, values
                 in short_tags(engine.device_tags(device_id)).items() if name not in tags}
    return {"description": own.get("description", ""), "tags": tags,
            "device_tags": inherited}


def lawo_view(engine, receivers):
    """The Lawo tab: the devices as read, each receiver with what the gateway
    knows of it as an NMOS receiver (id, connection, status, notes)."""
    view = engine.lawo.as_api()
    for d in view["devices"]:
        for r in d["receivers"]:
            known = next((x for x in receivers
                          if (x["lawo"]["host"], x["lawo"]["port"], x["lawo"]["interface"],
                              x["lawo"]["stream"]) == (d["host"], int(d["port"]),
                                                       r["interface"], r["stream"])), None)
            if known is None:
                continue
            info = engine._sender_info(known.get("sender_id")) or {}
            rx = engine.receivers.get(known["nmos_id"])
            r.update(nmos_id=known["nmos_id"], active=known["active"],
                     source=known["source"], sender_name=info.get("label", ""),
                     sender_device=info.get("device", ""),
                     stream_health=known["stream_health"], last_ack=known["last_ack"],
                     **notes(engine, "receiver:" + known["nmos_id"],
                             engine._receiver_device_id(rx) if rx else None))
    return view


def cymatic_view(engine, receivers):
    """The Cymatic tab: the devices as read, and for each its NMOS receivers
    (groups of output channels) with connection, status and notes."""
    view = engine.cymatic.as_api()
    for d in view["devices"]:
        d["receivers"] = []
        for known in receivers:
            if known["cymatic"]["host"] != d["host"]:
                continue
            info = engine._sender_info(known.get("sender_id")) or {}
            rx = engine.receivers.get(known["nmos_id"])
            d["receivers"].append(dict(
                nmos_id=known["nmos_id"], label=known["label"],
                first=known["cymatic"]["first"] + 1, channels=known["channels"],
                active=known["active"], source=known["source"],
                sender_name=info.get("label", ""), sender_device=info.get("device", ""),
                stream_health=known["stream_health"], last_ack=known["last_ack"],
                **notes(engine, "receiver:" + known["nmos_id"],
                        engine._receiver_device_id(rx) if rx else None)))
    return view


def dante_view(engine, dante_state):
    """The Dante tab: devices and receivers as the receiver manager reports
    them, with what only the engine knows added — a free multicast address to
    suggest, the MAC, a pending AES67 reboot, the names of connected senders,
    signal on the channels."""
    # the NMOS device of a Dante device — only one with a sender or a receiver has one
    device_ids = {m["ip"]: did for did, m in engine._device_members().items() if m["ip"]}
    for d in dante_state["devices"]:
        d["nmos_id"] = device_ids.get(d["ip"], "")
        d.update(notes(engine, "device:" + d["nmos_id"]) if d["nmos_id"]
                 else {"description": "", "tags": {}, "device_tags": {}})
        d["tx_suggest"] = engine._free_multicast(d["ip"], d.get("mcast_prefix"))
        d["mac"] = engine._device_mac(d["ip"])
        # a Neutrik NA2 has a preamp on its inputs; what is shown is what this
        # gateway last set, the device cannot be asked yet
        # an AVIO analog adapter has five fixed levels per channel
        d["avio_level"] = None
        direction = dante.avio_direction(d.get("product"))
        if direction:
            d["avio_level"] = {
                "direction": direction,
                "channels": d.get("tx_channels" if direction == "in" else "rx_channels") or 0,
                "options": {str(k): v for k, v in dante.AVIO_LEVELS[direction].items()},
                # what the device announced; before it did, what this gateway sent
                "set": {**(engine.config["avio_levels"].get(engine.preamp_key(d["ip"])) or {}),
                        **{str(ch): level for ch, level
                           in dante.AVIO_LEVEL.get(d["ip"], {}).items()}},
                "heard": sorted(str(ch) for ch in dante.AVIO_LEVEL.get(d["ip"], {}))}
        d["preamp"] = None
        if "neutrik" in (d.get("manufacturer") or "").lower() and d.get("tx_channels"):
            saved = engine.config["preamps"].get(engine.preamp_key(d["ip"])) or {}
            address = saved.get("address", "")
            if address.endswith(":49280"):          # saved before the port was left out
                address = address[:-len(":49280")]
            d["preamp"] = {"address": address, "inputs": d["tx_channels"],
                           "channels": saved.get("channels", {}),
                           "outputs": d.get("rx_channels") or 0,
                           "out": saved.get("outputs", {})}
        since = engine._aes67_pending.get(d["ip"])
        if since is None:
            continue
        if d["aes67_enabled"] or time.time() - since > 600:
            engine._aes67_pending.pop(d["ip"], None)     # applied, or given up
        else:
            d["aes67_reboot"] = True
    dante_state["device_names"] = dict(engine.config["device_names"])
    dante_state["offline"] = sorted(engine._offline)
    dante_state["announced"] = dante.announcement_ages()
    for r in dante_state["receivers"]:
        info = engine._sender_info(r.get("sender_id")) or {}
        r["sender_name"] = info.get("label", "")
        r["sender_device"] = info.get("device", "")
        rx = engine.receivers.get(r["nmos_id"])
        r.update(notes(engine, "receiver:" + r["nmos_id"],
                       engine._receiver_device_id(rx) if rx else None))
        # signal on the receiver's own channels (None = device reports no levels)
        r["signal"] = engine.metering.signal(
            r["dante_device_ip"], "rx",
            [r["dante_base_channel"] + i for i in range(r["channels"])])
    return dante_state


def stream_signal(engine, stream):
    """Signal on the TX channels a Dante flow carries (the device's levels),
    None when unknown."""
    ip = stream.get("src_ip")
    if not ip:
        return None
    channels = engine.config["flow_channels"].get(
        f"{ip}|{stream['mcast']}:{stream['port'] or 5004}")
    if not channels:
        # Only a Dante flow ("Device : <flow id>") maps onto the device's
        # Dante TX meters — a QSC's native AES67 stream from the same IP
        # does not. Without recorded channels: any TX channel of the device.
        if dante.flow_id_from_name(parse_sdp(stream["sdp"]).get("name", "")) is None:
            return None
    return engine.metering.signal(ip, "tx", channels)
