"""Discovery of Dante devices (read path) — no third-party Dante library.

1. mDNS: browse ``_netaudio-arc._udp.local.`` (python-zeroconf) for each
   device's host name, addresses, control port and model.
2. Ask every device directly over the Dante control protocol (ARC, UDP) for its
   name, channel counts, lock state, per-channel subscription status, sample
   rate and AES67 mode — see ``dante.query_device``.

Devices mDNS cannot see (another subnet) are added by IP and queried the same
way. Only UDP + mDNS reachability is needed (host networking in Docker).
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

SERVICE_ARC = "_netaudio-arc._udp.local."
BROWSE_SECONDS = 2.5


# Dante subscription status of an RX channel, and what it means for audio.
# Checked against Dante Controller on AVIO USB-C and Neutrik NA2 (2026-12-07):
#    0       not subscribed                                      -> grey
#    9 / 10  connected (unicast / multicast), Dante-native       -> green
#   14       "manually configured" — the normal state of every AES67 flow the
#            gateway maps by address. It says nothing about audio; the channel's
#            rx status word does: bit 0 set (0x0101) = flow is being received,
#            clear (0x0100) = no audio.
#   15       no connection                                        -> red
# (Genelec speakers report 10 with audio; AVIO/Neutrik stay at 14 and only
# flip the rx status word — which is why 14 alone must not be read as "no
# audio".)
CONNECTED_STATUS_CODES = {9, 10}
MANUAL_STATUS_CODE = 14
NO_AUDIO_STATUS_CODES = {15}
RX_RECEIVING = 0x0001


@dataclass
class DanteDevice:
    name: str
    ip: str
    aes67_enabled: bool
    rx_channels: int = 0
    tx_channels: int = 0
    sample_rate: int = 0
    model: str = ""
    # AES67 multicast address prefix: the device's flows use 239.<prefix>.x.x
    mcast_prefix: int = 0
    # AES67 receive latency in microseconds, with the limits the device
    # reports (0 = not reported). Applies to streams connected afterwards.
    aes67_latency_us: int = 0
    aes67_latency_min_us: int = 0
    aes67_latency_max_us: int = 0
    # rx channel number -> subscription status_code (RTP flow monitor)
    rx_status: dict = field(default_factory=dict)
    # rx channel number -> rx status word (0x0101 seen with the flow present,
    # 0x0100 with it gone) — shown for diagnosis, not yet used for the colour
    rx_flow: dict = field(default_factory=dict)
    # RX flows as the device reports them: flow number -> its RX channels, and
    # how many RX flows the device has room for (0 = not reported). Together
    # they tell which late packet count belongs to which receiver.
    rx_flows: dict = field(default_factory=dict)
    rx_flow_slots: int = 0
    manual: bool = False      # added by IP (cross-subnet), not via mDNS
    reachable: bool = True    # answered the unicast control query
    locked: bool = False      # Dante device lock (blocks config changes)
    # AES67 mode was changed but the device has not rebooted yet
    # (configured state differs from the one currently running).
    aes67_reboot: bool = False
    # Does the device have an AES67 mode?
    #   True  = it is on, or the device answered the AES67 state probe
    #   False = in our subnet and silent on the probe (QSC Core, AVIO analog
    #           out 455630) -> no such feature
    #   None  = cannot be told: the probe answer is multicast and does not reach
    #           us from another subnet (devices added by IP / found via DNS)
    aes67_supported: bool | None = False
    host: str = ""            # mDNS host name (stable id); empty for manual devices
    via_dns: bool = False     # found because it announced itself (DNS discovery)
    # Multicast TX flows as the device reports them: {flow id: sdp}. None = the
    # device could not be asked. flows_at = when that answer was taken.
    flows: dict | None = None
    flows_at: float = 0.0
    clock_sync: str = ""      # 'locked' | 'syncing' | 'leader' | 'unlocked' | '' unknown
    clock_role: str = ""      # state of the port the clock runs on ("Follower", "Leader", ...)
    clock_ptpv1: str = ""     # 'follower' | 'leader' | 'listening' | 'off' | ... | '' unknown
    clock_ptpv2: str = ""     # the same for PTPv2
    clock_gm: str = ""        # grandmaster identity (EUI-64)
    clock_parent: str = ""    # the clock this device follows
    clock_domain: int | None = None   # PTP domain number
    tx_names: dict = field(default_factory=dict)   # TX channel number -> name
    manufacturer: str = ""    # as the device reports it ("Neutrik-AG")
    product: str = ""         # model name ("NA2-IO-DPRO")


def _model(model):
    # The model often arrives as a raw padded hex id like "_0000000000004420".
    model = model or ""
    return model.lstrip("_").lstrip("0") or model


def browse(seconds: float = BROWSE_SECONDS):
    """mDNS-browse for Dante devices. Returns one dict per device:
    {host, addresses, port, model, manufacturer}. Raises ImportError when
    python-zeroconf is not installed."""
    import socket
    from zeroconf import ServiceBrowser, Zeroconf

    found = {}

    class _Listener:
        def add_service(self, zc, type_, name):
            info = zc.get_service_info(type_, name, timeout=1500)
            if not info or not info.addresses:
                return
            props = {}
            for key, value in (info.properties or {}).items():
                try:
                    props[key.decode()] = value.decode() if value else ""
                except (UnicodeDecodeError, AttributeError):
                    pass
            found[info.server or name] = {
                "host": (info.server or name).split(".")[0],
                "addresses": [socket.inet_ntoa(a) for a in info.addresses
                              if len(a) == 4],
                "port": info.port or 4440,
                "model": props.get("model", ""),
                "manufacturer": props.get("mf", ""),
            }

        update_service = add_service

        def remove_service(self, zc, type_, name):
            pass

    zc = _zeroconf(Zeroconf)
    try:
        browser = ServiceBrowser(zc, SERVICE_ARC, _Listener())
        time.sleep(seconds)
        browser.cancel()
    finally:
        zc.close()
    return list(found.values())


def _zeroconf(Zeroconf):
    """Open mDNS on the real network interfaces only. The default (all
    interfaces) also binds 127.0.0.1:5353 and fails outright when another
    program owns that (seen with a Lima VM: 'Address already in use'). If 5353
    cannot be shared at all, fall back to unicast-response queries from an
    ephemeral port."""
    import ifaddr
    from zeroconf import IPVersion
    addresses = [ip.ip for adapter in ifaddr.get_adapters() for ip in adapter.ips
                 if isinstance(ip.ip, str) and not ip.ip.startswith(("127.", "169.254."))]
    kwargs = {"ip_version": IPVersion.V4Only}
    if addresses:
        kwargs["interfaces"] = addresses
    try:
        return Zeroconf(**kwargs)
    except OSError:
        return Zeroconf(unicast=True, **kwargs)


def _latency_fields(latency):
    """(latency, smallest, largest) in ns -> the device's fields in µs. The
    largest value is rounded down so that it stays inside the limit."""
    if not latency:
        return {}
    value, low, high = latency
    return {"aes67_latency_us": round(value / 1000),
            "aes67_latency_min_us": -(-low // 1000),
            "aes67_latency_max_us": high // 1000}


def _device(ip, info, model="", manual=False, fallback_name=""):
    """Build a DanteDevice from a ``dante.query_device`` result (or None)."""
    from . import dante
    if info is None:
        return DanteDevice(name=fallback_name or ip, ip=ip, aes67_enabled=False,
                           model=_model(model), manual=manual, reachable=False,
                           host="" if manual else fallback_name)
    running, configured = dante.aes67_state(ip)
    return DanteDevice(
        name=info["name"] or fallback_name or ip,
        ip=ip,
        aes67_enabled=bool(info["aes67"]) or bool(configured),
        rx_channels=info["rx_count"],
        tx_channels=info["tx_count"],
        sample_rate=info["sample_rate"],
        model=_model(model),
        mcast_prefix=info["mcast_prefix"] or 0,
        **_latency_fields(info.get("aes67_latency")),
        rx_status={r["number"]: r["status"] for r in info["rx"]},
        rx_flow={r["number"]: r["rx_status"] for r in info["rx"]},
        rx_flows=(info.get("rx_flows") or (0, {}))[1],
        rx_flow_slots=(info.get("rx_flows") or (0, {}))[0],
        manual=manual,
        reachable=True,
        locked=bool(info["locked"]),
        aes67_reboot=(running is not None and configured is not None
                      and running != configured),
        # on, or it answered the AES67 probe -> yes. The device says it has no
        # AES67 mode -> no. Silent on the probe -> no, provided its status
        # answers reach us at all: always in our subnet; in another subnet
        # once a clock status has arrived over the unicast status
        # subscription. Until then: unknown.
        aes67_supported=(True if info["aes67"] is True or configured is not None
                         else False if (info.get("aes67_absent") or not manual
                                        or dante.status_reaches_us(ip))
                         else None),
        host="" if manual else fallback_name,
        flows=info.get("flows"),
        flows_at=time.time(),
        tx_names=info.get("tx_names") or {},
    )


def _from_service(service):
    from . import dante
    for ip in service["addresses"]:
        dante.probe_aes67(ip)           # answer lands in dante.AES67_STATE
        try:
            info = dante.query_device(ip, service["port"])
        except OSError:
            info = None
        if info is not None:
            dante.note_arc_port(ip, service["port"])   # later commands go there too
            return _device(ip, info, service["model"], fallback_name=service["host"])
    if not service["addresses"]:
        return None
    return _device(service["addresses"][0], None, service["model"],
                   fallback_name=service["host"])


def discover_aes67_devices():
    """Return all Dante devices on the network with their AES67 status."""
    try:
        services = browse()
    except ImportError:
        print("[dante] zeroconf not installed -- working config-based only.")
        return []
    except Exception as e:  # noqa: BLE001 - mDNS socket errors etc.
        print(f"[dante] device discovery failed: {e}")
        return []
    if not services:
        return []
    with ThreadPoolExecutor(max_workers=min(16, len(services))) as pool:
        devices = [d for d in pool.map(_from_service, services) if d]
    seen, out = set(), []
    for d in devices:
        if d.ip not in seen:
            seen.add(d.ip)
            out.append(d)
    out.sort(key=lambda d: (not d.aes67_enabled, d.name.lower()))
    return out


def query_announced_device(ip):
    """A device that announced itself by unicast (see dante.note_announcement).
    Returns None if it does not answer the control query."""
    from . import dante
    dante.probe_aes67(ip)
    try:
        info = dante.query_device(ip, timeout=1.0)
    except OSError:
        info = None
    if info is None:
        return None
    device = _device(ip, info, manual=True)
    device.manual, device.via_dns = False, True
    return device


def requery(device):
    """Ask one device again (the per-device Refresh). Keeps how it was found."""
    from . import dante
    dante.probe_aes67(device.ip)
    try:
        info = dante.query_device(device.ip, timeout=1.0)
    except OSError:
        info = None
    remote = device.manual or device.via_dns
    fresh = _device(device.ip, info, device.model, manual=remote,
                    fallback_name=device.host or device.name)
    fresh.manual, fresh.via_dns, fresh.host = device.manual, device.via_dns, device.host
    if info is None:
        fresh.name = device.name
    return fresh


def query_manual_device(ip):
    """Query a device directly by IP (unicast, cross-subnet). Returns a
    DanteDevice; reachable=False if it did not answer the control query."""
    from . import dante
    dante.probe_aes67(ip)
    try:
        info = dante.query_device(ip, timeout=1.5)
    except OSError:
        info = None
    return _device(ip, info, manual=True)


def stream_health(status_code, rx_word=0):
    """Classify one RX channel for the BCP-008 stream status, matching the
    colours Dante Controller shows:

      'none'      not subscribed (status 0)                      -> grey
      'connected' receiving: status 9/10, or an AES67 flow       -> green
                  (status 14) whose rx status word has bit 0 set
      'no_audio'  subscribed but nothing arrives: status 14 with -> red
                  bit 0 clear, or status 15
      'warning'   any other subscribed state (in progress /      -> yellow
                  mismatch — Dante's yellow exclamation)
    """
    if not status_code:
        return "none"
    if status_code in CONNECTED_STATUS_CODES:
        return "connected"
    if status_code == MANUAL_STATUS_CODE:
        return "connected" if (rx_word or 0) & RX_RECEIVING else "no_audio"
    if status_code in NO_AUDIO_STATUS_CODES:
        return "no_audio"
    return "warning"
