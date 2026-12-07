"""Discovery of AES67-capable Dante devices (read path).

Uses netaudio's high-level ``discover()`` helper — the same code path as the
``netaudio device list`` CLI — which browses via mDNS and then queries each
device over the Dante control protocol (UDP 4440) to fill in name, channel
counts and AES67 status. No packet capture / raw sockets and thus no elevated
privileges are needed, only UDP + mDNS reachability (host networking in Docker).

Without netaudio installed an empty list is returned and the gateway works
purely config-based (receivers added by IP in the UI).
"""
from __future__ import annotations

from dataclasses import dataclass


from dataclasses import field


# Observed Dante subscription status codes (calibrated against real devices):
#   10 (0x0A) = connected, audio flowing        -> healthy
#   14 (0x0E) = subscribed but no audio / no Tx -> unhealthy (RTP flow: "no audio")
#    0        = not subscribed                  -> inactive
CONNECTED_STATUS_CODES = {9, 10}
# Subscribed but audio cannot be delivered — Dante Controller shows this red
# ("no audio"): 14 = no transmitter / no audio, 15 = cannot receive.
NO_AUDIO_STATUS_CODES = {14, 15}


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
    # rx channel number -> subscription status_code (RTP flow monitor)
    rx_status: dict = field(default_factory=dict)
    manual: bool = False      # added by IP (cross-subnet), not via mDNS
    reachable: bool = True    # answered the unicast control query
    locked: bool = False      # Dante device lock (blocks config changes)
    # AES67 mode was changed but the device has not rebooted yet
    # (configured state differs from the one currently running).
    aes67_reboot: bool = False


def _int(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _model(dev):
    m = getattr(dev, "model", "") or getattr(dev, "model_id", "") or ""
    # model_id often arrives as a raw padded hex id like "_0000000000004420".
    stripped = m.lstrip("_").lstrip("0")
    return stripped or m


def discover_aes67_devices():
    """Return all Dante devices on the network with their AES67 status."""
    try:
        from netaudio._common import discover
    except ImportError:
        print("[dante] netaudio not installed -- working config-based only.")
        return []

    try:
        devices = discover()
    except Exception as e:  # noqa: BLE001 - surface any netaudio runtime error
        print(f"[dante] device discovery failed: {e}")
        return []

    out = []
    for dev in devices.values():
        ip = getattr(dev, "ipv4", None)
        if ip is None:
            continue
        out.append(DanteDevice(
            name=getattr(dev, "name", "") or "",
            ip=str(ip),
            aes67_enabled=bool(getattr(dev, "aes67_configured", False)),
            rx_channels=_int(getattr(dev, "rx_count", 0)),
            tx_channels=_int(getattr(dev, "tx_count", 0)),
            sample_rate=_int(getattr(dev, "sample_rate", 0)),
            model=_model(dev),
            mcast_prefix=_read_prefix(str(ip)),
            rx_status=_rx_status(dev),
            locked=_locked(dev),
            aes67_reboot=_aes67_reboot_pending(dev),
        ))
    out.sort(key=lambda d: (not d.aes67_enabled, d.name.lower()))
    return out


def _read_prefix(ip):
    """Best-effort read of the AES67 multicast prefix (0 if unavailable)."""
    try:
        from . import dante
        return dante.read_aes67_prefix(ip, timeout=1.0) or 0
    except Exception:
        return 0


def query_manual_device(ip):
    """Query a device directly by IP (unicast, cross-subnet). Returns a
    DanteDevice; reachable=False if it did not answer the control query."""
    from . import dante
    try:
        prefix = dante.read_aes67_prefix(ip, timeout=1.5)
    except OSError:
        prefix = None
    return DanteDevice(
        name=ip, ip=ip, aes67_enabled=False,
        mcast_prefix=prefix or 0, manual=True, reachable=prefix is not None,
    )


def _aes67_reboot_pending(dev):
    cur = getattr(dev, "aes67_current", None)
    conf = getattr(dev, "aes67_configured", None)
    return cur is not None and conf is not None and bool(cur) != bool(conf)


def _locked(dev):
    """Dante device lock state (True = locked against config changes)."""
    v = getattr(dev, "is_locked", None)
    try:
        v = v() if callable(v) else v
    except Exception:
        return False
    return bool(v)


def _rx_status(dev):
    """Map rx channel number -> subscription status_code (RTP flow monitor)."""
    status = {}
    for sub in getattr(dev, "subscriptions", None) or []:
        name = getattr(sub, "rx_channel_name", None)
        code = getattr(sub, "status_code", None)
        if name is None or code is None:
            continue
        try:
            ch = int(str(name).lstrip("0") or "0")
        except ValueError:
            continue
        if ch:
            status[ch] = int(code)
    return status


def stream_health(status_code):
    """Classify a Dante subscription status_code for BCP-008 stream status,
    matching the four colours Dante Controller shows per channel:

      'none'      not subscribed / no stream (code 0)          -> grey
      'connected' resolved and receiving (codes 9/10)          -> green
      'no_audio'  subscribed but no audio (codes 14/15)        -> red
      'warning'   any other subscribed state (in progress /    -> yellow
                  mismatch — Dante's yellow exclamation)
    """
    if not status_code:
        return "none"
    if status_code in CONNECTED_STATUS_CODES:
        return "connected"
    if status_code in NO_AUDIO_STATUS_CODES:
        return "no_audio"
    return "warning"
