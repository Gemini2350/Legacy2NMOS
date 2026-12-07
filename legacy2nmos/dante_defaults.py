"""Defaults per Dante device: AES67 mode switched on where the device has the
mode but it is off (optional), and one 2-channel receiver and one 2-channel
multicast TX flow, created once for every AES67-enabled device.

``plan`` is pure (no I/O) so the rules can be tested; the engine executes the
returned actions after each device scan.
"""
from __future__ import annotations

DEFAULT_CHANNELS = 2
DEFAULT_PORT = 5004


def device_key(device) -> str:
    """Stable identity for "defaults already created": the mDNS host name
    (carries the MAC suffix, survives DHCP changes), else the IP."""
    return device.host or device.ip


def default_multicast(device) -> str:
    """239.<device AES67 prefix>.<3rd>.<4th octet of the device IP> — inside the
    range the device accepts and unique per device within a /16."""
    o = device.ip.split(".")
    return f"239.{device.mcast_prefix}.{o[2]}.{o[3]}"


def plan(devices, receiver_ips, sender_ips, done_rx, done_tx,
         auto_rx=True, auto_tx=True, auto_aes67=False, tried_aes67=()):
    """Return a list of actions:
        ("aes67", key, device)                    switch AES67 mode on
        ("rx", key, device, channels)             add a receiver on ch 1..n
        ("tx", key, device, [channels], mcast)    create a TX flow
        ("done_rx" | "done_tx", key)              already there, remember it
    ``tried_aes67``: keys AES67 was already switched on for in this run of the
    gateway (one attempt per device, so a device that does not take the
    setting is not rebooted in a loop).
    ``receiver_ips`` / ``sender_ips``: device IPs that already have a receiver /
    a known TX flow. ``done_*``: keys handled earlier (never repeated, so a
    default the user deleted stays deleted)."""
    actions = []
    for d in devices:
        key = device_key(d)
        # Only where the device is known to HAVE the mode (it answered the
        # AES67 probe) — never on "unknown", never on a locked device.
        if (auto_aes67 and d.reachable and not d.aes67_enabled
                and d.aes67_supported is True and not d.locked
                and key not in tried_aes67):
            actions.append(("aes67", key, d))
        # Both directions go through the device's AES67 mode.
        if not d.reachable or not d.aes67_enabled:
            continue
        if auto_rx and key not in done_rx and d.rx_channels >= 1:
            if d.ip in receiver_ips:
                actions.append(("done_rx", key))
            else:
                actions.append(("rx", key, d, min(DEFAULT_CHANNELS, d.rx_channels)))
        if auto_tx and key not in done_tx and d.tx_channels >= 1:
            if d.ip in sender_ips:
                actions.append(("done_tx", key))
            elif not d.locked and d.mcast_prefix:
                n = min(DEFAULT_CHANNELS, d.tx_channels)
                actions.append(("tx", key, d, list(range(1, n + 1)),
                                default_multicast(d)))
    return actions
