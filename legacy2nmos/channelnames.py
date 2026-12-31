"""Names for the Dante channels of a device, taken from the NMOS senders and
receivers that use them: the sender "Drums" on TX 5 and 6 names them "Drums-1"
and "Drums-2", a one-channel sender or receiver gives its channel its own name.

A Dante channel name is written as netaudio does: letters, digits and hyphens,
at most 31 characters, no hyphen at either end. Everything else in a name
becomes a hyphen.
"""
from __future__ import annotations

import re
import unicodedata

MAX_LENGTH = 31


def label(text: str) -> str:
    """A text as a Dante channel name ("" when nothing is left of it)."""
    text = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode()
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")[:MAX_LENGTH].rstrip("-")


def base_name(name: str, device_name: str) -> str:
    """The name without the device's own name in front ("Stagebox : Drums" on
    the device Stagebox is "Drums")."""
    name = (name or "").strip()
    if device_name and name.lower().startswith(device_name.lower()):
        rest = name[len(device_name):]
        if not rest or not rest[0].isalnum():
            name = rest
    return label(name)


def _numbered(base: str, count: int):
    if count == 1:
        return [base]
    out = []
    for i in range(1, count + 1):
        suffix = f"-{i}"
        out.append(base[:MAX_LENGTH - len(suffix)].rstrip("-") + suffix)
    return out


def plan(device_name: str, senders, receivers) -> dict:
    """-> {"tx<channel>": name, "rx<channel>": name} for one device.

    senders: (sender name, [TX channel numbers]) — a sender that still has the
    flow number Dante gave it as its name ("Device : 3") names nothing.
    receivers: (receiver name, first RX channel, channel count).
    A channel used twice keeps the first name; a name used twice in one
    direction gets the channel number appended."""
    wanted = {}

    def add(direction, base, channels):
        if not base:
            return
        used = {v for k, v in wanted.items() if k.startswith(direction)}
        for ch, name in zip(channels, _numbered(base, len(channels))):
            key = f"{direction}{ch}"
            if key in wanted:
                continue
            if name in used:
                suffix = f"-ch{ch}"
                name = base[:MAX_LENGTH - len(suffix)].rstrip("-") + suffix
            wanted[key] = name
            used.add(name)

    for name, channels in senders:
        base = base_name(name, device_name)
        if base.isdigit():
            continue
        add("tx", base, list(channels or []))
    for name, first, count in receivers:
        add("rx", base_name(name, device_name), [first + i for i in range(count)])
    return wanted
