import copy
import json
import os
import sys
import uuid

DEFAULTS = {
    "registrar": "",
    "auto_registrar": True,
    "dns_sd_domain": "",
    "interface_ip": "",
    "http_port": 8085,
    "sap_group": "239.255.255.255",
    "sap_port": 9875,
    "stream_timeout": 120,
    "node_id": "",
    "device_id": "",
    "rx_device_id": "",
    "manual_sdps": [],
    "receivers": [],
    "ncp_port": 8086,
    "device_scan_interval": 60,
    "registry_recheck_interval": 300,  # re-check SAP streams vs registry (s)
    "manual_devices": [],        # device IPs to query by unicast (cross-subnet)
    "lawo_devices": [],          # Lawo devices controlled over Ember+
    "lawo_senders": [],          # senders the gateway made on Lawo devices: host, port,
                                 # interface, stream_id, name, multicast, rtp_port,
                                 # channels, source, first, sdp
    "cymatic_devices": [],       # Cymatic/Archwave devices (HTTP+JSON)
    "device_names": {},          # "<device ip>" -> name the Dante device last reported;
                                 # shown on its card while it does not answer
    "device_ids": {},            # "<device ip>" -> NMOS device id, for a device that
                                 # moved to this address and keeps the id it had
    "device_macs": {},           # "<device ip>" -> MAC the Dante device there reported:
                                 # how it is told from others and found on a new address
    "mac_ids": False,            # set once the ids of the devices known before
                                 # MAC-derived ids existed were kept (see engine)
    "flow_devices": [],          # device ips that had a TX flow when last asked: the scan
                                 # asks them also when they do not announce themselves
    "flow_names": {},            # "mcast:port" -> custom NMOS label (survives SAP)
    "annotations": {},           # IS-13: "<kind>:<id>" -> {label, description, tags}
    "sap_enabled": False,        # run the SAP discovery listener + show its tab
    "dante_enabled": True,       # run the Dante device scan + show its tab
                                 # (cross-subnet discovery on UDP 8000 is always on
                                 # with it — devices that look for a Domain Manager)
    "lawo_enabled": True,        # show the Lawo (Ember+) tab
    "cymatic_enabled": True,     # show the Cymatic / Archwave tab
    "auto_rx": True,             # default 2-ch receiver per AES67 Dante device
    "auto_tx": True,             # default 2-ch TX flow per AES67 Dante device
    "auto_aes67": True,          # switch AES67 mode on (and reboot) where it is off
    "auto_done_rx": [],          # device keys whose default receiver was made
    "auto_done_tx": [],          # device keys whose default TX flow was made
    "default_aes67_latency_us": 0,   # AES67 receive latency written once to every
                                 # AES67 Dante device (µs); 0 = leave the devices alone
    "disable_ptpv1": False,      # switch PTPv1 (the Dante-native clock) off on every
                                 # device with PTPv2 on — only for pure AES67/ST-2110 islands
    "preamps": {},               # device (MAC, else its key) -> {"address": "host:port",
                                 # "channels": {"1": {"gain": 11, "highpass": True}}}:
                                 # preamp control of a Neutrik NA2 and what was set
    "avio_levels": {},           # device (MAC, else its key) -> {"1": 2}: the analog
                                 # level (1..5) this gateway set per AVIO channel
    "auto_done_latency": {},     # device key -> the default latency applied there
    "flow_channels": {},         # "<device ip>|<mcast>:<port>" -> TX channels of
                                 # flows the gateway created (to re-create them)
    "sender_keys": {},           # "<device id>/tx<channels>" -> the key the ids of
                                 # that sender were made from, before its channels
                                 # were changed (the sender keeps its NMOS id)
}


def config_dir():
    if sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    elif sys.platform == "win32":
        base = os.environ.get("APPDATA", os.path.expanduser("~"))
    else:
        base = os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config"))
    new = os.path.join(base, "Legacy2NMOS")
    # One-time migration from the pre-rename config locations: the node and
    # device IDs must survive, otherwise the registry fills with orphans.
    for old_name in ("SAPDante2NMOS", "Dante2NMOS", "SAP-2-NMOS"):
        old = os.path.join(base, old_name)
        if not os.path.isdir(new) and os.path.isdir(old):
            try:
                os.rename(old, new)
            except OSError:
                return old
    return new


def config_path():
    return os.path.join(config_dir(), "config.json")


class Config:
    def __init__(self, data):
        # deep copy: DEFAULTS holds lists/dicts that must not be shared (and
        # mutated) across Config instances
        self.data = copy.deepcopy(DEFAULTS)
        self.data.update(data or {})
        # Node/device IDs must survive restarts, otherwise every launch
        # leaves orphaned resources in the registry.
        changed = False
        if not self.data["node_id"]:
            self.data["node_id"] = str(uuid.uuid4())
            changed = True
        if not self.data["device_id"]:
            self.data["device_id"] = str(uuid.uuid4())
            changed = True
        if not self.data["rx_device_id"]:
            self.data["rx_device_id"] = str(uuid.uuid4())
            changed = True
        if changed:
            self.save()

    @classmethod
    def load(cls):
        try:
            with open(config_path(), "r", encoding="utf-8") as f:
                return cls(json.load(f))
        except (OSError, ValueError):
            return cls({})

    def save(self):
        os.makedirs(config_dir(), exist_ok=True)
        tmp = config_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, config_path())

    def __getitem__(self, key):
        return self.data[key]

    def __setitem__(self, key, value):
        self.data[key] = value

    def public(self):
        return {k: v for k, v in self.data.items()
                if k not in ("manual_sdps", "receivers")}
