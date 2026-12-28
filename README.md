# Legacy2NMOS

[![Docker](https://github.com/Gemini2350/Legacy2NMOS/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/Gemini2350/Legacy2NMOS/actions/workflows/docker-publish.yml)
[![Docker Hub](https://img.shields.io/docker/v/gemini2350/legacy2nmos?label=docker%20hub)](https://hub.docker.com/r/gemini2350/legacy2nmos)

Brings Dante devices into NMOS: every AES67-enabled Dante device becomes an NMOS device
with its transmit flows as senders and its receive channels as receivers, so an NMOS
controller can patch Dante like any other ST 2110-30 equipment. Runs as a Docker
container or as a desktop app (Windows/macOS) with a web UI.

- **Dante → NMOS:** the AES67 flows a Dante device transmits are registered as NMOS
  senders, with BCP-008-02 sender monitoring.
- **NMOS → Dante:** an IS-05 patch to a receiver is translated into Dante control
  commands and sent to the device, with BCP-008-01 receiver monitoring so the
  controller sees whether the audio arrives.
- **Other sources:** SAP-announced AES67 streams and pasted SDPs can be registered as
  senders too.

## Quick start (Docker, Linux host)

```sh
docker run -d --name legacy2nmos \
  --network host --restart always \
  -v legacy2nmos-config:/config \
  gemini2350/legacy2nmos:latest
```

Open the UI at `http://<host>:8085/ui/`. The NMOS registry is found automatically via
unicast DNS-SD, and the Dante devices on the network appear on the Dante tab. To update:

```sh
docker pull gemini2350/legacy2nmos:latest && docker rm -f legacy2nmos
# then re-run the docker run command above
```

## Features

### Dante devices

- **Discovery without a Dante library:** devices are found by mDNS and queried directly;
  a device in another subnet can be added by address.
- **One NMOS device per Dante device**, with ids derived from the device's MAC address:
  they are the same on every address and in every installation. A device that changes
  its address is recognised by its MAC.
- A Dante device that stops answering leaves the registry and returns with the same
  ids when it is back. Its card stays on the Dante tab marked offline; **Remove device**
  deletes it for good, with its receivers.
- **Device settings from the UI:** switch AES67 mode on (with the reboot it needs),
  rename, reboot, set the AES67 receive latency, switch off PTPv1.
- **New devices are set up by default:** AES67 mode is switched on (the device reboots),
  and each device gets a 2-channel receiver and a 2-channel TX flow. Each of the three
  can be switched off in the settings.

### Receivers (NMOS → Dante)

- Dante receive channels are exposed as **NMOS receivers** (IS-04) with the **IS-05
  Connection API**: a controller patches a sender to the receiver, and the SDP is
  translated into Dante control commands (`0x3410` + `0x3201`, UDP 4440). One receiver
  takes one to several channels of the stream. See
  `docs/dante-protocol-reverse-engineering.md`.
- The gateway operates live: on a patch it sends the commands directly and aligns the
  device's AES67 prefix to the patched multicast. ⚠️ Parts of the receive path are
  reverse-engineered — verify against a test device.
- **Link offset:** the receivers carry the IS-05 transport parameter
  `ext_link_offset_delay` (microseconds), which is the device's AES67 receive latency.
  A staged value is written to the device before the stream is connected, `/constraints`
  gives the range the device takes, `/active` the delay of the running connection. The
  latency belongs to the device, so all its receivers share it.
- **Channel map and virtual devices:** every receiver chooses which channel of the
  stream each of its Dante channels takes (or none). A virtual device is one NMOS
  receiver made of receivers on several Dante devices: one patch connects them all,
  each with its own channels — a left and a right loudspeaker on one stereo stream.
- **IS-08 Channel Mapping API:** the same channel map for controllers
  (`urn:x-nmos:control:cm-ctrl/v1.0`, one instance per Dante device). The Input is the
  stream a receiver takes, the Output its Dante channels; immediate activations only.
  A new map connects a running receiver again. For a sender the Input is the TX
  channels of its Dante device and the Output the stream; a new map re-creates the
  flow on the device (audio stops for a moment), the NMOS sender keeps its id.
- **BCP-008-01 receiver monitoring via IS-12:** one NcReceiverMonitor per receiver
  (`urn:x-nmos:control:ncp/v1.0`, WebSocket port 8086). Connection status comes from the
  Dante command ACKs, stream status from the device's own subscription status, and
  `GetLatePacketCounters` reports the late packets the device counts for the flow.

### Senders (Dante → NMOS)

- The AES67 TX flows a Dante device reports are registered as NMOS
  Source/Flow/Sender (IS-04 v1.3) with SDP manifest and IS-05 connection API. Sender ids
  follow the TX channels, so they stay the same when the multicast address changes.
- **Create a TX flow** from the UI: channels, multicast address and name; a free
  address is suggested.
- **BCP-008-02 sender monitoring via IS-12:** one NcSenderMonitor per sender, with the
  device's PTP state as sync status.

### NMOS

- **Registry auto-discovery via unicast DNS-SD** (`_nmos-register._tcp` /
  `_nmos-registration._tcp`), on by default; search domain and DNS server can be set,
  and a registrar URL entered by hand overrides discovery. Without a registry the
  gateway keeps running and registers when one becomes reachable.
- **IS-13 Annotation API:** a controller can set label, description and tags of the
  node, devices, senders and receivers. A new label on a Dante device's NMOS device
  renames the Dante device itself.
- Persistent ids and orphan cleanup: a restart never leaves stale resources in the
  registry.

### Other sources

- **SAP** (off by default, switch on in the settings): streams announced on
  239.255.255.255:9875 are registered as senders, unless the registry already has a
  sender for the same multicast and source. Deletions and timeouts are followed.
- **Manual SDP:** paste an SDP or load a `.sdp` file; these persist across restarts.
- Lawo (Ember+) and Cymatic / Archwave devices have their own tabs.

## Run from source

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
```

Options:

```
--registrar URL   NMOS Registration API, e.g. http://10.1.200.100:8010/x-nmos/registration/v1.3
--headless        run without a window (server/daemon mode)
--browser         open the UI in the default browser instead of a native window
--port N          HTTP port for the UI and the NMOS node API (default 8085)
```

The registrar can also be set in the GUI under **Settings**. Configuration is stored in
`~/Library/Application Support/Legacy2NMOS/` (macOS) or `%APPDATA%\Legacy2NMOS\` (Windows).

## Build a standalone app

```sh
pip install pyinstaller
./build-macos.sh        # -> dist/Legacy2NMOS.app
build-windows.bat       # -> dist\Legacy2NMOS\Legacy2NMOS.exe  (run on Windows)
```

## Linux (Ubuntu)

The headless and browser modes work out of the box:

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements-docker.txt
.venv/bin/python app.py --browser     # UI in the default browser
.venv/bin/python app.py --headless    # daemon mode, UI at http://<host>:8085/ui/
```

For a native window install the WebKit2GTK bindings first
(`sudo apt install python3-gi gir1.2-webkit2-4.1`, then `pip install pywebview`).

## Docker

CI publishes `gemini2350/legacy2nmos` (amd64 + arm64) to Docker Hub on every push to main:

```sh
docker compose pull && docker compose up -d    # use the CI image
docker compose up -d --build                   # or build locally
# UI: http://<host>:8085/ui/
```

The container runs headless; the web UI works from any browser. **Host networking is
required** (already set in `docker-compose.yml`): Dante discovery (mDNS) and the SAP listener need the
host's multicast traffic, and the announced manifest URLs must carry a reachable IP. This only
works on Linux hosts — Docker Desktop on macOS/Windows isolates the host network.
Configuration (node IDs, manual SDPs, settings) persists in the `legacy2nmos-config` volume.
