<p align="center"><img src="docs/banner.svg" alt="Legacy2NMOS, the open-source gateway from Dante and AES67 to NMOS and ST 2110"></p>

[![Docker](https://github.com/Gemini2350/Legacy2NMOS/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/Gemini2350/Legacy2NMOS/actions/workflows/docker-publish.yml)
[![Docker Hub](https://img.shields.io/docker/v/gemini2350/legacy2nmos?label=docker%20hub)](https://hub.docker.com/r/gemini2350/legacy2nmos)

Brings Dante devices into NMOS: every AES67-enabled Dante device becomes an NMOS device
with its transmit flows as senders and its receive channels as receivers, so an NMOS
controller can patch Dante like any other ST 2110-30 equipment. Runs as a Docker
container or as a desktop app (Windows/macOS) with a web UI.

**Dante becomes a full member of an ST 2110 / AES67 network:** discovered, named,
patched, channel-mapped and monitored over NMOS, next to the native 2110 equipment.
**The Dante devices are discovered across subnets by DNS-SD**, so they do not have to
sit in the gateway's subnet — see
[DNS-SD: registry and devices across subnets](#dns-sd-registry-and-devices-across-subnets).

> This is built on reverse engineering from packet captures. Legacy2NMOS is an
> independent project. It is not affiliated with, endorsed by or supported by Audinate.
> I would love to see tests with as many devices as possible, plus issues and pull
> requests.

- **Dante → NMOS:** the AES67 flows a Dante device transmits are registered as NMOS
  senders, with BCP-008-02 sender monitoring.
- **NMOS → Dante:** an IS-05 patch to a receiver is translated into Dante control
  commands and sent to the device, with BCP-008-01 receiver monitoring so the
  controller sees whether the audio arrives.
- **Channel mapping:** which stream channel goes to which Dante channel is set in a
  matrix in the UI or over IS-08 — for receivers and for senders.
- **Other sources:** SAP-announced AES67 streams and pasted SDPs can be registered as
  senders too.

![The Dante tab: a virtual device made of two loudspeakers, a stagebox with its senders, level meters, and tags on devices](docs/screenshots/devices.jpg)

## Quick start (Docker, Linux host)

```sh
docker run -d --name legacy2nmos \
  --network host --restart always \
  -v legacy2nmos-config:/config \
  gemini2350/legacy2nmos:latest
```

Open the UI at `http://<host>:8085/ui/`. The NMOS registry is found over DNS-SD and the
Dante devices appear on the Dante tab — also from other subnets, see
[DNS-SD](#dns-sd-registry-and-devices-across-subnets). To update:

```sh
docker pull gemini2350/legacy2nmos:latest && docker rm -f legacy2nmos
# then re-run the docker run command above
```

## DNS-SD: registry and devices across subnets

Both the NMOS registry and the Dante devices are found over ordinary (unicast) DNS, so
neither has to sit in the gateway's subnet. Two kinds of records do it.

### 1. The NMOS registry

The gateway looks for `_nmos-register._tcp` (and the older `_nmos-registration._tcp`)
in its DNS search domain — the one from the host's resolver, or the one entered under
**Settings**. A registry needs these three records in that zone (BIND syntax, zone
`example.net`):

```
_nmos-register._tcp        PTR  reg1._nmos-register._tcp
reg1._nmos-register._tcp   SRV  0 0 8010 registry.example.net.
reg1._nmos-register._tcp   TXT  "api_proto=http" "api_ver=v1.3" "api_auth=false" "pri=10"
registry                   A    192.0.2.10
```

`SRV` names the host and port of the Registration API, `TXT` says how to talk to it
(`api_ver` may list several versions; the lowest `pri` wins when there are several
registries). A registrar URL entered by hand under **Settings** overrides the lookup.

### 2. Dante devices in other subnets

A Dante device asks DNS where its Domain Manager is. Point that lookup at the gateway
and every device using that DNS domain reports in by itself, from any subnet:

```
default._dante-ddm-d._udp   SRV  0 0 8000 legacy2nmos.example.net.
legacy2nmos                 A    192.0.2.20
```

1. Add the `SRV` record to the zone that is the **devices'** search domain. The target
   is the host the gateway runs on, the port is `8000`.
2. Hand the devices that DNS server and that search domain by DHCP: option 6 (DNS
   server) and option 15 (domain name) or option 119 (domain search).
3. Each device resolves the record and announces itself to the gateway on **UDP 8000**.
   The gateway only notes the sender — it never answers as a Domain Manager, the
   device stays unmanaged — and then queries the device directly.

What to mind:

- Do **not** publish `_dante-ddm-c._tcp`: that makes Dante Controller ask for a domain
  login.
- Do not use this in a network that has a real Dante Domain Manager; the record is
  the one it uses.
- The routers and firewalls in between must let UDP 8000 through from the devices to
  the gateway, and the gateway through to the devices' control ports (UDP 4440, 8700
  and 8800).
- A device announces itself for a few minutes after it resolved the record; from then
  on it is kept for as long as it answers. One that stops answering returns with its
  next announcement.
- Without DNS, a device in another subnet can be added by its address with
  **+ Add device**.

## Features

### Dante devices

- **Discovery without a Dante library:** devices are found on the local network and,
  [over DNS-SD](#dns-sd-registry-and-devices-across-subnets), in any other subnet; each
  is queried directly. A device can also be added by address.
- **A list with search, quick filters and sorting:** offline, PTP not locked, no audio.
  The PTP column shows PTPv2 and PTPv1 state; the grandmaster and domain are in its
  tooltip. A dot in front of every sender and receiver shows its state.
- **One NMOS device per Dante device**, with ids derived from the device's MAC address:
  they are the same on every address and in every installation. A device that changes
  its address is recognised by its MAC.
- A Dante device that stops answering leaves the registry and returns with the same
  ids when it is back. Its card stays on the Dante tab marked offline; **Remove device**
  deletes it for good, with its receivers.
- **Device settings from the UI:** switch AES67 mode on (with the reboot it needs),
  rename, reboot, identify (flash the ID LED), set the AES67 receive latency, switch
  PTPv1 off and on — off is offered while the device's PTPv2 is on.
- **Preamp of a Neutrik NA2-IO-DPRO:** gain, MIC/LINE, pad, 80 Hz high-pass and +48 V of
  its inputs, mute and level of its outputs, from the device menu. The preamp has its own
  network address (host name or IP), which is entered once.
- **Analog level of an AVIO adapter:** the five fixed levels per channel, from the device
  menu. A change made elsewhere, such as in Dante Controller, shows up as well.
- **Level meters:** senders and receivers show a bar per channel with the level the
  device reports (dBFS), also for devices in other subnets.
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
  stream each of its Dante channels takes (or none), in a matrix. A virtual device is
  one NMOS receiver made of receivers on several Dante devices: one patch connects
  them all, each with its own channels — a left and a right loudspeaker on one stereo
  stream.

  ![Channel map of a virtual device: the left loudspeaker takes stream channel 1, the right one channel 2](docs/screenshots/channel-map.jpg)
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
  address is suggested. Which TX channels a flow carries can be changed afterwards in
  the same matrix (the flow is created again on the device).
- **BCP-008-02 sender monitoring via IS-12:** one NcSenderMonitor per sender, with the
  device's PTP state as sync status.

### NMOS

- **Registry auto-discovery via unicast DNS-SD**, on by default — the records are
  [above](#dns-sd-registry-and-devices-across-subnets). Without a registry the gateway keeps running and registers when one
  becomes reachable.
- **IS-13 Annotation API:** a controller can set label, description and tags of the
  node, devices, senders and receivers. A new label on a Dante device's NMOS device
  renames the Dante device itself. The same tags are set in the UI ("+ Tag"); senders
  and receivers inherit the tags of their device.
- **Asset tags and group hint (BCP-002-02, BCP-002-01):** every device carries
  manufacturer, product, instance id (the MAC of a Dante device) and function; the
  receivers a virtual device joins carry a group hint.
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
required** (already set in `docker-compose.yml`): device discovery, the devices' status
messages and the SAP listener need the host's multicast traffic, UDP 8000 must reach the
gateway, and the announced manifest URLs must carry a reachable IP. This only
works on Linux hosts — Docker Desktop on macOS/Windows isolates the host network.
Configuration (node IDs, manual SDPs, settings) persists in the `legacy2nmos-config` volume.
