# CLAUDE.md — Legacy2NMOS

Bidirektionales Dante/AES67 ↔ NMOS Gateway. Entstanden aus dem Merge von SAP2NMOS
(Sender-Seite) und dem Dante2NMOS-RX-Projekt (Receiver-Seite, Reverse Engineering).

## Architektur

Ein Prozess, ein NMOS-Node, zwei Devices ("SAP Senders" + "Dante RX"):

- `legacy2nmos/engine.py` — Kern: SAP-Listener, IS-04-Registrierung (persistente IDs,
  Orphan-Cleanup, Heartbeat), Registry-Auto-Discovery, Receiver-Sync
- `legacy2nmos/receivers.py` — ReceiverManager: Dante-Receiver-Mappings (Config-basiert),
  IS-05-State, Aktivierung → Übersetzung → optional senden
- `legacy2nmos/dante.py` — reverse-engineerte Kommando-Builder (Template-and-Patch)
- `legacy2nmos/translate.py` / `dante_sdp.py` — SDP → Dante (1 Receiver = N Kanäle)
- `legacy2nmos/channelmap.py` — IS-08 Channel Mapping (Stream-Kanal → Dante-Kanal)
- `legacy2nmos/is12.py` — IS-12/BCP-008-01: NcReceiverMonitor je Receiver (ws :8086)
- `legacy2nmos/httpd.py` — HTTP-Server, verteilt nur auf drei getrennte Teile:
  `http_ui.py` (statische UI-Dateien), `http_api.py` (`/api`, einzige Schnittstelle
  der UI; Vertrag in `docs/ui-api.md`, `ROUTES`), `http_nmos.py` (Node-API, IS-05,
  IS-13, Transportdateien)
- `legacy2nmos/ui_state.py` — baut `/api/state` (liest nur aus der Engine; UI-Felder
  gehören hierher, nicht in die Engine)
- `legacy2nmos/lawo.py` / `ember.py` (Lawo über Ember+), `legacy2nmos/cymatic.py`
  (Cymatic / Archwave über HTTP) — Sender und Receiver dieser Geräte als NMOS-Ressourcen
- `legacy2nmos/discovery.py` — Registry via Unicast-DNS-SD (Default an)
- `legacy2nmos/dante_devices.py` — Geräte-Scan: mDNS (zeroconf) + eigene ARC-Abfragen
  (`dante.query_device`); netaudio wird NICHT mehr verwendet
- `tests/test_translation.py` — Offline-Tests gegen die Capture-Werte (CI-Gate)

## Das reverse-engineerte Dante-Protokoll (Kern-Wissen)

Protokoll `0x2809` (AES67), Port 4440/UDP (ARC). Framing:
`[proto:2][len:2][txid:2][opcode:2][0000][body]`.

- `0x3410` (28 B) — Flow-Bindung, einmal je Flow.
  - `@20:22` Ziel-Dante-RX-Kanal — **HYPOTHESE** (war `0001` = "dante ch1")
- `0x3201` (112 B) — Quell-Stream-Kanal in Flow mappen, je Kanal einmal.
  - `@68:72` Source-IP — bestätigt; `@102` Quellkanal — bestätigt (1..6);
    `@106:108` RTP-Port — bestätigt; `@108:112` Multicast — bestätigt

Belegt durch Captures Dante.pcapng (2 Kanäle) und dante2.pcapng (Kanäle 1–6);
vollständige Analyse in `docs/dante-protocol-reverse-engineering.md`.

## Status Reverse Engineering / BCP-008 (Stand 2026-07-16)

- **Ziel-Kanal 0x3201 bestätigt** (Dante3.pcapng): `@96:98` = Ziel-Dante-RX-Kanal,
  `@52:54` = Begleitwert (ch1→0x0002, ch2→0x0008), `@102` = QUELL-Stream-Kanal.
  `build_map_channel` patcht alle drei; byte-genauer Test gegen den Capture. Für
  Ziel-Kanäle >2 ist `@52:54` extrapoliert (`1<<(2*ch-1)`) und UNVERIFIZIERT — bei
  4-/8-Kanal-Empfängern Capture nachliefern.
- **BCP-008 streamStatus** kommt aus dem Dante-RTP-Flow-Monitor (Subscription-
  Status-Code je RX-Kanal, direkt per ARC 0x3000 gepollt). Kalibriert an echten Geräten:
  **10 = Audio (grün), 14 = kein Audio (rot), 0 = keine Subscription**.
  connectionStatus kommt weiter aus den ACKs.
- **sender_id-Feedback**: Bei IS-05-Aktivierung wird `subscription.sender_id/active`
  gesetzt und der Receiver re-registriert (Controller sieht den verbundenen Sender).

## Geräte-Identität über die MAC (Stand 2026-12-28)

- Jede Statusmeldung (`ffff`) und jeder Heartbeat (`fffe`) trägt bei `@8:16` die
  8-Byte-Geräte-ID: `001dc1 fffe 5266a3` (EUI-64: AVIO, QSC) oder `40d8550ca5c7 0000`
  (Neutrik). Gegen die Ethernet-Absender in `docs/metering_avio_dc.pcap` und
  `docs/delete_flow_neutrik.pcapng` geprüft (`dante.parse_device_mac`).
- NMOS-IDs neuer Dante-Geräte: `uuid5(MAC_NAMESPACE, MAC)` (Device, Sender, Receiver) —
  gleich auf jeder Adresse und in jeder Installation. Geräte, die eine Installation
  schon kannte, behalten ihre alte ID (`device_ids`, einmalige Übernahme, `mac_ids`).
- Wiedererkennen nach Adresswechsel zuerst über die MAC (`device_macs`), der Name ist
  nur noch Rückfall. Ein neues Gerät wartet bis zu 20 s auf seine MAC.
- LIVE UNVERIFIZIERT: nur Offline-Tests (`tests/test_device_identity.py`).

## Kanal-Zuordnung und virtuelle Devices (Stand 2026-12-28)

- Jeder Receiver hat `stream_channels`: welchen Stream-Kanal jeder seiner Dante-Kanäle
  nimmt (0 = keiner, leer = der Reihe nach). `translate()` baut die `0x3201` danach.
  Eine Änderung verbindet einen aktiven Receiver neu.
- Virtuelles Device = `ReceiverMap` mit `members` (IDs normaler Receiver, beliebige
  Geräte) und `dante_device_ip == ""`. Eigenes NMOS-Device mit einem Receiver; ein
  IS-05-Patch wird an jedes Mitglied weitergereicht (`ReceiverManager._fan_out`),
  Status = schlechtestes Mitglied. Mitglieder bleiben eigene NMOS-Receiver.
- LIVE UNVERIFIZIERT (nur Offline-Tests, `tests/test_virtual_device.py`): ob ein Gerät
  eine Umbelegung ohne vorheriges Abmelden annimmt, ist offen.

## IS-08 Channel Mapping (Stand 2026-12-28)

- `legacy2nmos/channelmap.py` + Routen in `http_nmos.py`: je Receiver ein Input
  `in-<receiver id>` (Kanäle des empfangenen Streams, parent = Receiver) und ein Output
  `out-<receiver id>` (seine Dante-RX-Kanäle). Die aktive Map IST `stream_channels`.
- Ein Output nimmt nur den Stream des eigenen Receivers oder nichts (`routable_inputs`).
  Nur `activate_immediate`; geplante Aktivierungen → 400. Eine Aktivierung verbindet
  einen aktiven Receiver neu, unveränderte Outputs bleiben unberührt.
- Sender: Input `in-<device id>` (TX-Kanäle des Geräts), Output `out-<sender id>`
  (Kanäle des Streams, `source_id` = Source). Jeder TX-Kanal höchstens einmal, nichts
  ungeroutet. Eine neue Map löscht den Flow und legt ihn an derselben Adresse neu an
  (`Engine.set_sender_channels`, kurzer Unterbruch); die Sender-ID bleibt über
  `config["sender_keys"]` erhalten. Nur für Flows auf Dante-Geräten, deren TX-Kanäle
  bekannt sind. LIVE UNVERIFIZIERT.
- Je Dante-Device eine eigene Instanz `/x-nmos/channelmapping/v1.0/<device id>/`
  (Control `urn:x-nmos:control:cm-ctrl/v1.0`); ohne Device-ID alle Receiver.
- Nur gegen die Spezifikation gebaut und offline getestet
  (`tests/test_channel_mapping.py`) — mit keinem Controller und nicht mit dem
  AMWA-Testtool geprüft.

## IS-13 Tags und Beschreibung (Stand 2026-12-31)

- `legacy2nmos/annotation.py`: Label, Description und User-Tags (`urn:x-nmos:tag:user:`)
  je Node, Device, Sender, Receiver; gespeichert in `config["annotations"]`.
- Vererbung: Sender und Receiver tragen die Tags ihres Devices (`Engine._annotate`,
  `device_tags`); ein eigener Tag gleichen Namens gewinnt. Ein geerbter Tag lässt sich
  am Sender/Receiver nicht löschen, nur überschreiben. Eine Änderung am Device
  registriert seine Sender und Receiver neu (`_republish_members`).
- UI: Chips (geerbte gestrichelt), Editor über `#`, Suche findet Tags, Klick auf einen
  Chip filtert. Route `POST /api/notes/{kind}/{id}` → `annotation.set_notes` (ganzer
  Satz eigener Tags). Nur für Ressourcen, die als NMOS-Ressource existieren (Gerät mit
  Sender oder Receiver, online).
- Mit keinem Controller geprüft (nur Offline-Tests, `tests/test_annotation.py`).

## Asset-Tags und Grouphint (Stand 2026-12-31)

- BCP-002-02 (`Engine._asset_tags`): Node und jedes Device tragen Manufacturer, Product
  und Instance-ID, Devices zusätzlich Function. Dante-Device: was das Gerät meldet, MAC
  als Instance-ID, Function "Dante device"; meldet es nichts: "Unknown" / "Dante device".
  Virtuelles Device und eigenes Device: Gemini2350 / Legacy2NMOS.
- BCP-002-01 (`Engine._group_hint`): die Mitglieder eines virtuellen Devices tragen
  `urn:x-nmos:tag:grouphint/v1.0` = `<Name des virtuellen Devices>:<Receiver-Name>:node`.
- Mit keinem Controller geprüft.

## Identify, Pegel, PTPv1 (Stand 2026-12-31)

- Identify (`dante.build_identify`, Settings-Port 8700, Record `073e 0063 00000064`):
  byte-genau gegen `Ident.pcapng` (Dante Controller, zwei Genelec). Kein ACK, das
  Gerät blinkt einige Sekunden. Route `POST /api/devices/identify`.
- Pegel: `GET /api/levels` → `Metering.decibels()` (dBFS je TX-/RX-Kanal, None = Stille;
  Pegelbyte = dB unter Vollaussteuerung, 0xfd und 0xfe = Stille). Quellen: Metering-
  Subscription (Neutrik), Heartbeat-Multicast und der Heartbeat per Unicast über den
  Statuskanal (`StatusChannel.on_heartbeat`) — damit auch über Subnetze. Die UI fragt
  alle 500 ms; Geräte liefern Heartbeats etwa einmal je Sekunde.
- PTPv1 abschalten (Menü und globale Einstellung) hängt an „PTPv2 ist an"
  (`clock_ptpv2` weder leer noch "off"), nicht am AES67-Modus. Einschalten geht immer.
- LIVE UNVERIFIZIERT: Pegel über den Statuskanal und 0xfd als Stille.

## Preamp Neutrik NA2-IO-DPRO (Stand 2026-12-31)

- `legacy2nmos/neutrik.py`: Gain (0–67, als dB angenommen), MIC/LINE, Pad, 80-Hz-Hochpass und +48 V je Eingang.
  KEIN Dante: OCA-artiges Protokoll (AES70-Rahmen, aber Little-Endian) über TCP an eine
  ZWEITE Adresse des Geräts (im Capture 192.168.97.119:49280, Dante auf .120; MAC = Dante-
  MAC + 2). Das Gerät kündigt sie nur per mDNS (`_oca._tcp`) an, das Dante-Modul nennt
  sie nicht — deshalb wird sie im Dialog „Preamp…" eingetragen (Hostname oder IP,
  Port fest 49280), gespeichert in `config["preamps"]`.
- Befehle byte-genau gegen `Gain.pcapng` (Neutriks DPRO Controller; nicht im Repo, enthält
  fremden Verkehr). Route `POST /api/devices/preamp`, `Engine.set_preamp`.
- Ausgänge (`Ausgang.pcapng`, nur Ausgang 1): Mute = Objekt 5, Pegel = Objekt 7 (0–255,
  0xff oben). Die dB-Skala des Pegels ist NICHT bekannt — das GUI zeigt Prozent.
- Pad = Objekt 2 (1 = Pad drin), belegt durch `Pad.pcapng`. Dieser Capture enthält auch den
  Verbindungsaufbau: kein Login, der erste Befehl folgt direkt auf den TCP-Handshake.
- +48 V = Objekt 3, MIC/LINE = Objekt 8 (0 = MIC, 1 = LINE), belegt durch `Gain2.pcapng`.
  +48 V einschalten fragt im GUI nach.
- OFFEN: Lesen der Werte ist in keinem Capture (auch beim Verbindungsaufbau in
  `Pad.pcapng` fragt der Controller Gain und Schalter nicht ab): das GUI zeigt, was das Gateway zuletzt gesetzt
  hat; `set_value` öffnet je Befehl eine Verbindung.
- AVIO-Analogpegel (`dante.build_avio_level`, Settings-Port 8700, Meldung `0x100a`): fünf
  feste Stufen je Kanal, byte-genau gegen `Pegelpgel.pcapng` (Dante Controller, AVIO-DAO1).
  Das Gerät meldet seinen Pegel nach jeder Änderung als `0x100b` auf dem Statuskanal
  (`dante.note_avio_level`) — so sieht das GUI auch Änderungen aus dem Dante Controller.
  Abfrage: dieselbe Meldung `0x100a` mit leerem Rumpf (`build_avio_level_query`, belegt
  durch `DVS.pcapng`); das GUI fragt beim Öffnen des Dialogs.
  Erkannt am Produktnamen (`AVIO-DAI…` Eingang, `AVIO-DAO…` Ausgang). Eingangs-Adapter
  und Kanal 2 sind UNVERIFIZIERT (Capture hat nur einen Ausgang). netaudios Bytes für
  diesen Befehl sind um ein Byte verschoben und wurden vom Gerät ignoriert.
  Dialog „Analog level…", Route `POST /api/devices/level`.
- LIVE UNVERIFIZIERT.

## Lawo über Ember+ (Stand 2027-01-02)

- `legacy2nmos/ember.py` (S101/Glow-Client), `legacy2nmos/lawo.py` (`LawoManager`).
  Gegen eine A__mic8 (Firmware 4.3.1.2, 192.168.97.130:9000) nur LESEND geprüft.
  Der Client hatte bis dahin zwei Fehler, mit denen kein Gerät antwortet: die
  S101-Prüfsumme ist CRC-16 reflektiert (0x8408, invertiert), und jede Glow-Nachricht
  braucht den Wurzel-Rahmen `[APPLICATION 0]`.
- Sender: `/ravenna/routing/outputs/<if>/streams/<stream>/senders/<sender>/sdp` — das
  SDP schreibt das Gerät, das Gateway liest es (`LawoManager.read`, bei jedem
  Geräte-Scan: `Engine._scan_lawo`). Das Gerät schreibt immer zwei Beine; ein
  ungenutztes (0.0.0.0) fällt weg (`lawo.primary_sdp`). Origin `lawo`; SAP spielt für
  Lawo keine Rolle (eine SAP-Ankündigung desselben Streams legt nichts an).
- Je Lawo-Gerät ein eigenes NMOS-Device (`_build_lawo_device`, ID aus Node-ID + Host +
  Port), Name = `/identity/role`, Asset-Tags aus `/identity`.
- Sender anlegen/löschen (`create_lawo_sender`, `lawo.delete_sender`): an der A__mic8
  geprüft (anlegen, zurücklesen, löschen; Gerät danach wieder im Ausgangszustand).
  `createOutputStream` → `createOutputStreamSender` → `connectChannel` je Kanal →
  `setOutputStreamLabel` → `saveRouting`. Das Gerät lässt `success` in der Antwort weg,
  wenn es geklappt hat; Fehler kommen als JSON im Ergebnis-String. Es nimmt einen
  Eingang, den es nicht hat, ohne Fehler an — der Bereich wird deshalb im Gateway
  geprüft. Das SDP trägt als `s=` nur den Stream-Schlüssel; der Name ist das Label.
  Die Firmware hat mehr Funktionen als das Handbuch (`createOutputStreamSenderEx`,
  `subscribeSDP`, `connectChannels`, …).
- Receiver (`tests/test_lawo_receivers.py`; an der A__mic8 geprüft: anlegen, schalten,
  lösen, umbenennen, löschen; Gerät danach wieder im Ausgangszustand): jeder Rx-Stream
  (`/ravenna/routing/inputs/<if>/streams/<stream>`) ist ein NMOS-Receiver des Lawo-Devices.
  `ReceiverMap.lawo` = `{host, port, interface, stream, outputs}`, `dante_device_ip == ""`,
  NICHT in der Config — das Gerät ist die Wahrheit (`ReceiverManager.sync_lawo`, ID =
  uuid5(Device-ID, `receiver/<if>/<stream>`)). IS-05-Aktivierung → `subscribeSDP` mit dem
  SDP (ohne Transport-File wird eines aus den Transport-Parametern geschrieben), Lösen →
  `subscribeSDP` mit leerem SDP. Eine am Gerät gemachte Verbindung erscheint als aktiv.
  Status `status/primary/status`: 6 = empfängt, 4 = „No RTP Packets received!", 0 = nichts
  (auch beim eigenen Sender des Geräts). Kanäle spielen dort, wo sie per `connectChannel`
  auf einen physischen Ausgang geschaltet sind (`outputs/line0/_N/input`); das geht schon
  vor der ersten Quelle. Anlegen: `createInputStream` (delay 500 wie der vorhandene
  Receiver, Einheit nicht geklärt) → `connectChannel` → `setInputStreamLabel` →
  `saveRouting`. Lawo-Receiver stehen im Lawo-Tab, nicht in `dante.receivers`; IS-08 und
  Dante-Abfragen lassen sie aus. Mit keinem Controller und keiner echten Registry geprüft.
- Link-Offset: der `delay` des Rx-Streams zählt in Samples (48 kHz) und ist IS-05
  `ext_link_offset_delay` (µs). Der Parameter selbst ist nur lesbar; `forceInputStream`
  schreibt den Stream neu und behält Quelle und Ausgänge (am Gerät gesehen, auch bei
  laufendem Empfang; ob es dabei knackt, ist nicht gehört). Neue Receiver: 144 Samples
  = 3 ms (`lawo.DEFAULT_DELAY`).
- Preamp (`LawoManager.preamp` / `set_preamp`, Dialog „Preamp…", Routen
  `GET`/`POST /api/lawo/preamp`): `/IoControl/Boards/_0/InputChannels/_N/MicLine/…`.
  Je Eingang LineMode, Mic-Gain (−4…55 dB) und Line-Gain (−24…35 dB), Pad (20 dB),
  +48 V, Low Cut (aus/40/80/140 Hz). Werte und Grenzen kommen vom Gerät; es kappt einen
  Gain an der Grenze. An der A__mic8 geprüft (Eingang 8), ausser +48 V einschalten.
- Ember+-Schreiben ging bis 2027-01-02 an keinem Gerät: ParameterContents ist ein SET
  (Tag 0x31, nicht 0x30) und der Wert Feld [2] (nicht [1]). REAL ist NICHT X.690:
  Mantisse mit führender 1 (libember), `80 04 03` = 24.0 (`ember._dec_real`/`_enc_real`).
- Gerät meldet sich selbst (`legacy2nmos/lawo_home.py`, `Engine._lawo_reported`): Steht im
  Lawo-GUI als HOME-Adresse die des Gateways, verbindet sich das Gerät auf TCP 4222
  (NATS, unverschlüsselt, ohne Login) und schickt `allocate.devices` mit Hostname
  (`TicketID: #ember-client@<host>`) und Geräte-UUID. Das Gateway antwortet nur INFO und
  PONG, beantwortet die Zuteilung NIE (kein HOME-Server) und nimmt die Absender-Adresse
  als Lawo-Gerät auf, wenn dort Ember+ (9000) antwortet. Port: `config["lawo_home_port"]`
  (0 = aus), nur wenn `lawo_enabled`. An der A__mic8 geprüft (nach 14 s aufgenommen).
  Ein im GUI entferntes Gerät kommt bei seiner nächsten Verbindung wieder.
- Noch nicht gebaut: BCP-008 aus `/ptp/status` und Sync-Lock, IS-08
  (`channels/_N/input`, `outputs/line0/_N/input`), Ausgangs-Gain (nur lesbar gemeldet).

## Cymatic / Archwave über HTTP (Stand 2027-01-02)

- `legacy2nmos/cymatic.py` (`CymaticManager`), Protokoll nach Archwaves „AES67
  Configuration Protocol" (HTTP + JSON, Port 80). Gegen einen Cymatic uT24 (Firmware
  4078, 192.168.97.126) geprüft: lesen, Ausgänge schalten und lösen, Delay setzen,
  Gerät danach wieder im Ausgangszustand.
- Sender: jede eingeschaltete Source mit dem SDP, das das Gerät schreibt (`/status`).
  Origin `cymatic`, eigenes NMOS-Device je Gerät (`_build_cymatic_device`, ID aus
  Node-ID + Host), Name und Asset-Tags vom Gerät, MAC als Instance-ID.
- Receiver: ein „output" des Geräts ist EIN Kanal, der einen Kanal eines Streams nimmt
  (`manualSDP` + `manualSDPChannel`, ab 1). Mehrere Kanäle in Folge sind ein
  NMOS-Receiver: Standard 2 (Stereo-Paar, `cymatic.RX_GROUP`), je Gerät einstellbar
  (`rx_group` im Geräte-Eintrag, Route `POST /api/cymatic/group`, Auswahl im Tab).
  ID = uuid5(Device-ID, `receiver/<erster Kanal>`). `ReceiverMap.cymatic` =
  `{host, first, delay}`, nicht in der Config; `ReceiverMap.foreign` = Lawo oder Cymatic
  (kein Dante). Der Name einer Gruppe liegt im Gateway (`rx_labels`), das Gerät kennt
  keinen. Löschen geht nicht (Hardware-Kanäle).
- IS-05: Aktivierung schreibt SDP und Kanal in jeden Ausgang der Gruppe (`connect`,
  ganzes `/outputs`-Objekt zurückschreiben), Lösen leert sie. Eine am Gerät gemachte
  Verbindung erscheint als aktiv (`ReceiverManager._device_state`, gemeinsam mit Lawo).
  Status je Ausgang: 5 = empfängt, 4 = wartet (rot), 0 = nichts.
- Link-Offset: `playoutDelay.delayInSamples` gilt fürs GANZE Gerät; IS-05
  `ext_link_offset_delay` setzt ihn (ohne Neustart übernommen), Grenzen vom Gerät.
- Lawo- und Cymatic-Geräte werden in einer eigenen Schleife gelesen
  (`Engine._other_devices_loop`), unabhängig davon, ob Dante an ist.
- OFFEN: Status 5 („Receiving") wurde am Testgerät nie gesehen — auch mit laufenden
  Streams blieb es bei 4. Ob das Gerät so wirklich empfängt, ist nicht gehört. Mit
  keinem Controller und keiner echten Registry geprüft (`tests/test_cymatic.py`).
  Nicht gebaut: PTP-Status nach BCP-008, IS-08, Sender anlegen/ändern.

## Steuer-Port (ARC)

- Standard 4440. Kündigt ein Gerät per mDNS (`_netaudio-arc._udp`) einen anderen Port
  an und antwortet dort, gehen alle Kommandos dorthin (`dante.ARC_PORTS`,
  `dante.arc_port`). Geräte, die nur per DNS-Discovery (Unicast-Ankündigung) gefunden
  werden, werden weiter auf 4440 gefragt — ihr Port ist aus der Ankündigung nicht bekannt.

## OFFENE PUNKTE

1. **`0x3410`-Bind**: In Dante3.pcapng nicht enthalten (nur 0x3400-Queries). Rolle
   weiter offen; wir senden ihn wie in der funktionierenden ch1-Sequenz. `@20:22`
   (Zielkanal) bleibt Hypothese.
2. **Live-Test** nur gegen ein TESTGERÄT (AES67 an, 48 kHz, PTP gelockt).
3. **Sync-Domain (PTP)** noch NotUsed — PTP-Status per Conmon (Typ 0x0020) ergänzen.
4. **`@52:54` für Ziel-Kanäle >2** verifizieren (Capture mit 4/8 Kanälen).
5. Unklares Feld: `0x3201 @16` (`4202`) — bleibt Template. `@74:80` ist die
   SDP-Session-ID (`o=`-Zeile, 48 Bit; 8ch.pcapng, Dante Controller) und wird seit
   1.30.6 aus dem SDP gesetzt; ohne SDP bleibt der Template-Wert `0x1E240`.
   Live-Wirkung noch UNVERIFIZIERT (Sender lief beim Test nicht).

## Sicherheit / Betrieb

- Das Gateway arbeitet **immer live**: eine IS-05-Schaltung sendet die Dante-Kommandos
  direkt und setzt den AES67-Prefix passend zur Multicast. Teile des Empfangspfads
  sind noch reverse-engineert — nur gegen Testgeräte verifizieren.
- Docker braucht `network_mode: host` (SAP-Multicast, mDNS, erreichbare Manifest-IPs).
- Config (Node-IDs! manuelle SDPs, Receiver) liegt im OS-Config-Verzeichnis
  `Legacy2NMOS/` und migriert automatisch von den alten Pfaden (SAPDante2NMOS/Dante2NMOS/SAP-2-NMOS).

## Befehle

```bash
.venv/bin/python -m pytest -q        # Offline-Tests
.venv/bin/python app.py              # Desktop (pywebview); --headless / --browser
docker compose up -d --build         # Container; Image: gemini2350/legacy2nmos
```

CI (`.github/workflows/docker-publish.yml`): pytest-Gate, dann Multi-Arch-Build
(amd64+arm64) nach Docker Hub. Secret `DOCKERHUB_TOKEN` ist im Repo hinterlegt.
