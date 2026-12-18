# Dante AES67 – Reverse Engineering der Empfangs-Seite (RX)

Analyse der Capture `Dante.pcapng` (875 Pakete). Ziel: das Kommando finden, mit dem
Dante Controller ein Dante-Gerät dazu bringt, einen **AES67-Flow zu empfangen**.

## Setup in der Capture

| Rolle | Adresse | Bemerkung |
|-------|---------|-----------|
| Dante Controller (Software) | `192.168.97.100`, Quellport `64445` | schickt die Steuerkommandos |
| **Ziel-Gerät (Empfänger)** | `192.168.97.101` | unser Gerät |
| weitere Geräte | `.196`, `192.168.99.93` | im Netz sichtbar |
| PTP-Grandmaster / Clock | `192.168.99.1` | 542 Pakete, v.a. PTP (319/320) |

Beobachtete Ports: **319/320** (PTP), **8700/8702/8708** (ConMon-Status, Multicast an
224.0.0.23x), **4440** (ARC / Audio-Control – hier laufen die Kommandos), **5353** (mDNS).

Wichtig: **Kein SAP-Traffic (Port 9875)** und **keine 239.x-AES67-Multicast-Adressen**
in der Capture. Das ist also die **Dante-interne AES67-Steuerung** über das proprietäre
Control-Protokoll — nicht der SAP/SDP-Weg, über den ein *Fremd*-AES67-Sender entdeckt würde.

## Protokoll-Framing (bestätigt, wie netaudio-Core)

Alle Kommandos auf Port 4440 folgen dem `protocol_packet`-Layout:

```
Offset  Feld
0:2     Protokoll-ID   (0x2809 = AES67-Config, Antworten teils 0x2801)
2:4     Länge (Bytes gesamt)
4:6     Transaction-ID (pro Request hochgezählt)
6:8     Opcode
8:10    0x0000 (Trenner)
10:     Body
```

## Die RX-relevanten Opcodes (ctrl -> Gerät, Port 4440)

| Opcode | Länge | Rolle |
|--------|-------|-------|
| `0x3410` | 28 B | **Flow-Bindung** (einmalig): bindet den Flow an einen Ziel-Dante-RX-Kanal. Nur in Capture 2 (neue Flow-Anlage). |
| `0x3201` | 112 B | **Quellkanal mappen** (je Aufruf): legt einen Quell-Stream-Kanal in den Flow. |
| `0x3400` | 34 B | Kanal-Info abfragen (Antwort enthält Kanalnamen `Ch 1` / `CH1`) |
| `0x3600` | 34 B | RX-Status/Flow-Liste abfragen (Polling) |

### Beweis aus Capture 2 (`dante2.pcapng`)

Sechs `0x3201`-Kommandos, **Byte 102 = 1,2,3,4,5,6** = exakt die sechs gerouteten
Stream-Quellkanäle. Davor genau **ein** `0x3410` mit Zielfeld `0001` = Dante-RX-Kanal 1.
Damit ist Byte 102 eindeutig der **Quellkanal im Stream** (nicht der Zielkanal).

Die `0x3xxx`-Range ist die Empfänger-Seite (vgl. netaudio: `0x3001` RX-Kanalname,
`0x3010/0x3014` Subscription add/remove). `0x3201` unter Protokoll `0x2809` ist damit
konsistent die **AES67-Empfangs-Konfiguration**.

## Feldkarte Opcode `0x3201` (112 Byte)

> **Korrektur (Dante3.pcapng, 2026-07-16):** Die ursprüngliche Annahme, Offset 102
> sei der Ziel-RX-Kanal, war falsch. **Offset 102 = Quell-Stream-Kanal.** Der
> **Ziel-Dante-RX-Kanal** steht in **zwei** Feldern: `@96:98` (Kanalnummer direkt)
> und `@52:54` (Begleitwert). Byte-genau bestätigt: Kanal 1 → (`@52:54`=0x0002,
> `@96:98`=0x0001), Kanal 2 → (0x0008, 0x0002). Der Bug „nur Kanal 1 geschaltet"
> kam daher, dass beide Zielfelder ungepatcht auf Kanal 1 blieben.

> **Korrektur 2 (2026-12-16):** `@52:54` ist **kein** Begleitwert des Zielkanals,
> sondern die **Kanalzahl des Streams**. In Dante3.pcapng steht im SAP-SDP
> `L24/48000/8`, und alle zwölf `0x3201` tragen dort 8, für Ziel-Kanal 1 wie 2.
> Wir liessen den Template-Wert 2 stehen: Mono-Streams (und solche mit mehr als
> 2 Kanälen) wurden falsch zerlegt und klangen verzerrt. Der Wert 1 für Mono ist
> daraus abgeleitet, ein Dante-Controller-Mitschnitt mit Mono fehlt noch.

Diff der frühen Captures (#509, #681, #794): dort änderte sich nur Transaction-ID
und Offset 102 — weil alle denselben Ziel-Kanal hatten und nur der Quellkanal
variierte.

```
Offset  Bytes           Bedeutung (bestätigt / vermutet)
  0:2   2809            Protokoll AES67-Config          [bestätigt]
  2:4   0070            Länge 112                        [bestätigt]
  4:6   00xx            Transaction-ID                   [bestätigt]
  6:8   3201            Opcode                           [bestätigt]
 8:10   0000            Trenner                          [bestätigt]
   16   4202            ? Flow-/Format-Kennung           [vermutet]
 52:54  00 02 / 00 08   Kanalzahl des Streams (SDP rtpmap)  [BESTÄTIGT, siehe Korrektur 2]
   68   c0 a8 01 64     Source-IP 192.168.1.100 (Sender, unicast)  [BESTÄTIGT]
   76   0001e240        0x1E240 (=123456) Session-/Stream-Feld     [offen]
 96:98  00 01 / 00 02   >> ZIEL-Dante-RX-Kanal <<                   [BESTÄTIGT via Dante3]
  102   01..06          >> QUELL-Stream-Kanal <<                    [BESTÄTIGT: 1..6]
  106   13 8c           RTP-Port 5004                               [BESTÄTIGT]
  108   ef 01 01 01     Multicast 239.1.1.1                         [BESTÄTIGT]

### Opcode 0x3410 (Flow-Bindung, 28 B)

```
    4:6   Transaction-ID                              [BESTÄTIGT]
   16     08            Flow-Slot / -ID?              [offen]
   20:22  00 01         Ziel-Dante-RX-Kanal (=1)      [HYPOTHESE, passt zu "auf dante ch1"]
   22:24  00 03         ?                             [offen]
```
```

Hex der ersten Instanz (#509):
```
280900700020 3201 0000 010100100000000042020000000000000000000100000000
0068000000000000000000030040000000000002006000000000000000001000000b
c0a80164 000000000001e240 00000000000000000000000000000000 0001 0002 000001 00
0802138cef 010101
```

## Was gesichert ist vs. was noch fehlt

**Gesichert:**
- Empfangs-Steuerung läuft über Protokoll `0x2809`, Port 4440.
- `0x3201` ist der schreibende RX-Konfig-Befehl; `0x3400`/`0x3600` sind Abfragen.
- Offset 102 ist der Kanal-/Slot-Selektor (variierte 1→2).
- Framing identisch zum bereits offengelegten netaudio-Schema.

**Noch nicht gesichert (nur eine Flow-Konfiguration in der Capture):**
**Per bekannter Flow-Parameter bestätigt** (Source 192.168.1.100 / Multicast 239.1.1.1 /
Port 5004): Source-IP @68, RX-Kanal @102, RTP-Port @106, Multicast @108. Der Builder
reproduziert das Originalpaket damit byte-genau.

**Noch offen:**
- Bedeutung von Offset 76 (`0001e240`) und der `4202`-Kennung @16 (bleiben im Builder
  als Template-Werte erhalten).
- Ob `0x3201` einen Flow **anlegt** oder eine bestehende **Subscription referenziert**,
  und ob die `0x3600`/`0x3400`-Queries zwingend vorausgeschickt werden müssen.
- Verhalten bei >255 Kanälen (Feld @102 ist 1 Byte).

## Nächster Schritt: gezielte Captures zum Festnageln

Um die Feld-Semantik zu bestätigen, jeweils **eine Variable ändern** und mitschneiden
(Wireshark-Filter: `udp.port==4440 || udp.port==8700 || udp.port==9875`):

1. **RX-Kanal variieren:** denselben Flow einmal auf RX-Kanal 1, einmal auf 3, einmal 8
   abonnieren. -> bestätigt Offset 102 (und ob weitere Bytes mitwandern).
2. **Multicast-Adresse variieren:** zwei Flows mit unterschiedlichen, dir bekannten
   AES67-Multicast-Adressen empfangen. -> lokalisiert das Adressfeld eindeutig.
3. **Fremd-Sender testen:** wenn ein Nicht-Dante-AES67-Sender empfangen werden soll,
   eine Capture *inkl. Port 9875 (SAP)* machen — dann sehen wir, ob Dante zusätzlich
   über SDP/SAP geht (anderer Pfad als hier).

Schick die neuen `.pcapng` — ich diffe sie und baue daraus den bestätigten
Python-Kommando-Builder für `0x3201` (analog `build_create_tx_flow`).

## AES67 Multicast Prefix (per Gerät) — bestätigt via prefix_l.pcap (2026-07-16)

Der AES67-Multicast-Bereich eines Geräts ist `239.<prefix>.x.x`. Aus einem
Dante-Controller-Mitschnitt (Prefix 69 → 99 → 69):

**Schreiben — Opcode `0x1101` (20 B):**
```
2809 0014 <txid> 1101 0000 0101 8060 0010 ef PP 0000
                                              └ @17 = Prefix (0x45=69, 0x63=99); @16=0xEF (239)
```
Antwort (RESP) spiegelt das Paket mit @9: 00→01.

Die vier Byte des Werts sind `ef PP 00 00`, also die Null-Basis der /16; die
hinteren zwei Bytes akzeptiert das Geraet beim Schreiben (ACK), sind aber
keine Maske — `ef 00 ff ff` wird vom Geraet trotzdem als `239.0.x.x`
interpretiert (am AVIO 2026-12-18 geprueft).

**Prefix nur zum Zeitpunkt des 0x3201-Setup geprueft (2026-12-18, AVIO):**
Ein laufender Receive bleibt stehen, auch wenn der Prefix danach auf ein
anderes /16 wechselt. Mehrere Receiver mit unterschiedlichen /16 koennen also
gleichzeitig laufen — das Gateway setzt den passenden Prefix je Aktivierung
(`_sync_prefix`), die bestehenden Subscriptions behalten ihre Adresse.
Getestet: `set 69` → RX ch1 auf 239.69.1.1 (status 14), `set 55` → ch1 bleibt,
RX ch2 auf 239.55.2.2 (beide status 14 nebeneinander). Ein Geraete-Reboot
loescht die Subscriptions aber, und nur der zuletzt gesetzte Prefix ist
persistent — darum aktiviert das Gateway beim Wiederkommen des Geraets
jeden Receiver neu (`_reactivate_after_reboot`).

**Lesen — Opcode `0x1100` Info-Query:**
Request `2809003e00df1100…00660214` (62 B): `0019` und 25 Codes. Die Antwort
traegt ab Byte 12 je Code ein Paar (Code:2, Wert:2), Byte 10 zaehlt sie. Bei
Codes ab `0x8000` ist der Wert ein Offset ins Paket, dort steht die Zahl. Kennt
das Geraet einen Code nicht, schickt es `0000 <Code>`.

Der Prefix ist Code `0x8060`: Offset auf `ef PP 00 00`. Bis v1.24.1 wurde er
ueber die Position vom Ende gelesen, abgesichert ueber die Schlussbytes
`1e8480`. Das ist aber der Wert von Code `0x8321` (2 000 000 ns) und laesst
sich aendern — bei einem Geraet mit 3 ms wurde der Prefix nicht gefunden.

**Code `0x8321` = AES67-Empfangslatenz (2026-12-18, AVIO):** ab Werk 2 ms.
Schreiben mit `0x1101`: `2809 0014 <txid> 1101 0000 0101 8321 0010 002dc6c0`
(3 000 000 ns). Dante Controller zeigt danach 3 ms an. Der Wert gilt fuer
Streams, die danach verbunden werden; ein laufender Stream behaelt seinen.

Grenzen: Code `0x8306` (kleinster Wert, bei diesem AVIO 1 000 000 ns) und
Code `0x8302` (groesster Wert, 10 979 167 ns), beide eingeschlossen. Ein Wert
ausserhalb wird **nicht uebernommen**: Die Einstellung bleibt, wie sie war. Die
Antwort meldet trotzdem Status OK, traegt aber den geltenden Wert — ob der
Befehl gewirkt hat, zeigt also nur der Vergleich mit dem gesendeten Wert.
(Eine erste Messreihe sah nach «wird auf die Grenze gesetzt» aus, weil der
Wert dabei gerade auf der Grenze stand.)

Builder/Parser: `dante.build_set_aes67_latency`, `parse_set_aes67_latency`,
`set_aes67_latency`, `parse_aes67_latency`; im UI der Stift hinter der Latenz.

In NMOS ist das der IS-05-Transportparameter `ext_link_offset_delay`
(Parameterregister, Mikrosekunden) der Receiver: ein gestagter Wert wird bei der
Aktivierung vor Bind und Map geschrieben (`ReceiverManager._sync_link_offset`).

Builder/Parser: `dante.build_set_aes67_prefix`, `read_aes67_prefix`,
`set_aes67_prefix`, `parse_aes67_prefix`. Schreiben geht direkt aufs Geraet (immer live).

## AES67 Multicast TX Flow anlegen — bestätigt via tx_ch.pcap (2026-07-16)

Opcode `0x2601` (CREATE_TX_FLOW, AES67). Kontrollierte Captures (AVIO USB,
alle mit Multicast 239.69.236.153:5004): CH1, CH2, CH1+2.

**1-Kanal-Flow (112 B):** Quell-TX-Kanal @96:98, Port @106:108, Multicast @108:112.
CH1 und CH2 unterscheiden sich in genau einem Byte (@97) — alle Zähl-/Längenfelder
sind identisch.

**2-Kanal-Flow (116 B):** Kanal-IDs @96:98 und @98:100, Port @110:112,
Multicast @112:116. Die internen Zählfelder (Länge @89, @22, 0a15, 040b, 0507)
haengen nur von der Kanal-ANZAHL ab, nicht von den Kanal-Werten — daher genuegt
das Patchen von Kanal-IDs + Multicast + Port (byte-exakt getestet).

Builder: `dante.build_create_tx_flow(channels, multicast, port)` /
`create_tx_flow(...)`. >2 Kanaele brauchen weitere Captures.

## Multicast TX Flow loeschen — bestaetigt via delete_flow_neutrik.pcapng (2026-07-21)

Flow-Management laeuft fuer ALLE Geraete ueber classic proto `0x2801`: `0x2200`
Flow-Summary, `0x2204` Flow-SDP, `0x2202` Delete. Delete-Request (16 B):
`2801 0010 <txid> 2202 0000 0001 <flowid:4>` — Flow-ID @12:16. Geraete-ACK:
`2801 000a <txid> 2202 0001 …` (0x0001 @8:10 = OK). Die Flow-ID steht auch im
SDP-Session-Namen `s=Name : <flowid>`; `0x2204` je Slot 1..N liefert die SDP,
sodass die Flow-ID einer Multicast direkt am Geraet (ohne SAP) ermittelbar ist.
Builder: `dante.build_delete_tx_flow`, `delete_tx_flow`, `find_flow_id`. Der angelegte Flow wird vom Geraet per SAP announced und taucht damit
automatisch als NMOS-Sender auf.


## RX-Kanal unsubscriben — bestaetigt via unsubscribe_avio.pcapng (2026-07-21)

Der Unsubscribe eines Dante-RX-Kanals ist der **0x3410-Bind allein**, ohne
folgende 0x3201-Map. Im Capture (AVIO, Kanal 1+2 unsubscribed) gibt es KEIN
einziges 0x3201; die einzigen Aktions-Requests sind zwei 0x3410-Binds, byte-
identisch zum Subscribe-Bind. Danach faellt die Subscription-Status-Query
(0x3600) von 144 B (mit Multicast/Quelle) auf 22 B leer. Der Bind leert also den
Kanal; im Subscribe weist die nachfolgende Map die Quelle zu. Geraete-ACK:
`2809 0014 <txid> 3410 0001 …`. Builder: `dante.build_clear_channel` (==
`build_bind`), `clear_subscription`; verdrahtet in `ReceiverManager._deactivate`.


## Lesepfad ohne netaudio — eigene Abfragen (2026-12-07)

netaudio ist ab 0.6 keine Bibliothek mehr (nativer Daemon mit eigenem Webdienst),
deshalb fragt das Gateway die Geraete selbst ab. Layouts an AVIO USB-C, AVIO
Analog-Out, AVIO Bluetooth, Neutrik NA2 und QSC Core abgeleitet und gegen den
Parser von netaudio 0.2.5 verglichen (identische Ergebnisse, auch mit aktiver
Subscription = Statuscode 14).

Discovery: mDNS `_netaudio-arc._udp.local.` -> Hostname, Adressen, ARC-Port,
TXT `model` / `mf`.

ARC (proto `0x27ff`, Antwort-Status `0001` @8:10):

| Opcode | Inhalt |
|---|---|
| `0x1002` | Geraetename, NUL-terminiert ab Byte 10 |
| `0x1000` | TX-Anzahl u16 @12, RX-Anzahl u16 @14, Lock u16 @34 (!=0 = gesperrt) |
| `0x3000` | RX-Kanaele, Request `27ff 0010 <txid> 3000 0000 0001 <start> 0000` (start = Seite*16+1). Records a 20 Byte ab Byte 12: +0 Nummer, +4 Offset Formatblock (= Ende der Records), +6 Offset TX-Kanalname, +8 Offset TX-Geraetename, +10 Offset RX-Name, +12 RX-Status, +14 Subscription-Status |
| `0x1100` | Byte 10 = Anzahl (Code:2, Wert:2)-Paare ab Byte 12; Code `0x8020` zeigt auf die Samplerate (u32) |
| `0x1100` proto `0x2809` | gleiche Paarliste; Code `0x0063` = AES67-Modus (3 = an, 1 = aus oder nicht angeboten, 0 = kein AES67-Modus), Prefix wie oben |

Lock-Bit und Paging (>16 RX-Kanaele) sind nur gegen den netaudio-Parser
verifiziert, nicht an einem gesperrten bzw. grossen Geraet.

Conmon (`224.0.0.231:8702`, nach "Audinate": Klasse:2, Typ:2):

- Typ `0x0100..0x01fd` = Konfigurationsaenderung -> Rescan. Beobachtet: `0102`/`0105`
  RX-Subscription, `0104`/`010c`/`010d` TX-Flow.
- Typ `0x1007` = AES67-Zustand, Byte 0x21: Bit 0 laeuft, Bit 1 konfiguriert. Wird
  per Probe (Settings-Paket op `073a 1006`, Sequenz `0x1007`, UDP 8700) angefragt;
  Geraete mit ausgeschaltetem AES67 antworten nicht.
- Typen `0011`, `0020`, `0040`, `0060`, `00c0`, `01fe` sind Status/Metering — kein Rescan.

## Unsubscribe: 0x3014 fuer alle Geraete (2026-12-07)

Der AES67-Bind (`0x3410`, proto `0x2809`) als Unsubscribe funktioniert nur auf der
AVIO-Familie. Neutrik NA2 antwortet darauf mit Fehlercode `0x0030`
(`2809 000a <txid> 3410 0030`) und behaelt die Subscription — subscriben klappt
dort trotzdem, weil das `0x3201`-Mapping allein reicht.

Standard-Unsubscribe (proto `0x27ff`): `27ff 0010 <txid> 3014 0000 0001 0000 <kanal:2>`,
ACK `27ff 000a <txid> 3014 0001`. Live auf AVIO USB-C und Neutrik NA2: Status
faellt jeweils auf 0. `dante.clear_subscription` nimmt `0x3014` und faellt nur bei
fehlendem ACK auf den Bind zurueck.

Ein ACK ist nur Opcode-Echo **plus** Statuswort `0001` (`dante.acked`). Das reine
Opcode-Echo kommt auch bei abgelehnten Befehlen.

RX-Statuswort (Record +12): `0x0101` mit vorhandenem Flow, `0x0100` nach Loeschen
des Flows — bei gleichbleibendem Subscription-Status 14. Bedeutung fuer die
Ampel noch nicht gegen Dante Controller abgeglichen.

## RX-Status: 14 ist nicht "no audio" (2026-12-07, gegen Dante Controller geprueft)

Subscription-Status 14 = "manuell konfiguriert", der Normalzustand jedes per
Adresse gemappten AES67-Flows auf AVIO / Neutrik. Ob Audio ankommt, steht im
RX-Statuswort (Record +12): Bit 0 gesetzt (`0x0101`) = Flow wird empfangen
(Dante Controller: gruen), geloescht (`0x0100`) = kein Audio. Genelec meldet bei
Audio stattdessen Status 10. Auswertung: `dante_devices.stream_health(status, rx)`.

## TX-Kanalliste und Multicast-Aenderung per IS-05

- `0x2000` (Namen): Records a 8 Byte ab Byte 12 — Nummer, Flags, Format-Offset,
  Namens-Offset. `0x2010` (Labels): Records a 6 Byte — Nummer, Nummer,
  Label-Offset. Byte 11 = Anzahl Records, 32 Kanaele je Seite
  (`27ff 0010 <txid> 2000|2010 0000 0001 <start> 0000`).
- Flow-Slots: der Slot von `0x2204` ist die Flow-ID. AVIO vergibt ab 2, Neutrik
  ab 16 — also alle 32 Slots abfragen (leere antworten sofort).
- Einen "Flow aendern"-Befehl kennen wir nicht. Ein IS-05-PATCH auf
  `senders/<id>/staged` mit neuer `destination_ip` loescht den Flow (`0x2202`) und
  legt ihn mit denselben Kanaelen neu an; der NMOS-Sender behaelt seine ID. Die
  Kanaele stammen aus der eigenen Aufzeichnung oder aus der `i=`-Zeile der
  Geraete-SDP (Namen -> Nummern ueber die TX-Kanalliste). Liegt die neue Adresse
  ausserhalb von 239.<Prefix>, wird der geraeteweite Prefix umgestellt — das
  betrifft auch, was das Geraet empfangen kann.

## Metering (Signalanzeige) — nur Format bekannt, nicht implementiert

Dante Controller bekommt alle 100 ms ein Paket an seine IP, Port 8751:
`ffff 0022 <seq> 0000 <geraete-mac> 0000 "Audinate" 0300 <tx:2> <rx:2>` + je ein
Pegelbyte pro TX- und RX-Kanal (`0xfe` = Stille). Start per Steuerport 8800
(`1200 … 3010`, enthaelt IP/Port des Controllers). Ein Start ohne vorherige
Controller-Anmeldung wird bestaetigt, liefert aber keine Pegel.

## Metering beim AVIO: steht im Heartbeat (metering_avio_dc.pcap, 2026-12-07)

Der AVIO nimmt das Pegel-Abo (Port 8800) nicht an (leere Bestaetigung, keine
Pegel). Mit offenem Dante Controller (Geraeteansicht AVIO, Lautsprecher gruen)
gibt es gar keinen Unicast-Verkehr — die Pegel stehen im Heartbeat, den das
Geraet von sich aus etwa jede Sekunde an `224.0.0.233:8708` sendet:

`fffe <len> <seq> 0000 <mac> "Audinate" <8 B>`, danach Bloecke `<size:2> <typ:2> <daten>`.
Block `0x8002`: nach 24 Byte Blockkopf je ein Pegelbyte pro TX-, dann pro
RX-Kanal (`0xfe` = Stille; `0xff` beim AVIO Analog-Out ohne Signal). Beispiel:
`… fefe 1717` = TX still, RX 1+2 mit Signal. `legacy2nmos/metering.py` hoert
mit; Neutrik liefert dagegen nur per Abo.

## Discovery ueber Subnetzgrenzen: Geraete melden sich beim "Domain Manager" (2026-12-07)

Dante-Geraete suchen per Unicast-DNS nach einem Dante Domain Manager:
`default._dante-ddm-d._udp.<DNS-Suchdomain>` (SRV, UDP 8000). Zeigt der Eintrag auf
das Gateway, schickt jedes Geraet — aus jedem Subnetz, alle paar Sekunden — ein
Paket an UDP 8000. Aber nur einige Minuten lang (gemessen 2026-12-07 am
Produktiv-Gateway: rund fuenfeinhalb Minuten nach dem Aufloesen des Eintrags,
danach Stille). Die Meldung ist also der Fund, kein Lebenszeichen: Das Gateway
behaelt ein einmal gemeldetes Geraet, solange es die ARC-Abfrage beantwortet
(`dante.note_alive`), und vergisst es 5 Minuten nach der letzten Meldung oder
Antwort. Gespeichert wird nichts (bewusste Entscheidung, 2026-12-07): Die
Erkennung laeuft allein ueber diese Meldungen; nach einem Neustart des Gateways
ist ein Geraet wieder da, sobald es sich das naechste Mal meldet. Wer ein Geraet
fest haben will, traegt es mit "+ Add device" ein.

`1001 <len:2> <4 B> <Geraete-ID: 8 B> …` (148 B AVIO, 156 B QSC Core)

Das Gateway antwortet nie (die Geraete bleiben "unmanaged"), merkt sich nur die
Absender-IP und fragt das Geraet dann per ARC ab (`dante.note_announcement`,
`dante_devices.query_announced_device`). Im Versuch reichte der SRV-Eintrag
allein, sogar mit einer IP als Ziel:

```
default._dante-ddm-d._udp.office.int.  SRV  0 0 8000 <gateway>.
```

Gemeldet haben sich AVIO USB-C, AVIO Analog-Out, AVIO Bluetooth und QSC Core
(ueber die Subnetzgrenze 192.168.97.x -> 192.168.11.x); Neutrik NA2 im
Beobachtungszeitraum nicht. Den Controller-Eintrag `_dante-ddm-c._tcp` NICHT
anlegen — sonst verlangt jeder Dante Controller einen Domain-Login.

Was ueber Subnetzgrenzen nicht per Multicast ankommt — Aenderungs-Notifications,
Clock-Status, AES67-Zustandsantwort — holt das Gateway seit v1.13.0 ueber das
Status-Abo per Unicast (naechster Abschnitt). Nur die AVIO-Pegel im Heartbeat
(224.0.0.233) bleiben auf das eigene Subnetz beschraenkt.

## Status-Kanal per Unicast abonnieren (Messung 2026-12-07)

Das Abo am Steuerport 8800 (`1200 … 3010`, bisher nur fuer Metering bekannt)
waehlt mit dem Wort nach dem Record-Offset den Kanal:

```
… 0001 <offset> <kanal:2> <port> 0001 0000 <unsere ip> <port> 000000000000 <port> 0000
kanal 0001 = Metering (so sendet es Dante Controller), 0002 = Status
```

Mit Kanal 2 schickt das Geraet alles, was es sonst nur an 224.0.0.231:8702
multicastet, zusaetzlich per Unicast an `<unsere ip>:<port>` — Absenderport 8702
(Neutrik, QSC, AVIO Analog-Out) bzw. 8700 (AVIO USB-C). Geprueft auf Neutrik
NA2, AVIO USB-C, AVIO Analog-Out und QSC Core, auch mit einer Zieladresse im
anderen Subnetz. Das Abo haelt ohne Erneuerung 15-45 s (Neutrik < 30 s, AVIO
< 45 s) und wird alle 10 s erneuert (`status.StatusChannel`); ein Abbestellen
ist nicht noetig. Die Antwort auf das Abo kommt vom Port 8800 (`1200 …`).

Der Register-Befehl am selben Port (`1200 0014 <seq> 1001 00000000 <mac> 0000`)
wird per Unicast beantwortet (Geraete-MAC, -IP, Port 8700), bringt aber keinen
Status.

## Clock-Status (Conmon-Typ 0x0020)

Anfrage: Settings-Nachricht `ffff 005c 0021 0000 <mac> 0000 "Audinate" 073a 0021
0000 0064` + 60 Nullbytes an UDP 8700 — das ist "Preferred Leader setzen" mit
leerer Aenderungsmaske (das Setzen haette `0002` an der Stelle), aendert also
nichts. Antwort auf dem Status-Kanal, Offsets ab Paketanfang, gleich bei
Neutrik (240 B), AVIO (220/292 B) und QSC Core (220 B):

| Offset | Inhalt |
|---|---|
| 0x20 u16 | Clock-Zustand: 0 keiner, 1 lauscht, 2 selbst Leader, 3 folgt einer Uhr |
| 0x22 u16 | Servo: 2 synchronisiert gerade, 3 gelockt, 6 laeuft nicht |
| 0x26 u8 | Preferred Leader |
| 0x2c / 0x34 / 0x3c | eigene Clock-ID / die Uhr, der es folgt / Grandmaster (je 6 B) |
| 0x48 u16 | PTP-Portzustand des ersten Ports (3 Disabled, 4 Listening, 6 Leader, 9 Follower) |
| 0x6c u16 | Zeiger auf die Portliste, gezaehlt ab 0x18: u16 Anzahl, u16 ?, u16 erster Record (wieder ab 0x18), u16 Recordgroesse (16; AVIO-artige Geraete schreiben sie byteverdreht als `1000`) |
| Portliste | 16-Byte-Record je PTP-Port: +2 u16 Port-ID, +4 u8 PTP-Version (1/2), +6 u8 Interface (1 primaer, 2 sekundaer), +12 u16 Portzustand |
| am Ende | die drei IDs als EUI-64 |

Ein AES67-Geraet hat je Interface einen PTPv1- und einen PTPv2-Port. Ist PTPv1
abgeschaltet, stehen seine Ports auf Disabled, waehrend 0x20/0x22 weiter
`0003/0003` melden: die Uhr ist dann ueber den PTPv2-Port gelockt (Mitschnitt
latepakets.pcapng, 2026-12-18: vier AES67-Geraete PTPv1 Disabled / PTPv2
Follower, der QSC Core PTPv1 Leader / PTPv2 Follower). 0x20/0x22 sind also der
Gesamtzustand der Geraeteuhr, unabhaengig von der PTP-Version. Feldnamen mit
netaudio (`responses/clock.rs`) abgeglichen. Im Gateway:
`dante.ptp_version_state` (follower / leader / listening / off je Version) und
`dante.clock_role` (Zustand des Ports, ueber den die Uhr laeuft).

Die Bedeutung von 0x20/0x22 stammt aus einem AVIO-Bootvorgang im Mitschnitt
noreach.pcapng: `0001/0006` (Listening) -> `0003/0002` (Follower, synchronisiert
gerade) -> zwei Sekunden spaeter `0003/0003` (gelockt). Ein AVIO, das kurz selbst
Leader war, meldete `0002/0006`. Der QSC Core meldet `0003/0003` mit Portzustand
Leader: PTPv1-Leader fuer Dante, selbst auf die Hausuhr gelockt.

Daraus wird Dante Controllers Sync-Anzeige (`dante.clock_sync`): locked,
syncing, leader, unlocked — pro Geraet in der Karte und als
synchronizationStatus / synchronizationSourceId in BCP-008. Das Mute-Bit ist
nicht entschluesselt.

### In einer Dante-Domain eingebuchte Geraete (noreach.pcapng, 2026-12-07)

Ein AVIO Bluetooth, das bei einem echten Dante Domain Manager eingebucht war,
meldete sich nach dem Umstellen des SRV-Eintrags zwar beim Gateway (UDP 8000,
Paket `1001 0094 02…`), wies aber jede Steuerabfrage ab: ICMP "port unreachable"
auf UDP 4440, 8700 und 8800 — aus dem eigenen Subnetz genauso wie aus dem
fremden. Es ist also keine Routing- und keine Port-8000-Frage: Ein eingebuchtes
Geraet schliesst seine offenen Steuerports. Nach dem Ausbuchen antwortete es
sofort wieder.

Das Gateway unterscheidet deshalb, warum ein gemeldetes Geraet nicht abfragbar
ist (`dante.control_port_state`): `refused` (ICMP port unreachable, typisch
Domain) oder `silent` (gar keine Antwort: Routing/Firewall), und zeigt das im
Dante-Tab an, statt das Geraet stillschweigend wegzulassen.

Der SRV-Eintrag hat TTL 3600: Die Geraete fragen ihn von sich aus regelmaessig
neu ab, es kann nach einer Aenderung aber dauern, bis sie das neue Ziel nehmen.

### AES67-Zustand per Unicast (Messung 2026-12-07)

- "AES67 an" kommt per Unicast: ARC `0x1100`, Code `0x0063` = 3.
- Code `0x0063` = 0 heisst "kein AES67-Modus vorhanden" (QSC Core, Dante Virtual
  Soundcard) — auch das per Unicast, also ueber Subnetzgrenzen verwertbar
  (`dante.parse_aes67_absent`).
- Code `0x0063` = 1 bleibt zweideutig: AES67 ausgeschaltet, aber auch ein AVIO
  Analog-Out ohne AES67-Modus meldet 1 (samt RTP-Port 5004 und Prefix-Block).
- Die Zustandsantwort auf die Conmon-Probe (Typ `0x1007`, laeuft/konfiguriert)
  geht nie an den Absender-Port der Anfrage, sondern auf den Status-Kanal:
  Multicast 224.0.0.231:8702 und — mit Status-Abo — per Unicast an uns. Damit
  gibt es "Neustart noetig" und die Unterscheidung bei Wert 1 auch ueber
  Subnetzgrenzen: Antwortet ein Geraet auf die Clock-Anfrage, aber nicht auf
  die AES67-Probe, hat es keinen AES67-Modus (AVIO Analog-Out).

## Late Packets: Heartbeat 0x8004 und RX-Flows 0x3200 (latepakets.pcapng, 2026-12-18)

Jedes Geraet sendet im Sekundentakt Heartbeats an `224.0.0.233:8708`:
`fffe <len> <seq> 0000 <eui:8> "Audinate"`, danach Records
`<len:2> <typ:2> <subheader-len:2> <payload-len:2> <subheader> <payload>`.
Geraete wechseln zwischen Heartbeats mit und ohne die folgenden Records.

| Record | Inhalt |
|---|---|
| 0x8003 | gemessene Latenz je Empfangspfad (Aufbau wie 0x8004, davor u32 Sample-Rate) |
| 0x8004 | Late Packets je Empfangspfad: u16 Anzahl, u16 erster Index, u16 Offset der Werte (ab Recordanfang), dann je Pfad ein u32 |

Der Zaehler laeuft seit dem Boot nur aufwaerts (Glensound: 777 -> 797 in 30 s).
Einen Reset am Geraet gibt es nicht: Dante Controllers "Clear" nullt nur seine
eigene Anzeige. Einen Zaehler fuer verlorene Pakete gibt es nicht.

Pfadindex = Interface x Flow-Plaetze + (RX-Flow-Nummer - 1) (so loest es auch
netaudio auf). Gesehen: AVIO und Glensound Divine 2 Pfade, QSC Core 4, Neutrik
NA2 16. Welcher RX-Flow welche RX-Kanaele traegt, sagt die Abfrage 0x3200:

    27ff 0010 <txid> 3200 0000 0001 <erster Flow> 0000

Antwort: Byte 10 = Flow-Plaetze des Geraets (2 bei Ultimo-Geraeten, 16 beim
NA2), Byte 11 = Flows auf dieser Seite, dann je Platz ein u16-Zeiger (0 = leer)
auf einen Record: +0 Flow-Nummer, +2 Flags, +12 Interfaces, +14 Kanaele des
Flows, +16 Bitmap-Groesse in Worten, ab +18 Zeiger: je Interface ein Endpunkt
(`08 02 <port:2> <ip:4>`), je Flow-Kanal eine Bitmap (Bit n von Wort w =
RX-Kanal w*16+n+1), ein Statusblock. Records mit Flag 0x4000 haben einen
anderen Aufbau (hier nicht gesehen) und werden uebersprungen.

Im Gateway: `dante.parse_late_packets`, `dante.parse_rx_flows`,
`ReceiverManager.late_packet_counters` -> BCP-008 `GetLatePacketCounters` (4m2),
ein NcCounter je Interface ("primary" / "secondary"). Reset
(`ResetCountersAndMessages`, auch automatisch bei einer neuen Aktivierung) merkt
sich den Geraetestand und meldet die Differenz. `GetLostPacketCounters` (4m1)
bleibt leer.

Die Heartbeat-Gruppe ist link-lokal. Ueber Subnetzgrenzen kommen dieselben
Heartbeats per Unicast, wenn man im Abo-Befehl 0x3010 (UDP 8800, siehe
Status-Kanal) Kanal 8 statt 2 bestellt — gefunden durch Ausprobieren der Kanaele
3-8 an einem AVIO USB-C (2026-12-18), bestaetigt ueber eine Subnetzgrenze an
Glensound Divine, Neutrik NA2 und QSC Core. Status (2) und Heartbeat (8) lassen
sich auf denselben Port bestellen; `status.StatusChannel` erneuert beide.

## TX-Flows kommen vom Geraet, nicht aus SAP (2026-12-07)

Die NMOS-Sender fuer Dante-TX-Flows haengen nicht mehr an SAP: bei jedem
Geraete-Scan werden die Flows per `0x2204` (alle 32 Slots) direkt gelesen und als
Streams mit Herkunft "dante" gefuehrt. Neue Flows erscheinen, auf dem Geraet
geloeschte verschwinden, eine geaenderte SDP aktualisiert den Sender an Ort und
Stelle. Antwortet ein Geraet auf Slot 1 gar nicht, gilt "nicht abfragbar" (kein
Loeschen). Das Geraet ist massgeblich; SAP bestaetigt nur noch, dass der Flow lebt.

Korrektur: TX-Flows sind NICHT an den AES67-Prefix gebunden — ein Neutrik sendet
bei Prefix 66 auf 239.64.60.7 und kuendigt das per SAP an. Der Prefix regelt nur,
was ein Geraet EMPFANGEN kann. Beim Verschieben eines Flows per IS-05 wird der
Prefix deshalb nicht mehr angefasst.

## `a=keywds:Dante` im SDP

Ein Dante-Geraet schreibt `a=keywds:Dante` in das SDP seiner AES67-Flows
(Neutrik NA2, per `0x2204` gelesen). Dante-Geraete nehmen ein SDP mit diesem
Merkmal nicht an. Das Gateway laesst die Zeile deshalb in jedem SDP weg, das es
ausliefert (IS-05-Transportfile, Manifest, SDP-Ansicht) — `sdp.without_dante_keyword`.
Intern bleibt das SDP so, wie das Geraet es meldet.

## Hersteller und Modell (Conmon-Typ 0x00c0, Messung 2026-12-07)

Anfrage `ffff 0020 <seq> 0000 <mac> 0000 "Audinate" 0731 00c1 00000000` an UDP
8700, Antwort auf dem Status-Kanal (also auch per Unicast-Abo), 368 Byte bei
allen gesehenen Geraeten: Kurz-IDs bei 0x20 / 0x28, dann zwei 128-Byte-Strings
— Herstellername bei 0x4c, Modellname bei 0xcc:

| Geraet | Hersteller | Modell |
|---|---|---|
| Neutrik NA2 | `Neutrik-AG` | `NA2-IO-DPRO` |
| AVIO USB-C | `Audinate` | `Audinate Dante AVIO USBC` |
| AVIO Analog-Out | `Audinate` | `AVIO-A-2OUT-EB` |
| QSC Core | `QSC` | `Q-SYS Core 8 Flex` |

Dante Virtual Soundcard antwortete nicht. Das Gateway fragt einmal pro Geraet
(`status.StatusChannel`) und zeigt beides in der Geraetekarte.

## Klassischer Flow-Befehl 0x2201: Mono, Stereo und mehrere Flows (1ch2ch.pcapng, 2026-12-07)

Geraete, die den AES67-Flow-Befehl `0x2601` nicht annehmen (Neutrik NA2:
Fehlerstummel `0030`, ebenso auf die Leseabfrage `0x2600`), bekommen ihre
Multicast-Flows mit `0x2201` (Protokoll `0x2801`). Drei Mitschnitte von Dante
Controller: Stereo 1+2, Mono Kanal 1, danach Mono Kanal 2.

```
2801 0044 <txid> 2201 0000  0101 0010 0000 <flow-id> 0006 0000 0000 0000 0000
0001 <anzahl> 003c <kanal …> 0028 [8021]  0a00 0000 0000 0000 0030 0000 0000 0000
0003 0000 0802 <port> <multicast>
```

- **Flow-ID (@16) vergibt der Controller**, nicht das Geraet: 16 fuer den ersten
  Flow, 15 fuer den naechsten — abwaerts. Antwort `… 2201 0001 0001 0000 <id>`.
  Das Gateway nimmt die hoechste freie ID ab 16 (`dante.free_classic_flow_id`).
- **Kanalzahl @30**, danach ab @34 je Kanal ein u16, dann `0028` (Offset des
  Blocks bei @40). Mono: ein Kanal, `0028` bei @36, Fuellwort bei @38 (in beiden
  Mono-Mitschnitten `8021`, ein Pufferrest; das Gateway sendet es wie
  mitgeschnitten). @14 war einmal `8204`, sonst `0000` — wird als 0 gesendet.
- Loeschen `0x2202` mit der Flow-ID bei @12:16, wie schon bekannt.

Vor diesem Mitschnitt kannte das Gateway nur das Stereo-Muster mit fester ID 16
und schickte es fuer jede Anfrage: "Mono" ergab einen Stereo-Flow, ein zweiter
Flow ersetzte den ersten.

Live nachgeprueft am Neutrik NA2: Mono Kanal 2 (ID 16) und Mono Kanal 1 (ID 15)
nebeneinander angelegt, per `0x2204` mit den richtigen Kanaelen zurueckgelesen,
wieder geloescht.

## AES67-Flow-Befehl 0x2601: 1 bis 8 Kanaele und die Flow-ID (3ch4ch.pcapng, 2026-12-07)

Vier Mitschnitte von Dante Controller — 1 und 2 Kanaele (AVIO), 3 und 4 Kanaele
(Glensound Divine) — unterscheiden sich nur in dem, was aus der Kanalzahl n folgt:

| Offset | Inhalt |
|---|---|
| @2 | Gesamtlaenge |
| @21 / @65 / @85 | `0x29+n` / `0x13+n` / `0x09+n` |
| @88 | Offset des Adressblocks (= Laenge − 8) |
| @92 / @93 | `0x03+n` / `0x05+n` |
| @94 | n, danach n Kanal-IDs (u16), `0000 0200 0030`, Auffuellen auf Vielfaches von 4 |
| danach | Adressblock `0802 <port> <multicast>` |

Byte-genau fuer n = 1..4 (`dante.build_create_tx_flow`); 5..8 folgen derselben
Regel und sind nicht an einem Geraet geprueft. Bytes @12:14 waren in der einen
Sitzung `0000`, in der anderen `0001`, unabhaengig von n.

**@28 ist die Flow-ID, und der Controller vergibt sie** — wie beim klassischen
Befehl. In allen Mitschnitten steht dort 2, weil jeweils der erste Flow des
Geraets angelegt wurde. Das Gateway hat die 2 immer mitgeschickt: Jeder neue
Flow hat den vorhandenen ersetzt (am Glensound nachgestellt, unabhaengig davon,
ob sich die Kanaele ueberschneiden). Mit ID 1 entsteht ein zweiter Flow daneben.

**Wie viele Flows passen:** Antwort auf die Leseabfrage `0x2600`, Byte 16 —
2 beim Glensound Divine (ohne, mit einem und mit zwei Flows; Byte 17 zaehlt sie)
und 2 beim AVIO USB-C. Der Neutrik NA2 beantwortet `0x2600` mit dem
Fehlerstummel `0030` und bekommt den klassischen Befehl. Das Gateway nimmt die
hoechste freie ID innerhalb dieser Zahl (`dante.aes67_flow_capacity`,
`_free_flow_id`) und lehnt ab, wenn kein Platz ist.

Live geprueft am Glensound: 3-Kanal-Flow (Kanaele 1, 2, 4; ID 2) und Mono-Flow
(Kanal 3; ID 1) nebeneinander, ein dritter wird abgelehnt.
