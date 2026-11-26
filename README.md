# Rogue Wi-Fi AP Detector

A standalone, dual-ESP32 2.4 GHz wireless intrusion detection system (WIDS) that passively monitors IEEE 802.11 management traffic in real time to detect **Evil Twin** access points, **deauthentication/disassociation floods**, and **close-range unknown hotspots**. It pairs a dedicated promiscuous RF sniffer with a second analyzer node that hosts a live SoftAP web dashboard, an optional `128x64` I2C OLED display with an RSSI proximity meter, and variable-rate status LED alerts.

---

## Why Two ESP32 Boards? (System Architecture)

A single ESP32 Wi-Fi radio cannot continuously hop across channels `1-13` in promiscuous monitor mode while simultaneously hosting a stable Wi-Fi SoftAP on a fixed channel without dropping connected clients. Splitting RF capture and threat analysis across two ESP32 boards connected over a checksummed UART link solves this cleanly:

```mermaid
flowchart LR
    Air["2.4 GHz Wi-Fi Airspace (CH 1-13)"] -->|"Passive 802.11 Mgmt Frames"| ESP1["ESP32 #1: Promiscuous RF Sniffer (esp1_sniffer)"]
    ESP1 -->|"Crossed UART2 (115200 8N1, XOR Checksum)"| ESP2["ESP32 #2: Threat Analyzer & UI (esp2_analyzer)"]
    ESP2 --> OLED["SSD1306 128x64 I2C OLED (Optional)"]
    ESP2 --> IO["PWM Status LED & BOOT Button"]
    ESP2 --> WEB["Wi-Fi SoftAP + Web Dashboard (http://192.168.4.1)"]
```

- **ESP32 #1 (`esp1_sniffer`)** keeps its Wi-Fi interface disconnected in `WIFI_STA` promiscuous mode, rapidly sweeping channels `1-13` and forwarding parsed management frames over `Serial2`.
- **ESP32 #2 (`esp2_analyzer`)** runs the 30-second baseline profiler, real-time detection rules, OLED/LED feedback, and a fixed Channel 6 SoftAP web server (`RogueAP-Monitor`), filtering out its own SoftAP MAC automatically.

---

## Key Features

- **Full-Band 2.4 GHz Promiscuous Scanning**: Sweeps channels `1` through `13` (`105 ms` dwell per channel) to capture Beacon (`0x80`), Probe Response (`0x50`), Deauthentication (`0xC0`), and Disassociation (`0xA0`) frames inside an `IRAM_ATTR` callback backed by a 96-slot FreeRTOS queue and a 90 ms beacon deduplication cache.
- **Accurate Security Fingerprinting**: Parses 802.11 Capability Info, RSN Information Elements (`WPA2`), AKM suites (`SAE`, `OWE`, and `SAE-EXT` for `WPA3`), and vendor WPA Information Elements to classify `OPEN`, `WEP`, `WPA`, `WPA2`, and `WPA3` networks, as well as hidden/cloaked SSIDs.
- **30-Second Smart Baseline Learning**: Profiles up to 64 legitimate access points automatically on boot, or on demand via the physical `BOOT` button or web dashboard.
- **Real-Time Threat Detection Engine**:
  - **Evil Twin (`EVIL TWIN!`)**: Detects unrecognized BSSIDs broadcasting a trusted SSID, encryption downgrades (such as `WPA2`/`WPA3` dropping to `OPEN`), and unexpected channel changes on trusted networks.
  - **Deauth / Disassoc Flood (`DEAUTH FLOOD!`)**: Uses a sliding 1-second ring buffer to alert whenever deauthentication or disassociation frames exceed `10 frames/sec`.
  - **Close-Range Rogue AP (`CLOSE UNKNOWN!`)**: Flags untrusted or hidden access points appearing at close physical range (`RSSI > -50 dBm`).
- **Zero-Dependency Live Web Dashboard**: Self-hosted dark-mode web UI served directly from flash (`PROGMEM` in [`Firmware/esp2_analyzer/web_ui.h`](Firmware/esp2_analyzer/web_ui.h)) over WPA2 SoftAP (`RogueAP-Monitor` at `http://192.168.4.1`) with `800 ms` live polling, active threat cards, an RSSI-sorted AP inventory, one-click **Trust AP** whitelisting, and a 20-event Threat History Log.
- **Physical Proximity & Status UI**: Auto-probes for an SSD1306 OLED (`0x3C` or `0x3D`, running headless if omitted) with a live RSSI bar (`-90 dBm` to `-30 dBm`) and Geiger-style variable-rate LED strobing (`~2 Hz` to `~10 Hz`) to help physically locate nearby rogue transmitters.
- **100% Passive RF Operation**: ESP32 #1 operates strictly as a passive receiver and never injects or transmits deauthentication or attack frames.

---

## Project Structure

```text
.
├── Firmware/
│   ├── esp1_sniffer/
│   │   └── esp1_sniffer.ino          # ESP32 #1 firmware: promiscuous channel-hopping sniffer & UART transmitter
│   └── esp2_analyzer/
│       ├── esp2_analyzer.ino         # ESP32 #2 firmware: baseline learning, detection rules, OLED/LED UI & HTTP API
│       └── web_ui.h                  # Embedded single-page HTML/CSS/JS dashboard stored in PROGMEM
└── Project Descriptions/
    ├── PROJECT_DESCRIPTION.md        # Comprehensive hardware & firmware technical walkthrough
    └── PROJECT_DESCRIPTION.html      # Standalone HTML edition of the technical walkthrough
```

> For a complete line-by-line walkthrough of the hardware circuit and firmware internals, see [`Project Descriptions/PROJECT_DESCRIPTION.md`](Project%20Descriptions/PROJECT_DESCRIPTION.md) or the standalone [`Project Descriptions/PROJECT_DESCRIPTION.html`](Project%20Descriptions/PROJECT_DESCRIPTION.html).

---

## Hardware Requirements & Wiring

### Components
- **2x ESP32 DEVKIT-V1** development boards (`esp32:esp32:esp32`; the reference build uses a USB Type-C board for ESP32 #1 and a Micro-USB board for ESP32 #2, though any two ESP32 DEVKIT-V1 boards work)
- **1x 0.96" SSD1306 `128x64` I2C OLED display** *(optional: the analyzer runs headless via the Web UI and onboard LED if no OLED is attached)*
- **1x `10 uF` capacitor** *(6.3V+ electrolytic or ceramic, recommended across ESP32 #2 `3V3` and `GND`)*
- **1x `47 nF` ceramic capacitor** *(recommended across OLED `VCC` and `GND`)*
- Jumper wires / breadboard and 5V USB power (or a shared 5V power bank via `VIN` and `GND`)

### Pinout & Wiring Table

#### Inter-Board UART2 Link (Cross TX/RX and Share Ground)

| ESP32 #1 (Sniffer) | Connection | ESP32 #2 (Analyzer) | Notes |
| :--- | :---: | :--- | :--- |
| `GPIO 17` (`TX2`) | -> | `GPIO 16` (`RX2`) | Sniffer TX to Analyzer RX (`115200 8N1`) |
| `GPIO 16` (`RX2`) | <- | `GPIO 17` (`TX2`) | Sniffer RX from Analyzer TX (`PING` / `RESET_STATS`) |
| `GND` | <-> | `GND` | Required common ground reference |

#### SSD1306 I2C OLED (Connected to ESP32 #2)

| OLED Pin | ESP32 #2 Pin | Notes |
| :--- | :--- | :--- |
| `SDA` | `GPIO 21` | I2C Data (`400 kHz`) |
| `SCL` | `GPIO 22` | I2C Clock (`400 kHz`) |
| `VCC` | `3V3` | 3.3V power |
| `GND` | `GND` | Ground |

#### Onboard Controls (ESP32 #2)

| Component | ESP32 #2 Pin | Behavior |
| :--- | :--- | :--- |
| Onboard Status LED | `GPIO 2` | PWM-driven status and proximity strobe (`5 kHz`, 8-bit) |
| Onboard `BOOT` Button | `GPIO 0` | Active LOW (`INPUT_PULLUP`); triggers a 30s baseline re-learn |

#### Power & Noise Decoupling (Recommended)

| Component | Placement | Notes |
| :--- | :--- | :--- |
| `10 uF` Capacitor | ESP32 #2 `3V3` and `GND` | Smooths 3.3V rail dips during SoftAP Wi-Fi bursts (if electrolytic, connect `+` to `3V3` and `-` to `GND`) |
| `47 nF` Ceramic Capacitor | OLED `VCC` and `GND` | Filters high-frequency display driver noise |

---

## Software Prerequisites & Installation

### Required Board Core & Libraries
- **ESP32 Board Core**: `esp32` by Espressif Systems **v3.0.0 or newer** *(required because `esp2_analyzer.ino` uses the ESP32 core v3 `ledcAttach` PWM API; core v2.x will fail to compile)*.
- **Libraries** *(required for `esp2_analyzer`; `esp1_sniffer` uses built-in ESP32 Wi-Fi/FreeRTOS headers only)*:
  - `ArduinoJson` **v7.x** by Benoit Blanchon *(required because `esp2_analyzer.ino` uses the v7 `JsonDocument` and `.to<JsonArray>()` API; v6.x will fail to compile)*
  - `Adafruit SSD1306` by Adafruit
  - `Adafruit GFX Library` and `Adafruit BusIO` by Adafruit

### Option A: Flashing with Arduino IDE
1. Install **esp32 by Espressif Systems (v3.0.0+)** in **Tools > Board > Boards Manager**.
2. Install **ArduinoJson (v7.x)**, **Adafruit SSD1306**, and **Adafruit GFX Library** (along with its `Adafruit BusIO` dependency) from **Tools > Manage Libraries**.
3. Under **Tools > Board**, select **ESP32 Dev Module**.
4. Open [`Firmware/esp1_sniffer/esp1_sniffer.ino`](Firmware/esp1_sniffer/esp1_sniffer.ino), choose ESP32 #1's port (for example, `/dev/ttyUSB1`), and click **Upload**.
5. Open [`Firmware/esp2_analyzer/esp2_analyzer.ino`](Firmware/esp2_analyzer/esp2_analyzer.ino), choose ESP32 #2's port (for example, `/dev/ttyUSB0`), and click **Upload**.

### Option B: Flashing with `arduino-cli`
```bash
# Install ESP32 core (v3.0+) and required libraries
arduino-cli core update-index
arduino-cli core install esp32:esp32
arduino-cli lib install "ArduinoJson" "Adafruit SSD1306" "Adafruit GFX Library"

# Compile and upload ESP32 #1 (Sniffer) - adjust serial port as needed
arduino-cli compile --fqbn esp32:esp32:esp32 Firmware/esp1_sniffer
arduino-cli upload -p /dev/ttyUSB1 --fqbn esp32:esp32:esp32 Firmware/esp1_sniffer

# Compile and upload ESP32 #2 (Analyzer & Web Dashboard) - adjust serial port as needed
arduino-cli compile --fqbn esp32:esp32:esp32 Firmware/esp2_analyzer
arduino-cli upload -p /dev/ttyUSB0 --fqbn esp32:esp32:esp32 Firmware/esp2_analyzer
```

---

## Quick Start & Operation

1. **Baseline Scan (30 Seconds)**: Power both boards when your wireless environment is in a known-good state. ESP32 #2 automatically enters a 30-second baseline scan, recording visible non-hidden access points (SSID, BSSID, channel, and security type) as trusted.
2. **Connect to the Web Dashboard**:
   - **Wi-Fi SSID**: `RogueAP-Monitor`
   - **Password**: `monitor1234`
   - **Channel**: `6`
   - **Dashboard URL**: `http://192.168.4.1`
3. **Managing Baseline & Alerts**:
   - **Re-scan Baseline**: Press the physical `BOOT` button (`GPIO 0`) on ESP32 #2 or click **Re-Learn Baseline (30s)** in the web UI.
   - **Trust a Legitimate New AP**: Click **Trust AP** next to any `Unknown` or `Rogue` entry in the **Detected Access Points** table to add its BSSID, SSID, channel, and security profile to the baseline and clear active alerts for that BSSID.
   - **Physical Rogue Hunting**: Watch the OLED RSSI bar (`-90 dBm` to `-30 dBm`) and onboard LED blink rate (scales from `~2 Hz` at `-75 dBm` up to a `~10 Hz` strobe above `-45 dBm`) to walk toward the strongest active threat.

### OLED & Status LED States

| State | OLED Display | Onboard LED (`GPIO 2`) |
| :--- | :--- | :--- |
| **Baseline Learning** | `SCAN BASE`, countdown (`LEFT: XXs`), learned AP count, and bottom progress bar | Smooth 2-second breathing pulse |
| **Clean Airspace** | `CLEAN` + pulsing heartbeat dot, `AP` visible / `T` trusted counts, sniffer channel (`CH`), and deauth rate (`D`) | Brief `60 ms` blip every 3 seconds |
| **Active Threat** | Inverted header (`EVIL TWIN!`, `DEAUTH FLD`, or `CLOSE AP!`), SSID alternating with BSSID suffix every `2.5s`, channel/RSSI, and live proximity bar (`-90` to `-30 dBm`) | Proximity strobe: `~2 Hz` at `-75 dBm` up to `~10 Hz` at `-45 dBm` and stronger |
| **UART Link Lost** | `UART LOST` header when no valid UART2 frame arrives for `3.5s` | Follows active state (`CLEAN` / `THREAT` / `LEARNING`) |

### USB Serial Diagnostics
Both boards output live diagnostics at `115200` baud over USB Serial:
- **ESP32 #1 (`esp1_sniffer`)** prints a 1-second summary showing current channel, packets/sec, total UART frames transmitted, ISR queue drops, and free heap.
- **ESP32 #2 (`esp2_analyzer`)** logs threat alerts, baseline transitions, and 2-second analyzer summaries. Send `LIST` (newline-terminated) over the ESP32 #2 Serial Monitor to print the live table of visible APs.

---

## Technical Reference

### Default Parameters & Thresholds

| Parameter | Value | Firmware Constant |
| :--- | :--- | :--- |
| Monitored Wi-Fi Channels | `1` to `13` | `MIN_CHANNEL` / `MAX_CHANNEL` |
| Channel Dwell Time | `105 ms` | `CHANNEL_DWELL_MS` |
| Beacon/Probe Dedup Window | `90 ms` (`24`-entry ring) | `DEDUP_WINDOW_MS` / `DEDUP_CACHE_SIZE` |
| Sniffer FreeRTOS Queue | `96` frames | `PKT_QUEUE_LEN` |
| Baseline Scan Duration | `30 s` (`30000 ms`) | `BASELINE_DURATION_MS` |
| Deauth Flood Threshold | `> 10 frames/sec` (1s sliding window) | `DEAUTH_THRESHOLD_FPS` |
| Close Unknown AP Threshold | `RSSI > -50 dBm` (`-49 dBm` and stronger) | `CLOSE_RSSI_THRESHOLD` |
| Visible AP Stale Timeout | `8 s` (`8000 ms`) | `AP_STALE_MS` |
| Active Threat Expiry | `4 s` (`5 s` for `DEAUTH FLOOD!`) | `THREAT_EXPIRE_MS` |
| Table Capacities | `64` baseline / `64` visible / `16` active / `20` history | `MAX_*` constants |

### UART2 Frame Protocol (`115200 8N1`)
Every line transmitted over `Serial2` is framed with a leading `$`, pipe-delimited fields, and a trailing 8-bit XOR checksum in uppercase hex:

```text
$<payload>*<XOR_HEX>\n
```

- **AP Frame**: `AP|<B|P>|<bssid>|<ssid_hex>|<ch>|<rssi>|<sec>` (`B` = Beacon, `P` = Probe Response; SSID bytes are hex-encoded)
- **Deauth/Disassoc Frame**: `DE|<D|A>|<src>|<dst>|<bssid>|<ch>|<rssi>|<reason>` (`D` = Deauthentication, `A` = Disassociation)
- **Heartbeat Frame (1 Hz)**: `HB|<ch>|<pkts_s>|<tx_total>|<free_heap>`
- **Control Commands (ESP32 #2 -> ESP32 #1)**:
  - `PING` -> responds with `$PONG|<millis>*<chk>`
  - `RESET_STATS` -> resets sniffer counters and responds with `$ACK|RESET_STATS*<chk>`

### HTTP API Endpoints (`http://192.168.4.1`)

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Serves the embedded single-page HTML/CSS/JS dashboard (`WEB_DASHBOARD_HTML`) |
| `GET /api/status` | Returns live JSON telemetry (`status`, `uptime_s`, `heap_free`, `uart_ok`, `sniffer_ch`, `learning`, `baseline_count`, `deauth_rate`, `threats`, `aps`, `history`) |
| `POST /api/relearn` | Clears the current baseline and starts a fresh 30-second baseline scan |
| `POST /api/trust` | Adds a visible AP to the trusted baseline and clears active threats for that MAC (`application/x-www-form-urlencoded` body: `bssid=AA:BB:CC:DD:EE:FF`) |

---

## Responsible Use

This project is a passive wireless defensive monitoring and educational tool. Use it only on networks and physical environments that you own or have explicit authorization to monitor.
