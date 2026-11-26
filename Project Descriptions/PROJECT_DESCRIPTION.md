# Rogue Wi-Fi Access Point & Deauth Attack Detector (`RogueAP Monitor`)

## 1. Introduction

**RogueAP Monitor** is a pocket-sized Wi-Fi security scanner built using two ESP32 boards. It listens to nearby 2.4 GHz Wi-Fi traffic, learns which wireless routers normally belong in the room, and warns you right away if a fake hotspot appears or if someone tries to knock devices off the network.

Instead of needing a laptop, Linux command-line tools, or an internet connection, the entire device works on its own. When a threat pops up, it alerts you in three simple ways:

1. A **0.96-inch OLED screen** showing the current status, alert type, network name, and a live signal-strength bar.
2. An **onboard LED** that blinks faster and faster like a "warmer/colder" tracker as you walk closer to a suspicious router.
3. A **built-in Wi-Fi web page** (`RogueAP-Monitor`) that you can open on any phone or laptop browser at `http://192.168.4.1/`.

---

## 2. What It Is

The project divides the work between two ESP32 DEVKIT-V1 boards wired together over a simple two-wire serial connection (`UART2` at `115200` baud). You can easily tell the two boards apart by their USB ports:

* **ESP#1 (USB Type-C Connector) - The Wi-Fi RF Scanner (`esp1_sniffer`)**:
  * Turns on its Wi-Fi chip in passive listening ("sniffer") mode without connecting to any router.
  * Constantly steps through all **2.4 GHz Wi-Fi channels (1 through 13)**, spending about **`105 ms`** on each channel (scanning the full band roughly every `1.4 seconds`).
  * Watches for router announcement packets (beacons and probe responses) and forced-disconnect packets (deauthentication and disassociation frames).
  * Extracts each network's name (SSID), hardware MAC address (BSSID), channel number, signal strength (RSSI in dBm), and security type (`OPEN`, `WEP`, `WPA`, `WPA2`, or `WPA3`).
  * Skips duplicate announcements sent within `90 ms` so it does not flood the wires, packs the findings into short text lines with an error-check tag, and sends them over `UART2` to ESP#2.

* **ESP#2 (Micro-USB Connector) - The Analyzer, OLED Display & Web Host (`esp2_analyzer`)**:
  * Reads the incoming text lines from ESP#1, checks the error-check tag, and ignores its own `RogueAP-Monitor` hotspot MAC address so it never triggers a false alarm on itself.
  * Runs an automatic **30-second Learning Mode** when powered on (or whenever you press the onboard `BOOT` button or click the re-learn button on the web page) to save a list of up to **64 trusted Wi-Fi networks** in the area.
  * After learning finishes, it checks every Wi-Fi signal against three detection rules:
    1. **Evil Twin (`EVIL TWIN!`)**: Catches a copycat hotspot using a trusted Wi-Fi name (SSID) from an unrecognized MAC address, dropping down to weaker/open security, or suddenly appearing on the wrong channel.
    2. **Deauth Flood (`DEAUTH FLOOD!`)**: Catches a Wi-Fi kick-off attack whenever more than **10 disconnect frames per second** are detected in the air.
    3. **Close Unknown Hotspot (`CLOSE UNKNOWN!`)**: Flags any unfamiliar router with a very strong signal (**stronger than `-50 dBm`**), which usually means someone plugged in a hotspot or rogue device nearby.
  * Drives the **128x64 OLED screen**, blinks the **onboard LED (`GPIO 2`)** at a speed matching the threat's signal strength, keeps a **20-event Threat History Log**, and hosts the `RogueAP-Monitor` Wi-Fi network on **Channel 6** (`192.168.4.1`).

### System Overview Diagram

```mermaid
flowchart LR
    RF["Nearby 2.4 GHz Wi-Fi Signals (Channels 1-13)"] -->|"Listens across all channels"| ESP1["ESP#1 (USB Type-C) RF Wi-Fi Scanner"]
    ESP1 -->|"Serial TX (GPIO 17) -> RX (GPIO 16) Scan updates"| ESP2["ESP#2 (Micro-USB) Analyzer, OLED & Web Host"]
    ESP2 -->|"Serial TX (GPIO 17) -> RX (GPIO 16) Control commands"| ESP1
    ESP2 -->|"I2C Pins (GPIO 21 SDA, GPIO 22 SCL)"| OLED["0.96 in OLED Screen"]
    ESP2 -->|"Pin GPIO 2"| LED["Onboard Blinking LED"]
    BTN["Onboard BOOT Button (GPIO 0)"] -->|"Press to re-learn room (30s)"| ESP2
    CAP1["10 uF Capacitor"] -.->|"3V3 & GND (Smooths power dips)"| ESP2
    CAP2["47 nF Capacitor"] -.->|"VCC & GND (Filters screen noise)"| OLED
    ESP2 -->|"Wi-Fi 'RogueAP-Monitor' (CH 6, 192.168.4.1)"| WEB["Phone / Laptop Browser"]
```

---

## 3. Why Is It Required?

### 3.1 Real-World Wi-Fi Risks

Phones, laptops, and smart devices are designed to automatically connect to familiar Wi-Fi names, which creates everyday security weak points:

* **Fake "Evil Twin" Hotspots**: Someone can set up a phone or cheap Wi-Fi board using the exact same name as your campus, office, or cafe Wi-Fi (often with no password and a stronger signal). Devices nearby may auto-connect to the fake router, letting the attacker spy on traffic or show a fake login page.
* **Wi-Fi Kick-Off (Deauth) Attacks**: On many 2.4 GHz networks, disconnect messages are not password-protected. Small low-cost tools can blast fake "disconnect now" packets to force phones and laptops off the real router so they reconnect to an attacker's Evil Twin instead.
* **Hidden or Unauthorized Nearby Hotspots**: Sometimes an unauthorized router or portable hotspot is plugged in close to a lab or office. Spotting an unfamiliar hotspot with a very strong signal (`> -50 dBm`) and walking around using the blinking LED or OLED signal bar helps you find where it is hidden.

### 3.2 Why Use Two ESP32 Boards Instead of One?

Even though a single ESP32 has Wi-Fi built in, it only has **one radio chip**. Trying to scan all 13 channels and host a web page on the same chip causes serious problems:

1. **Channel Conflict**: To keep your phone connected to the web dashboard without dropping, ESP#2 must stay parked on one fixed channel (**Channel 6**). Meanwhile, ESP#1 has to jump across **Channels 1 to 13** roughly every tenth of a second to catch attacks anywhere in the 2.4 GHz band. One radio cannot stay still and channel-hop at the same time without kicking your phone off the web page.
2. **No Missed Attacks**: While ESP#2 is busy serving web pages, building JSON data, and drawing graphics on the OLED screen, a single-chip design would miss quick bursts of deauth packets. Giving **ESP#1 (USB Type-C)** the single job of listening to the air guarantees nothing gets missed.
3. **Works Anywhere Without Extra Gear**: Because **ESP#2 (Micro-USB)** makes its own Wi-Fi hotspot (`RogueAP-Monitor`), you do not need an external router, internet access, or a laptop running packet-capture software.

---

## 4. Hardware Components & Circuit Pinout Table

### 4.1 Parts List

| Part | Details | What It Does |
| :--- | :--- | :--- |
| **ESP#1 (Scanner)** | ESP32 DEVKIT-V1 (**USB Type-C connector**) | Scans Wi-Fi channels 1-13 and sends packet summaries |
| **ESP#2 (Analyzer)** | ESP32 DEVKIT-V1 (**Micro-USB connector**) | Checks for threats, runs the OLED and LED, and hosts the web page |
| **OLED Screen** | 0.96-inch SSD1306 `128x64` I2C OLED (`0x3C` or `0x3D`) | Displays live status, threat warnings, and signal-strength bar |
| **Capacitor 1 (`10 uF`)** | **`10 uF` capacitor** (electrolytic or ceramic, rated 6.3V or higher) | Wired across **ESP#2 `3V3` and `GND`** |
| **Capacitor 2 (`47 nF`)** | **`47 nF` ceramic capacitor** | Wired across **OLED `VCC` and `GND`** |
| **Wires / Breadboard** | Female-to-female or breadboard jumper wires | Connects the two ESP32 boards, OLED screen, and capacitors |

### 4.2 Circuit Pinout Table

| From (Pin / Part) | To (Pin / Part) | Purpose | Notes for Building |
| :--- | :--- | :--- | :--- |
| **ESP#1 (USB Type-C)** `GPIO 17` (`TX2`) | **ESP#2 (Micro-USB)** `GPIO 16` (`RX2`) | Scanner -> Analyzer data line | Sends detected AP, deauth, and heartbeat updates at `115200` baud |
| **ESP#1 (USB Type-C)** `GPIO 16` (`RX2`) | **ESP#2 (Micro-USB)** `GPIO 17` (`TX2`) | Analyzer -> Scanner command line | Sends `PING` and `RESET_STATS` commands back to ESP#1 |
| **ESP#1 (USB Type-C)** `GND` | **ESP#2 (Micro-USB)** `GND` | Shared Ground | Both boards must share `GND` so serial signals read accurately |
| **ESP#2 (Micro-USB)** `3V3` | **OLED** `VCC` | 3.3V Display Power | Supplies regulated 3.3V power to the OLED screen |
| **ESP#2 (Micro-USB)** `GND` | **OLED** `GND` | Display Ground | Connects OLED ground back to ESP#2 ground |
| **ESP#2 (Micro-USB)** `GPIO 21` (`SDA`) | **OLED** `SDA` | I2C Display Data | Carries display pixels at `400 kHz` (auto-detects `0x3C` or `0x3D`) |
| **ESP#2 (Micro-USB)** `GPIO 22` (`SCL`) | **OLED** `SCL` | I2C Display Clock | Timing clock signal for the OLED screen |
| **`10 uF` Capacitor** | **ESP#2 (Micro-USB)** `3V3` & `GND` | Power smoothing (decoupling) | Place right across ESP#2 `3V3` (`+`) and `GND` (`-`) pins (if using a polarized electrolytic capacitor, match `+` to `3V3` and `-`/stripe to `GND`). Acts like a small local battery reserve so Wi-Fi transmission bursts do not cause voltage dips or random reboots |
| **`47 nF` Capacitor** | **OLED** `VCC` & `GND` | High-frequency noise filter | Place right across the OLED `VCC` and `GND` pins (non-polarized ceramic, either orientation works). Filters out fast electrical noise from the OLED's internal pixel driver so the screen stays crisp and does not interfere with the data wires |
| **ESP#2 (Micro-USB)** `GPIO 2` | **ESP#2 Onboard LED** (built-in) | Status & distance indicator | Smooth fade while learning; quick flash every 3s when safe; blinks faster (2-10 times/sec) as you get closer to a threat |
| **ESP#2 (Micro-USB)** `GPIO 0` | **ESP#2 Onboard `BOOT` Button** (built-in) | Re-learn trigger | Press to clear old saved networks and run a fresh 30-second baseline scan |
| **USB Type-C / Micro-USB** (or `VIN` / `GND`) | **ESP#1** & **ESP#2** Power | 5V Power Supply | You can plug both boards into USB ports for testing, or power both from a shared 5V power bank via `VIN` and `GND` |

### 4.3 How ESP#1 Talks to ESP#2

Every message sent between the two boards is a plain, readable line of text ending with `*XX` (a simple 2-digit error check calculated by XORing the characters in the line). If electrical noise garbles a wire signal, ESP#2 catches the mismatch and ignores that damaged line instead of showing garbage data:

* **`$AP|...*XX`** (ESP#1 -> ESP#2): Reports a Wi-Fi router found on the air (includes BSSID MAC, hex-encoded SSID network name, channel, RSSI signal, and security type).
* **`$DE|...*XX`** (ESP#1 -> ESP#2): Reports a disconnect packet (deauth or disassoc, with source MAC, target MAC, BSSID, channel, signal strength, and reason code).
* **`$HB|...*XX`** (ESP#1 -> ESP#2): Sent once every second as a "heartbeat" showing which channel ESP#1 is currently scanning, packets/sec, total messages sent, and free memory.
* **`PING` / `RESET_STATS`** (ESP#2 -> ESP#1): Simple text commands from ESP#2 to verify the wire link at startup (`$PONG|...*XX`) or reset ESP#1's counters when a new baseline scan starts (`$ACK|RESET_STATS*XX`).

---

## 5. Codes for Each ESP

Both boards use the **ESP32 DEVKIT-V1** board target (`esp32:esp32:esp32`, or **ESP32 Dev Module** in the Arduino IDE). Before uploading to **ESP#2 (Micro-USB)**, install these three Arduino libraries from the Library Manager:

1. **Adafruit GFX Library**
2. **Adafruit SSD1306**
3. **ArduinoJson** (version 7.x)

### 5.1 ESP#1 (USB Type-C) Code: Wi-Fi RF Scanner (`esp1_sniffer/esp1_sniffer.ino`)

This sketch runs on **ESP#1 (the USB Type-C board)**. It turns on Wi-Fi listening mode, hops across channels 1 through 13 every `105 ms`, captures router announcements and disconnect packets, skips rapid repeats within `90 ms`, and prints formatted lines over `Serial2` (`GPIO 16`/`17`) to ESP#2.

```cpp
/*
 * ESP32 #1: Dedicated 2.4 GHz Wi-Fi Promiscuous RF Sniffer
 * Target: ESP32 DEVKIT-V1 (FQBN: esp32:esp32:esp32) on /dev/ttyUSB1
 * UART2 (Serial2): RX = GPIO 16, TX = GPIO 17 -> Crossed to ESP32 #2
 * USB Debug (Serial): 115200 baud
 */

#include <Arduino.h>
#include <WiFi.h>
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

// Pin definitions (do not change)
#define UART2_RX_PIN 16
#define UART2_TX_PIN 17
#define UART2_BAUD   115200

// Channel hopping configuration (channels 1..13)
#define MIN_CHANNEL      1
#define MAX_CHANNEL      13
#define CHANNEL_DWELL_MS 105

// Queue and deduplication sizing
#define PKT_QUEUE_LEN    96
#define DEDUP_CACHE_SIZE 24
#define DEDUP_WINDOW_MS  90

enum RecordKind : uint8_t {
  REC_BEACON = 0,
  REC_PROBE_RESP = 1,
  REC_DEAUTH = 2,
  REC_DISASSOC = 3
};

enum SecType : uint8_t {
  SEC_OPEN = 0,
  SEC_WEP  = 1,
  SEC_WPA  = 2,
  SEC_WPA2 = 3,
  SEC_WPA3 = 4
};

struct SniffRecord {
  uint8_t kind;
  uint8_t channel;
  int8_t  rssi;
  uint8_t sec;
  uint8_t ssidLen;
  uint8_t bssid[6];
  uint8_t srcMac[6];
  uint8_t dstMac[6];
  uint16_t reason;
  char ssid[33];
};

struct DedupEntry {
  uint8_t bssid[6];
  uint8_t kind;
  uint32_t lastSentMs;
};

static QueueHandle_t pktQueue = nullptr;
static DedupEntry dedupCache[DEDUP_CACHE_SIZE];
static uint8_t dedupIdx = 0;

static uint8_t currentChannel = MIN_CHANNEL;
static uint32_t lastHopMs = 0;
static uint32_t lastHealthMs = 0;

static volatile uint32_t isrTotalPkts = 0;
static volatile uint32_t isrDroppedPkts = 0;
static uint32_t packetsThisSec = 0;
static uint32_t uartFramesSent = 0;

static char cmdBuf[64];
static uint8_t cmdPos = 0;

static const char* secToStr(uint8_t sec) {
  switch (sec) {
    case SEC_OPEN: return "OPEN";
    case SEC_WEP:  return "WEP";
    case SEC_WPA:  return "WPA";
    case SEC_WPA2: return "WPA2";
    case SEC_WPA3: return "WPA3";
    default:       return "OPEN";
  }
}

static void formatMac(const uint8_t* mac, char* out) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void hexEncode(const char* src, uint8_t len, char* dst) {
  static const char hex[] = "0123456789ABCDEF";
  for (uint8_t i = 0; i < len; i++) {
    uint8_t b = (uint8_t)src[i];
    dst[i * 2]     = hex[(b >> 4) & 0x0F];
    dst[i * 2 + 1] = hex[b & 0x0F];
  }
  dst[len * 2] = '\0';
}

static uint8_t computeChecksum(const char* body) {
  uint8_t chk = 0;
  for (size_t i = 0; body[i] != '\0'; i++) {
    chk ^= (uint8_t)body[i];
  }
  return chk;
}

static void sendFramedLine(const char* body) {
  uint8_t chk = computeChecksum(body);
  Serial2.printf("$%s*%02X\n", body, chk);
  uartFramesSent++;
}

static bool isDuplicateBeacon(const uint8_t* bssid, uint8_t kind, uint32_t nowMs) {
  for (int i = 0; i < DEDUP_CACHE_SIZE; i++) {
    if (dedupCache[i].kind == kind &&
        memcmp(dedupCache[i].bssid, bssid, 6) == 0 &&
        (nowMs - dedupCache[i].lastSentMs) < DEDUP_WINDOW_MS) {
      return true;
    }
  }
  memcpy(dedupCache[dedupIdx].bssid, bssid, 6);
  dedupCache[dedupIdx].kind = kind;
  dedupCache[dedupIdx].lastSentMs = nowMs;
  dedupIdx = (dedupIdx + 1) % DEDUP_CACHE_SIZE;
  return false;
}

static void parseRsnIe(const uint8_t* ie, uint8_t ieLen, bool* isWpa3) {
  // RSN IE: version(2) + groupCipher(4) + pairwiseCount(2) + pairwiseList(4*n) + akmCount(2) + akmList(4*m)
  if (ieLen < 8) return;
  uint16_t pos = 2 + 4; // skip version and group cipher
  if (pos + 2 > ieLen) return;
  uint16_t pwCount = ie[pos] | (ie[pos + 1] << 8);
  pos += 2;
  if (pwCount > 16 || pos + (uint32_t)pwCount * 4 + 2 > ieLen) return;
  pos += pwCount * 4;
  uint16_t akmCount = ie[pos] | (ie[pos + 1] << 8);
  pos += 2;
  if (akmCount > 16 || pos + (uint32_t)akmCount * 4 > ieLen) return;

  for (uint16_t i = 0; i < akmCount; i++) {
    const uint8_t* akm = ie + pos + i * 4;
    // Standard 802.11 OUI 00:0F:AC, AKM types: 8 (SAE), 18 (OWE), 24 (SAE-EXT)
    if (akm[0] == 0x00 && akm[1] == 0x0F && akm[2] == 0xAC) {
      if (akm[3] == 8 || akm[3] == 18 || akm[3] == 24) {
        *isWpa3 = true;
      }
    }
  }
}

void IRAM_ATTR wifiPromiscuousCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT || buf == nullptr) return;

  const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
  const uint16_t len = pkt->rx_ctrl.sig_len;
  if (len < 24) return;

  const uint8_t* payload = pkt->payload;
  const uint8_t subtype = payload[0] & 0xFC;

  if (subtype != 0x80 && subtype != 0x50 && subtype != 0xC0 && subtype != 0xA0) {
    return;
  }

  SniffRecord rec;
  memset(&rec, 0, sizeof(rec));
  rec.rssi = (int8_t)pkt->rx_ctrl.rssi;
  rec.channel = pkt->rx_ctrl.channel;

  memcpy(rec.dstMac, payload + 4, 6);
  memcpy(rec.srcMac, payload + 10, 6);
  memcpy(rec.bssid,  payload + 16, 6);

  if (subtype == 0xC0 || subtype == 0xA0) {
    rec.kind = (subtype == 0xC0) ? REC_DEAUTH : REC_DISASSOC;
    if (len >= 26) {
      rec.reason = payload[24] | (payload[25] << 8);
    }
  } else {
    rec.kind = (subtype == 0x80) ? REC_BEACON : REC_PROBE_RESP;
    if (len < 40) return;

    const uint16_t capInfo = payload[34] | (payload[35] << 8);
    const bool privacy = (capInfo & 0x0010) != 0;

    bool hasWpa = false;
    bool hasRsn = false;
    bool isWpa3 = false;
    bool gotSsid = false;

    // sig_len includes the 4-byte trailing FCS (zeroed by ESP32 hardware)
    const uint16_t ieEnd = len - 4;
    uint16_t pos = 36;
    while (pos + 2 <= ieEnd) {
      uint8_t tag = payload[pos];
      uint8_t tagLen = payload[pos + 1];
      if (pos + 2 + tagLen > ieEnd) break;
      const uint8_t* tagData = payload + pos + 2;

      if (tag == 0 && !gotSsid) {
        gotSsid = true;
        uint8_t copyLen = (tagLen > 32) ? 32 : tagLen;
        memcpy(rec.ssid, tagData, copyLen);
        rec.ssid[copyLen] = '\0';
        rec.ssidLen = copyLen;
      } else if (tag == 3 && tagLen == 1) {
        if (tagData[0] >= 1 && tagData[0] <= 14) {
          rec.channel = tagData[0];
        }
      } else if (tag == 48) {
        hasRsn = true;
        parseRsnIe(tagData, tagLen, &isWpa3);
      } else if (tag == 221 && tagLen >= 4) {
        if (tagData[0] == 0x00 && tagData[1] == 0x50 &&
            tagData[2] == 0xF2 && tagData[3] == 0x01) {
          hasWpa = true;
        }
      }
      pos += 2 + tagLen;
    }

    if (!privacy) {
      rec.sec = SEC_OPEN;
    } else if (isWpa3) {
      rec.sec = SEC_WPA3;
    } else if (hasRsn) {
      rec.sec = SEC_WPA2;
    } else if (hasWpa) {
      rec.sec = SEC_WPA;
    } else {
      rec.sec = SEC_WEP;
    }
  }

  isrTotalPkts++;
  BaseType_t woken = pdFALSE;
  if (xQueueSendFromISR(pktQueue, &rec, &woken) != pdTRUE) {
    isrDroppedPkts++;
  }
  if (woken == pdTRUE) {
    portYIELD_FROM_ISR();
  }
}

static void handleUart2Commands() {
  while (Serial2.available()) {
    char c = (char)Serial2.read();
    if (c == '\r') continue;
    if (c == '\n') {
      cmdBuf[cmdPos] = '\0';
      if (cmdPos > 0) {
        if (strcmp(cmdBuf, "PING") == 0) {
          char body[48];
          snprintf(body, sizeof(body), "PONG|%lu", (unsigned long)millis());
          sendFramedLine(body);
        } else if (strcmp(cmdBuf, "RESET_STATS") == 0) {
          isrTotalPkts = 0;
          isrDroppedPkts = 0;
          uartFramesSent = 0;
          packetsThisSec = 0;
          sendFramedLine("ACK|RESET_STATS");
        }
      }
      cmdPos = 0;
    } else if (cmdPos < sizeof(cmdBuf) - 1) {
      cmdBuf[cmdPos++] = c;
    } else {
      cmdPos = 0;
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n=== ESP32 #1: Dedicated RF Sniffer Booting ===");

  Serial2.setTxBufferSize(2048);
  Serial2.begin(UART2_BAUD, SERIAL_8N1, UART2_RX_PIN, UART2_TX_PIN);

  pktQueue = xQueueCreate(PKT_QUEUE_LEN, sizeof(SniffRecord));
  if (!pktQueue) {
    Serial.println("[ERR] Failed to create packet queue!");
    while (true) delay(1000);
  }

  // Initialize Wi-Fi driver in STA mode with zero network connections
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(false, true);
  delay(100);

  wifi_promiscuous_filter_t filter = {
    .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT
  };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&wifiPromiscuousCb);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);

  lastHopMs = millis();
  lastHealthMs = millis();
  Serial.printf("[OK] Promiscuous sniffer active on CH %u..%u, UART2 @ %d baud (RX=%d, TX=%d)\n",
                MIN_CHANNEL, MAX_CHANNEL, UART2_BAUD, UART2_RX_PIN, UART2_TX_PIN);
}

void loop() {
  uint32_t now = millis();

  // Channel hopping across 1..13
  if (now - lastHopMs >= CHANNEL_DWELL_MS) {
    lastHopMs = now;
    currentChannel++;
    if (currentChannel > MAX_CHANNEL) {
      currentChannel = MIN_CHANNEL;
    }
    esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
  }

  // Drain queued management frames and forward over UART2
  SniffRecord rec;
  char body[160];
  char bssidStr[18];
  char srcStr[18];
  char dstStr[18];
  char ssidHex[65];

  while (xQueueReceive(pktQueue, &rec, 0) == pdTRUE) {
    packetsThisSec++;
    if (rec.kind == REC_BEACON || rec.kind == REC_PROBE_RESP) {
      if (isDuplicateBeacon(rec.bssid, rec.kind, now)) {
        continue;
      }
      formatMac(rec.bssid, bssidStr);
      hexEncode(rec.ssid, rec.ssidLen, ssidHex);
      uint8_t ch = (rec.channel >= 1 && rec.channel <= 14) ? rec.channel : currentChannel;
      snprintf(body, sizeof(body), "AP|%c|%s|%s|%u|%d|%s",
               (rec.kind == REC_BEACON) ? 'B' : 'P',
               bssidStr, ssidHex, ch, (int)rec.rssi, secToStr(rec.sec));
      sendFramedLine(body);
    } else {
      formatMac(rec.srcMac, srcStr);
      formatMac(rec.dstMac, dstStr);
      formatMac(rec.bssid, bssidStr);
      uint8_t ch = (rec.channel >= 1 && rec.channel <= 14) ? rec.channel : currentChannel;
      snprintf(body, sizeof(body), "DE|%c|%s|%s|%s|%u|%d|%u",
               (rec.kind == REC_DEAUTH) ? 'D' : 'A',
               srcStr, dstStr, bssidStr, ch, (int)rec.rssi, (unsigned)rec.reason);
      sendFramedLine(body);
    }
  }

  handleUart2Commands();

  // Periodic 1-second health report to USB Serial + Heartbeat over UART2
  if (now - lastHealthMs >= 1000) {
    lastHealthMs = now;
    uint32_t heapFree = ESP.getFreeHeap();

    char hbBody[64];
    snprintf(hbBody, sizeof(hbBody), "HB|%u|%lu|%lu|%lu",
             currentChannel,
             (unsigned long)packetsThisSec,
             (unsigned long)uartFramesSent,
             (unsigned long)heapFree);
    sendFramedLine(hbBody);

    Serial.printf("[SNIFFER] CH:%02u | Pkts/s:%3lu | UART_TX:%5lu | Drop:%lu | Heap:%lu B\n",
                  currentChannel,
                  (unsigned long)packetsThisSec,
                  (unsigned long)uartFramesSent,
                  (unsigned long)isrDroppedPkts,
                  (unsigned long)heapFree);
    packetsThisSec = 0;
  }

  delay(2);
}
```

### 5.2 ESP#2 (Micro-USB) Code: Threat Analyzer, OLED & Web Dashboard

This firmware runs on **ESP#2 (the Micro-USB board)** and has two files inside the `esp2_analyzer/` folder: the main program (`esp2_analyzer.ino`) and the web dashboard HTML file (`web_ui.h`). It verifies messages from ESP#1, learns trusted networks for 30 seconds, spots Evil Twins, Deauth Floods, and close unknown hotspots, updates the OLED screen and blinking LED, handles the `BOOT` button (`GPIO 0`), supports typing `LIST` in the USB Serial Monitor to inspect live networks, and serves the `RogueAP-Monitor` web page.

#### 5.2.1 Main Analyzer Sketch (`esp2_analyzer/esp2_analyzer.ino`)

```cpp
/*
 * ESP32 #2: Detection Engine, I2C OLED UI & SoftAP Web Dashboard
 * Target: ESP32 DEVKIT-V1 (FQBN: esp32:esp32:esp32) on /dev/ttyUSB0
 * UART2 (Serial2): RX = GPIO 16, TX = GPIO 17 -> Crossed to ESP32 #1
 * I2C OLED (SSD1306 128x64): SDA = GPIO 21, SCL = GPIO 22
 * Onboard LED: GPIO 2
 * Onboard BOOT Button: GPIO 0 (active LOW, internal pull-up)
 */

#include <Arduino.h>
#include <Wire.h>
#include <WiFi.h>
#include <WebServer.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <ArduinoJson.h>
#include "web_ui.h"

// Pin definitions (do not change)
#define UART2_RX_PIN 16
#define UART2_TX_PIN 17
#define UART2_BAUD   115200

#define OLED_SDA_PIN 21
#define OLED_SCL_PIN 22
#define OLED_WIDTH   128
#define OLED_HEIGHT  64

#define LED_PIN      2
#define BOOT_BTN_PIN 0

// SoftAP configuration
#define SOFTAP_SSID  "RogueAP-Monitor"
#define SOFTAP_PASS  "monitor1234"
#define SOFTAP_CH    6

// Detection thresholds & limits
#define BASELINE_DURATION_MS 30000
#define DEAUTH_THRESHOLD_FPS 10
#define CLOSE_RSSI_THRESHOLD -50
#define AP_STALE_MS          8000
#define THREAT_EXPIRE_MS     4000

#define MAX_BASELINE_APS     64
#define MAX_VISIBLE_APS      64
#define MAX_ACTIVE_THREATS   16
#define MAX_THREAT_HISTORY   20
#define DEAUTH_RING_SIZE     128

enum SecType : uint8_t {
  SEC_OPEN = 0,
  SEC_WEP  = 1,
  SEC_WPA  = 2,
  SEC_WPA2 = 3,
  SEC_WPA3 = 4
};

struct BaselineEntry {
  bool used;
  char ssid[33];
  char bssid[18];
  uint8_t ch;
  uint8_t sec;
};

struct VisibleAp {
  bool used;
  char ssid[33];
  char bssid[18];
  bool hidden;
  uint8_t ch;
  int8_t rssi;
  uint8_t sec;
  uint8_t status; // 0 = Unknown, 1 = Trusted, 2 = Rogue
  uint32_t lastSeenMs;
};

struct ThreatItem {
  bool active;
  char type[20];    // "EVIL TWIN!", "DEAUTH FLOOD!", "CLOSE UNKNOWN!"
  char ssid[33];
  char bssid[18];
  uint8_t ch;
  int8_t rssi;
  char detail[64];
  uint32_t firstSeenMs;
  uint32_t lastSeenMs;
};

struct HistoryItem {
  uint32_t timeSec;
  char type[20];
  char ssid[33];
  char bssid[18];
  uint8_t ch;
  int8_t rssi;
  char detail[64];
};

static Adafruit_SSD1306 display(OLED_WIDTH, OLED_HEIGHT, &Wire, -1);
static bool oledReady = false;
static uint8_t oledAddr = 0;

static WebServer server(80);
static char ownSoftApMac[18] = {0};

static BaselineEntry baseline[MAX_BASELINE_APS];
static uint8_t baselineCount = 0;

static VisibleAp visibleAps[MAX_VISIBLE_APS];
static ThreatItem activeThreats[MAX_ACTIVE_THREATS];
static HistoryItem threatHistory[MAX_THREAT_HISTORY];
static uint8_t historyCount = 0;
static uint8_t historyHead = 0;

static uint32_t deauthTimes[DEAUTH_RING_SIZE];
static uint16_t deauthHead = 0;
static uint32_t totalDeauths = 0;
static char lastDeauthBssid[18] = "FF:FF:FF:FF:FF:FF";
static uint8_t lastDeauthCh = 1;
static int8_t lastDeauthRssi = -60;

static bool learningMode = true;
static uint32_t learnStartMs = 0;

static uint8_t snifferCh = 1;
static uint32_t uartRxFrames = 0;
static uint32_t uartErrFrames = 0;
static uint32_t lastUartRxMs = 0;

static char uartBuf[240];
static uint16_t uartPos = 0;

static uint32_t lastOledMs = 0;
static uint32_t lastHealthLogMs = 0;
static uint32_t lastLedMs = 0;
static bool btnLastState = HIGH;
static uint32_t btnDebounceMs = 0;

static const char* secToStr(uint8_t sec) {
  switch (sec) {
    case SEC_OPEN: return "OPEN";
    case SEC_WEP:  return "WEP";
    case SEC_WPA:  return "WPA";
    case SEC_WPA2: return "WPA2";
    case SEC_WPA3: return "WPA3";
    default:       return "OPEN";
  }
}

static uint8_t strToSec(const char* s) {
  if (strcmp(s, "WEP") == 0)  return SEC_WEP;
  if (strcmp(s, "WPA") == 0)  return SEC_WPA;
  if (strcmp(s, "WPA2") == 0) return SEC_WPA2;
  if (strcmp(s, "WPA3") == 0) return SEC_WPA3;
  return SEC_OPEN;
}

static const char* statusToStr(uint8_t st) {
  switch (st) {
    case 1: return "Trusted";
    case 2: return "Rogue";
    default: return "Unknown";
  }
}

static bool hexDecode(const char* hex, char* out, size_t maxOut) {
  size_t len = strlen(hex);
  if (len % 2 != 0) return false;
  size_t bytes = len / 2;
  if (bytes >= maxOut) bytes = maxOut - 1;
  bool hasVisibleChar = false;
  for (size_t i = 0; i < bytes; i++) {
    char hi = hex[i * 2];
    char lo = hex[i * 2 + 1];
    auto hexVal = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      return -1;
    };
    int h = hexVal(hi), l = hexVal(lo);
    if (h < 0 || l < 0) return false;
    uint8_t b = (uint8_t)((h << 4) | l);
    if ((b >= 32 && b <= 126) || b >= 128) {
      out[i] = (char)b;
      if (b != ' ') hasVisibleChar = true;
    } else {
      // Null-padded or control-char cloaked SSID bytes
      out[i] = '\0';
    }
  }
  out[bytes] = '\0';
  if (!hasVisibleChar) {
    out[0] = '\0';
  }
  return true;
}

static inline uint32_t elapsedMs(uint32_t now, uint32_t then) {
  return (now >= then) ? (now - then) : 0;
}

static uint16_t computeDeauthRate(uint32_t nowMs) {
  uint16_t cnt = 0;
  for (int i = 0; i < DEAUTH_RING_SIZE; i++) {
    if (deauthTimes[i] != 0 && elapsedMs(nowMs, deauthTimes[i]) <= 1000) {
      cnt++;
    }
  }
  return cnt;
}

static void pushHistory(const char* type, const char* ssid, const char* bssid,
                        uint8_t ch, int8_t rssi, const char* detail) {
  HistoryItem& h = threatHistory[historyHead];
  h.timeSec = millis() / 1000;
  strlcpy(h.type, type, sizeof(h.type));
  strlcpy(h.ssid, ssid, sizeof(h.ssid));
  strlcpy(h.bssid, bssid, sizeof(h.bssid));
  h.ch = ch;
  h.rssi = rssi;
  strlcpy(h.detail, detail, sizeof(h.detail));
  historyHead = (historyHead + 1) % MAX_THREAT_HISTORY;
  if (historyCount < MAX_THREAT_HISTORY) historyCount++;
}

static void raiseThreat(const char* type, const char* ssid, const char* bssid,
                        uint8_t ch, int8_t rssi, const char* detail) {
  uint32_t now = millis();
  int freeIdx = -1;
  for (int i = 0; i < MAX_ACTIVE_THREATS; i++) {
    if (activeThreats[i].active) {
      if (strcmp(activeThreats[i].type, type) == 0 &&
          strcmp(activeThreats[i].bssid, bssid) == 0) {
        if (strlen(ssid) > 0 && strcmp(ssid, "<HIDDEN>") != 0) {
          strlcpy(activeThreats[i].ssid, ssid, sizeof(activeThreats[i].ssid));
        }
        activeThreats[i].ch = ch;
        activeThreats[i].rssi = rssi;
        activeThreats[i].lastSeenMs = now;
        strlcpy(activeThreats[i].detail, detail, sizeof(activeThreats[i].detail));
        return;
      }
    } else if (freeIdx < 0) {
      freeIdx = i;
    }
  }

  if (freeIdx < 0) {
    // Replace oldest threat if table is full
    freeIdx = 0;
    for (int i = 1; i < MAX_ACTIVE_THREATS; i++) {
      if (activeThreats[i].lastSeenMs < activeThreats[freeIdx].lastSeenMs) {
        freeIdx = i;
      }
    }
  }

  ThreatItem& t = activeThreats[freeIdx];
  t.active = true;
  strlcpy(t.type, type, sizeof(t.type));
  strlcpy(t.ssid, ssid, sizeof(t.ssid));
  strlcpy(t.bssid, bssid, sizeof(t.bssid));
  t.ch = ch;
  t.rssi = rssi;
  strlcpy(t.detail, detail, sizeof(t.detail));
  t.firstSeenMs = now;
  t.lastSeenMs = now;

  pushHistory(type, ssid, bssid, ch, rssi, detail);
  Serial.printf("[THREAT] %s | SSID='%s' BSSID=%s CH=%u RSSI=%d (%s)\n",
                type, ssid, bssid, ch, rssi, detail);
}

static void startBaselineLearning() {
  memset(baseline, 0, sizeof(baseline));
  baselineCount = 0;
  memset(activeThreats, 0, sizeof(activeThreats));
  for (int i = 0; i < MAX_VISIBLE_APS; i++) {
    if (visibleAps[i].used) visibleAps[i].status = 0;
  }
  learningMode = true;
  learnStartMs = millis();
  Serial2.println("RESET_STATS");
  Serial.println("[BASELINE] Started 30s baseline learning...");
}

static void addOrUpdateBaseline(const char* ssid, const char* bssid, uint8_t ch, uint8_t sec) {
  for (int i = 0; i < MAX_BASELINE_APS; i++) {
    if (baseline[i].used &&
        strcmp(baseline[i].bssid, bssid) == 0 &&
        strcmp(baseline[i].ssid, ssid) == 0) {
      baseline[i].ch = ch;
      if (sec > baseline[i].sec) baseline[i].sec = sec;
      return;
    }
  }
  if (baselineCount >= MAX_BASELINE_APS) return;
  for (int i = 0; i < MAX_BASELINE_APS; i++) {
    if (!baseline[i].used) {
      baseline[i].used = true;
      strlcpy(baseline[i].ssid, ssid, sizeof(baseline[i].ssid));
      strlcpy(baseline[i].bssid, bssid, sizeof(baseline[i].bssid));
      baseline[i].ch = ch;
      baseline[i].sec = sec;
      baselineCount++;
      return;
    }
  }
}

static uint8_t evaluateApAndDetect(const char* ssid, const char* bssid,
                                     bool hidden, uint8_t ch, int8_t rssi, uint8_t sec) {
  if (learningMode) {
    if (!hidden && strlen(ssid) > 0) {
      addOrUpdateBaseline(ssid, bssid, ch, sec);
    }
    return 1; // Considered trusted during baseline scan
  }

  bool ssidKnown = false;
  bool bssidMatchedForSsid = false;
  bool bssidTrustedDirectly = false;
  uint8_t baseCh = 0;
  uint8_t baseSec = 0;

  for (int i = 0; i < MAX_BASELINE_APS; i++) {
    if (!baseline[i].used) continue;
    if (strcmp(baseline[i].bssid, bssid) == 0) {
      bssidTrustedDirectly = true;
    }
    if (!hidden && strlen(ssid) > 0 && strcmp(baseline[i].ssid, ssid) == 0) {
      ssidKnown = true;
      if (strcmp(baseline[i].bssid, bssid) == 0) {
        bssidMatchedForSsid = true;
        baseCh = baseline[i].ch;
        baseSec = baseline[i].sec;
        break;
      }
    }
  }

  // Rule 1: Evil Twin checks on baseline-trusted SSIDs
  if (ssidKnown) {
    if (!bssidMatchedForSsid) {
      raiseThreat("EVIL TWIN!", ssid, bssid, ch, rssi, "Unrecognized BSSID for trusted SSID");
      return 2;
    }
    if (sec < baseSec) {
      raiseThreat("EVIL TWIN!", ssid, bssid, ch, rssi, "Encryption downgraded");
      return 2;
    }
    if (ch != baseCh) {
      raiseThreat("EVIL TWIN!", ssid, bssid, ch, rssi, "Unexpected channel jump");
      return 2;
    }
    return 1; // Trusted
  }

  if (bssidTrustedDirectly) {
    return 1;
  }

  // Rule 3: Close-range unknown / pop-up AP
  if (rssi > CLOSE_RSSI_THRESHOLD) {
    const char* msg = (sec == SEC_OPEN) ? "Strong OPEN unknown AP" : "Strong unknown AP";
    raiseThreat("CLOSE UNKNOWN!", hidden ? "<HIDDEN>" : ssid, bssid, ch, rssi, msg);
    return 2;
  }

  return 0; // Unknown
}

static void upsertVisibleAp(const char* ssid, const char* bssid, bool hidden,
                            uint8_t ch, int8_t rssi, uint8_t sec, uint8_t status) {
  uint32_t now = millis();
  int freeIdx = -1;
  int oldestIdx = 0;

  for (int i = 0; i < MAX_VISIBLE_APS; i++) {
    if (visibleAps[i].used) {
      if (strcmp(visibleAps[i].bssid, bssid) == 0) {
        if (!hidden && strlen(ssid) > 0) {
          strlcpy(visibleAps[i].ssid, ssid, sizeof(visibleAps[i].ssid));
          visibleAps[i].hidden = false;
        }
        visibleAps[i].ch = ch;
        visibleAps[i].rssi = rssi;
        visibleAps[i].sec = sec;
        visibleAps[i].status = status;
        visibleAps[i].lastSeenMs = now;
        return;
      }
      if (visibleAps[i].lastSeenMs < visibleAps[oldestIdx].lastSeenMs) {
        oldestIdx = i;
      }
    } else if (freeIdx < 0) {
      freeIdx = i;
    }
  }

  int idx = (freeIdx >= 0) ? freeIdx : oldestIdx;
  visibleAps[idx].used = true;
  strlcpy(visibleAps[idx].ssid, ssid, sizeof(visibleAps[idx].ssid));
  strlcpy(visibleAps[idx].bssid, bssid, sizeof(visibleAps[idx].bssid));
  visibleAps[idx].hidden = hidden;
  visibleAps[idx].ch = ch;
  visibleAps[idx].rssi = rssi;
  visibleAps[idx].sec = sec;
  visibleAps[idx].status = status;
  visibleAps[idx].lastSeenMs = now;
}

static void processUartLine(char* line) {
  if (line[0] != '$') {
    uartErrFrames++;
    return;
  }
  char* star = strrchr(line, '*');
  if (!star || strlen(star) != 3) {
    uartErrFrames++;
    return;
  }
  *star = '\0';
  uint8_t expectedChk = (uint8_t)strtol(star + 1, nullptr, 16);
  uint8_t actualChk = 0;
  char* body = line + 1;
  for (size_t i = 0; body[i] != '\0'; i++) {
    actualChk ^= (uint8_t)body[i];
  }
  if (actualChk != expectedChk) {
    uartErrFrames++;
    return;
  }

  uartRxFrames++;
  lastUartRxMs = millis();

  // Split pipe-delimited fields
  char* fields[10];
  int fCount = 0;
  char* p = body;
  fields[fCount++] = p;
  while (*p && fCount < 10) {
    if (*p == '|') {
      *p = '\0';
      fields[fCount++] = p + 1;
    }
    p++;
  }

  if (fCount == 0) return;

  if (strcmp(fields[0], "AP") == 0 && fCount >= 7) {
    // AP|<type>|<bssid>|<ssid_hex>|<ch>|<rssi>|<sec>
    const char* bssid = fields[2];
    if (strcasecmp(bssid, ownSoftApMac) == 0) return; // Ignore our own SoftAP

    char ssid[33] = {0};
    if (!hexDecode(fields[3], ssid, sizeof(ssid))) {
      uartErrFrames++;
      return;
    }
    bool hidden = (strlen(ssid) == 0);
    uint8_t ch = (uint8_t)atoi(fields[4]);
    int8_t rssi = (int8_t)atoi(fields[5]);
    uint8_t sec = strToSec(fields[6]);

    uint8_t st = evaluateApAndDetect(ssid, bssid, hidden, ch, rssi, sec);
    upsertVisibleAp(ssid, bssid, hidden, ch, rssi, sec, st);
  } else if (strcmp(fields[0], "DE") == 0 && fCount >= 8) {
    // DE|<type>|<src>|<dst>|<bssid>|<ch>|<rssi>|<reason>
    uint32_t now = millis();
    deauthTimes[deauthHead] = now;
    deauthHead = (deauthHead + 1) % DEAUTH_RING_SIZE;
    totalDeauths++;

    strlcpy(lastDeauthBssid, fields[4], sizeof(lastDeauthBssid));
    lastDeauthCh = (uint8_t)atoi(fields[5]);
    lastDeauthRssi = (int8_t)atoi(fields[6]);

    uint16_t rate = computeDeauthRate(now);
    if (!learningMode && rate > DEAUTH_THRESHOLD_FPS) {
      char detail[64];
      snprintf(detail, sizeof(detail), "Flood detected: %u frames/sec", rate);
      raiseThreat("DEAUTH FLOOD!", "802.11 MGMT", lastDeauthBssid, lastDeauthCh, lastDeauthRssi, detail);
    }
  } else if (strcmp(fields[0], "HB") == 0 && fCount >= 5) {
    // HB|<ch>|<pkts>|<tx>|<heap>
    snifferCh = (uint8_t)atoi(fields[1]);
  }
}

static void readUart2() {
  while (Serial2.available()) {
    char c = (char)Serial2.read();
    if (c == '\r') continue;
    if (c == '\n') {
      uartBuf[uartPos] = '\0';
      if (uartPos > 0) {
        processUartLine(uartBuf);
      }
      uartPos = 0;
    } else if (uartPos < sizeof(uartBuf) - 1) {
      uartBuf[uartPos++] = c;
    } else {
      uartPos = 0;
      uartErrFrames++;
    }
  }
}

static void pruneAndExpire(uint32_t now) {
  for (int i = 0; i < MAX_VISIBLE_APS; i++) {
    if (visibleAps[i].used && elapsedMs(now, visibleAps[i].lastSeenMs) > AP_STALE_MS) {
      visibleAps[i].used = false;
    }
  }
  for (int i = 0; i < MAX_ACTIVE_THREATS; i++) {
    if (activeThreats[i].active) {
      uint32_t timeout = (strcmp(activeThreats[i].type, "DEAUTH FLOOD!") == 0) ? 5000 : THREAT_EXPIRE_MS;
      if (elapsedMs(now, activeThreats[i].lastSeenMs) > timeout) {
        activeThreats[i].active = false;
      }
    }
  }
}

static ThreatItem* getStrongestActiveThreat() {
  ThreatItem* best = nullptr;
  for (int i = 0; i < MAX_ACTIVE_THREATS; i++) {
    if (activeThreats[i].active) {
      if (!best || activeThreats[i].rssi > best->rssi) {
        best = &activeThreats[i];
      }
    }
  }
  return best;
}

static void updateLed(uint32_t now) {
  if (learningMode) {
    // Smooth breathing pulse during 30s baseline scan
    uint32_t phase = now % 2000;
    uint8_t duty = (phase < 1000)
                     ? (uint8_t)((phase * 255) / 1000)
                     : (uint8_t)(((2000 - phase) * 255) / 1000);
    ledcWrite(LED_PIN, duty);
    return;
  }

  ThreatItem* threat = getStrongestActiveThreat();
  if (!threat) {
    // Clean environment: brief heartbeat blip every 3 seconds
    uint32_t mod = now % 3000;
    ledcWrite(LED_PIN, (mod < 60) ? 140 : 0);
    return;
  }

  // Variable-rate proximity blink: ~2 Hz at -75 dBm up to ~10 Hz strobe above -45 dBm
  int rssi = constrain((int)threat->rssi, -80, -40);
  uint32_t halfPeriodMs = (uint32_t)map(rssi, -75, -45, 250, 50);
  halfPeriodMs = constrain(halfPeriodMs, 50, 250);
  bool on = ((now / halfPeriodMs) % 2) == 0;
  ledcWrite(LED_PIN, on ? 255 : 0);
}

static void updateOled(uint32_t now) {
  if (!oledReady) return;
  display.clearDisplay();
  display.setTextWrap(false);
  display.setTextColor(SSD1306_WHITE);

  if (learningMode) {
    uint32_t elapsed = elapsedMs(now, learnStartMs);
    uint32_t rem = (elapsed < BASELINE_DURATION_MS) ? ((BASELINE_DURATION_MS - elapsed + 999) / 1000) : 0;

    display.setTextSize(2);
    display.setCursor(0, 0);
    display.print("SCAN BASE");

    display.setCursor(0, 19);
    display.printf("LEFT: %2lus", (unsigned long)rem);

    display.setCursor(0, 38);
    display.printf("APs: %2u", baselineCount);

    int barW = (int)((min(elapsed, (uint32_t)BASELINE_DURATION_MS) * 124) / BASELINE_DURATION_MS);
    display.drawRect(0, 56, 128, 8, SSD1306_WHITE);
    display.fillRect(2, 58, barW, 4, SSD1306_WHITE);
    display.display();
    return;
  }

  ThreatItem* threat = getStrongestActiveThreat();
  if (threat) {
    // Threat Alert View (large text for 0.96" OLED)
    const char* shortType = "THREAT!";
    if (strcmp(threat->type, "EVIL TWIN!") == 0) shortType = "EVIL TWIN!";
    else if (strcmp(threat->type, "DEAUTH FLOOD!") == 0) shortType = "DEAUTH FLD";
    else if (strcmp(threat->type, "CLOSE UNKNOWN!") == 0) shortType = "CLOSE AP!";

    display.fillRect(0, 0, 128, 18, SSD1306_WHITE);
    display.setTextColor(SSD1306_BLACK);
    display.setTextSize(2);
    display.setCursor(4, 2);
    display.print(shortType);

    display.setTextColor(SSD1306_WHITE);
    display.setCursor(0, 20);
    // Alternate between SSID and BSSID tail every 2.5s so both are large and legible
    if (((now / 2500) % 2) == 0) {
      display.printf("%.10s", strlen(threat->ssid) ? threat->ssid : "<HIDDEN>");
    } else {
      const char* mac = threat->bssid;
      display.printf("..%s", (strlen(mac) >= 8) ? (mac + strlen(mac) - 8) : mac);
    }

    display.setCursor(0, 38);
    display.printf("C%02u %4ddBm", threat->ch, threat->rssi);

    // Live RSSI direction-finding bar (-90 dBm to -30 dBm)
    int pct = constrain(map((int)threat->rssi, -90, -30, 0, 124), 0, 124);
    display.drawRect(0, 56, 128, 8, SSD1306_WHITE);
    display.fillRect(2, 58, pct, 4, SSD1306_WHITE);
    display.display();
    return;
  }

  // Normal Monitoring View (large text for 0.96" OLED)
  int visCount = 0;
  int trustCount = 0;
  for (int i = 0; i < MAX_VISIBLE_APS; i++) {
    if (visibleAps[i].used) {
      visCount++;
      if (visibleAps[i].status == 1) trustCount++;
    }
  }
  bool uartOk = (lastUartRxMs != 0) && (elapsedMs(now, lastUartRxMs) < 3500);
  bool hbDot = ((now / 500) % 2) == 0;

  display.setTextSize(2);
  display.setCursor(0, 0);
  display.print(uartOk ? "CLEAN" : "UART LOST");
  if (uartOk && hbDot) {
    display.fillCircle(120, 7, 5, SSD1306_WHITE);
  }
  display.drawLine(0, 18, 127, 18, SSD1306_WHITE);

  display.setCursor(0, 23);
  display.printf("AP:%2d T:%2d", visCount, trustCount);

  display.setCursor(0, 44);
  display.printf("CH:%02u D:%u", snifferCh, computeDeauthRate(now));
  display.display();
}

static void handleRoot() {
  server.send_P(200, "text/html", WEB_DASHBOARD_HTML);
}

static void handleApiStatus() {
  uint32_t now = millis();
  JsonDocument doc;
  doc["uptime_s"] = now / 1000;
  doc["heap_free"] = ESP.getFreeHeap();
  doc["uart_ok"] = (lastUartRxMs != 0) && ((now - lastUartRxMs) < 3500);
  doc["uart_rx_frames"] = uartRxFrames;
  doc["uart_err_frames"] = uartErrFrames;
  doc["sniffer_ch"] = snifferCh;
  doc["learning"] = learningMode;

  uint32_t rem = 0;
  if (learningMode && (now - learnStartMs) < BASELINE_DURATION_MS) {
    rem = (BASELINE_DURATION_MS - (now - learnStartMs) + 999) / 1000;
  }
  doc["learn_remaining_s"] = rem;
  doc["baseline_count"] = baselineCount;
  doc["deauth_rate"] = computeDeauthRate(now);
  doc["total_deauths"] = totalDeauths;

  ThreatItem* strongest = getStrongestActiveThreat();
  doc["status"] = learningMode ? "LEARNING" : (strongest ? "THREAT" : "CLEAN");

  JsonArray thArr = doc["threats"].to<JsonArray>();
  for (int i = 0; i < MAX_ACTIVE_THREATS; i++) {
    if (!activeThreats[i].active) continue;
    JsonObject o = thArr.add<JsonObject>();
    o["type"] = activeThreats[i].type;
    o["ssid"] = activeThreats[i].ssid;
    o["bssid"] = activeThreats[i].bssid;
    o["ch"] = activeThreats[i].ch;
    o["rssi"] = activeThreats[i].rssi;
    o["detail"] = activeThreats[i].detail;
    o["age_s"] = (now - activeThreats[i].firstSeenMs) / 1000;
  }

  JsonArray apArr = doc["aps"].to<JsonArray>();
  for (int i = 0; i < MAX_VISIBLE_APS; i++) {
    if (!visibleAps[i].used) continue;
    JsonObject o = apArr.add<JsonObject>();
    o["ssid"] = visibleAps[i].ssid;
    o["bssid"] = visibleAps[i].bssid;
    o["hidden"] = visibleAps[i].hidden;
    o["ch"] = visibleAps[i].ch;
    o["rssi"] = visibleAps[i].rssi;
    o["sec"] = secToStr(visibleAps[i].sec);
    o["status"] = statusToStr(visibleAps[i].status);
  }

  JsonArray hArr = doc["history"].to<JsonArray>();
  uint8_t startIdx = (historyCount == MAX_THREAT_HISTORY) ? historyHead : 0;
  for (uint8_t n = 0; n < historyCount; n++) {
    uint8_t idx = (startIdx + n) % MAX_THREAT_HISTORY;
    JsonObject o = hArr.add<JsonObject>();
    o["time_s"] = threatHistory[idx].timeSec;
    o["type"] = threatHistory[idx].type;
    o["ssid"] = threatHistory[idx].ssid;
    o["bssid"] = threatHistory[idx].bssid;
    o["ch"] = threatHistory[idx].ch;
    o["rssi"] = threatHistory[idx].rssi;
    o["detail"] = threatHistory[idx].detail;
  }

  String out;
  serializeJson(doc, out);
  server.send(200, "application/json", out);
}

static void handleApiRelearn() {
  startBaselineLearning();
  server.send(200, "application/json", "{\"ok\":true}");
}

static void handleApiTrust() {
  if (!server.hasArg("bssid")) {
    server.send(400, "application/json", "{\"ok\":false,\"err\":\"missing bssid\"}");
    return;
  }
  String bssid = server.arg("bssid");
  bssid.trim();

  for (int i = 0; i < MAX_VISIBLE_APS; i++) {
    if (visibleAps[i].used && strcasecmp(visibleAps[i].bssid, bssid.c_str()) == 0) {
      addOrUpdateBaseline(visibleAps[i].ssid, visibleAps[i].bssid,
                          visibleAps[i].ch, visibleAps[i].sec);
      visibleAps[i].status = 1;
      break;
    }
  }
  for (int i = 0; i < MAX_ACTIVE_THREATS; i++) {
    if (activeThreats[i].active && strcasecmp(activeThreats[i].bssid, bssid.c_str()) == 0) {
      activeThreats[i].active = false;
    }
  }
  Serial.printf("[BASELINE] Manually trusted BSSID %s\n", bssid.c_str());
  server.send(200, "application/json", "{\"ok\":true}");
}

static bool probeI2cAddress(uint8_t addr) {
  Wire.beginTransmission(addr);
  return Wire.endTransmission() == 0;
}

void setup() {
  Serial.begin(115200);
  delay(300);
  Serial.println("\n=== ESP32 #2: Analyzer, OLED & Dashboard Booting ===");

  pinMode(BOOT_BTN_PIN, INPUT_PULLUP);
  ledcAttach(LED_PIN, 5000, 8);
  ledcWrite(LED_PIN, 0);

  // UART2 to ESP32 #1
  Serial2.setRxBufferSize(4096);
  Serial2.begin(UART2_BAUD, SERIAL_8N1, UART2_RX_PIN, UART2_TX_PIN);
  Serial.printf("[UART2] Initialized @ %d baud (RX=%d, TX=%d)\n",
                UART2_BAUD, UART2_RX_PIN, UART2_TX_PIN);

  // I2C OLED auto-probe (0x3C first, fallback 0x3D)
  Wire.begin(OLED_SDA_PIN, OLED_SCL_PIN);
  Wire.setClock(400000);
  if (probeI2cAddress(0x3C)) {
    oledAddr = 0x3C;
  } else if (probeI2cAddress(0x3D)) {
    oledAddr = 0x3D;
  }

  if (oledAddr != 0) {
    Serial.printf("[OLED] Detected SSD1306 at I2C address 0x%02X (SDA=%d, SCL=%d)\n",
                  oledAddr, OLED_SDA_PIN, OLED_SCL_PIN);
    if (display.begin(SSD1306_SWITCHCAPVCC, oledAddr)) {
      oledReady = true;
      display.clearDisplay();
      display.setTextColor(SSD1306_WHITE);
      display.setTextSize(1);
      display.setCursor(0, 24);
      display.println("RogueAP Monitor Init");
      display.display();
    } else {
      Serial.println("[OLED] SSD1306 allocation failed!");
    }
  } else {
    Serial.println("[OLED] No I2C OLED found at 0x3C or 0x3D!");
  }

  // Start SoftAP on fixed Channel 6
  WiFi.persistent(false);
  WiFi.mode(WIFI_AP);
  WiFi.softAPConfig(IPAddress(192, 168, 4, 1), IPAddress(192, 168, 4, 1), IPAddress(255, 255, 255, 0));
  WiFi.softAP(SOFTAP_SSID, SOFTAP_PASS, SOFTAP_CH);
  strlcpy(ownSoftApMac, WiFi.softAPmacAddress().c_str(), sizeof(ownSoftApMac));
  Serial.printf("[SoftAP] SSID='%s' CH=%d IP=%s MAC=%s\n",
                SOFTAP_SSID, SOFTAP_CH, WiFi.softAPIP().toString().c_str(), ownSoftApMac);

  // Web Server routes
  server.on("/", HTTP_GET, handleRoot);
  server.on("/api/status", HTTP_GET, handleApiStatus);
  server.on("/api/relearn", HTTP_POST, handleApiRelearn);
  server.on("/api/trust", HTTP_POST, handleApiTrust);
  server.begin();
  Serial.println("[HTTP] Web dashboard server started on port 80");

  startBaselineLearning();
  Serial2.println("PING");
}

void loop() {
  readUart2();
  server.handleClient();
  uint32_t now = millis();

  if (Serial.available()) {
    String cmd = Serial.readStringUntil('\n');
    cmd.trim();
    if (cmd.equalsIgnoreCase("LIST")) {
      Serial.println("=== LIVE VISIBLE APs ===");
      for (int i = 0; i < MAX_VISIBLE_APS; i++) {
        if (!visibleAps[i].used) continue;
        Serial.printf("  SSID='%s' (%s) | BSSID=%s | CH=%02u | RSSI=%d | SEC=%s | ST=%s\n",
                      visibleAps[i].hidden ? "<HIDDEN>" : visibleAps[i].ssid,
                      visibleAps[i].hidden ? "H" : "V",
                      visibleAps[i].bssid, visibleAps[i].ch, visibleAps[i].rssi,
                      secToStr(visibleAps[i].sec), statusToStr(visibleAps[i].status));
      }
      Serial.println("========================");
    }
  }

  // Check BOOT button (GPIO 0, active LOW)
  bool btnState = digitalRead(BOOT_BTN_PIN);
  if (btnState == LOW && btnLastState == HIGH && elapsedMs(now, btnDebounceMs) > 300) {
    btnDebounceMs = now;
    Serial.println("[BTN] BOOT button pressed -> Re-learning baseline");
    startBaselineLearning();
  }
  btnLastState = btnState;

  // Baseline completion check
  if (learningMode && elapsedMs(now, learnStartMs) >= BASELINE_DURATION_MS) {
    learningMode = false;
    Serial.printf("[BASELINE] Learning complete! %u legitimate APs recorded.\n", baselineCount);
  }

  pruneAndExpire(now);
  updateLed(now);

  if (elapsedMs(now, lastOledMs) >= 220) {
    lastOledMs = now;
    updateOled(now);
  }

  if (elapsedMs(now, lastHealthLogMs) >= 2000) {
    lastHealthLogMs = now;
    bool uartOk = (lastUartRxMs != 0) && (elapsedMs(now, lastUartRxMs) < 3500);
    Serial.printf("[ANALYZER] Mode:%s | Base:%u | RX:%lu Err:%lu (%s) | Deauth/s:%u | Heap:%lu B\n",
                  learningMode ? "LEARN" : (getStrongestActiveThreat() ? "THREAT" : "CLEAN"),
                  baselineCount,
                  (unsigned long)uartRxFrames,
                  (unsigned long)uartErrFrames,
                  uartOk ? "OK" : "LOST",
                  computeDeauthRate(now),
                  (unsigned long)ESP.getFreeHeap());
  }

  delay(2);
}
```

#### 5.2.2 Web Dashboard HTML Header (`esp2_analyzer/web_ui.h`)

```cpp
#pragma once
#include <Arduino.h>

const char WEB_DASHBOARD_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RogueAP Monitor</title>
<style>
  :root{--bg:#0b111a;--card:#121b28;--bd:#1f2d42;--txt:#e6edf5;--mut:#8b9bb4;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--acc:#38bdf8}
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--txt);padding:14px;line-height:1.4}
  .wrap{max-width:1050px;margin:0 auto}
  header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:14px;padding-bottom:12px;border-bottom:1px solid var(--bd)}
  h1{font-size:1.25rem;font-weight:700;display:flex;align-items:center;gap:8px}
  .badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:.75rem;font-weight:700;letter-spacing:.4px}
  .b-clean{background:rgba(34,197,94,.16);color:var(--ok);border:1px solid rgba(34,197,94,.4)}
  .b-learn{background:rgba(245,158,11,.16);color:var(--warn);border:1px solid rgba(245,158,11,.4)}
  .b-threat{background:rgba(239,68,68,.2);color:var(--bad);border:1px solid rgba(239,68,68,.5);animation:pulse 1.2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.55}}
  .btns{display:flex;gap:8px;flex-wrap:wrap}
  button{background:#1d2b3f;color:var(--txt);border:1px solid var(--bd);padding:7px 13px;border-radius:7px;font-size:.82rem;font-weight:600;cursor:pointer}
  button:hover{background:#273954;border-color:var(--acc)}
  button.primary{background:#0284c7;border-color:#0ea5e9;color:#fff}
  button.primary:hover{background:#0369a1}
  button.sm{padding:4px 9px;font-size:.75rem}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:14px}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px}
  .k{font-size:.72rem;color:var(--mut);text-transform:uppercase;letter-spacing:.5px}
  .v{font-size:1.35rem;font-weight:700;margin-top:3px}
  .sub{font-size:.75rem;color:var(--mut);margin-top:2px}
  h2{font-size:.95rem;margin-bottom:8px;color:#cbd5e1;display:flex;justify-content:space-between;align-items:center}
  .sec{margin-bottom:14px}
  table{width:100%;border-collapse:collapse;font-size:.82rem}
  th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--bd)}
  th{color:var(--mut);font-weight:600;font-size:.74rem;text-transform:uppercase}
  .tbl-wrap{overflow-x:auto}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.78rem}
  .st-Trusted{color:var(--ok);font-weight:600}
  .st-Unknown{color:var(--warn);font-weight:600}
  .st-Rogue{color:var(--bad);font-weight:700}
  .alert-box{background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.45);border-radius:9px;padding:10px 12px;margin-bottom:8px}
  .alert-title{color:#fca5a5;font-weight:700;font-size:.9rem}
  .empty{color:var(--mut);font-size:.82rem;padding:8px 0}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>RogueAP Monitor <span id="sysBadge" class="badge b-learn">CONNECTING</span></h1>
      <div class="sub" id="sysSub">Waiting for telemetry...</div>
    </div>
    <div class="btns">
      <button class="primary" onclick="relearn()">Re-Learn Baseline (30s)</button>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="k">Baseline</div><div class="v" id="vBase">-</div><div class="sub" id="vLearn">-</div></div>
    <div class="card"><div class="k">Visible APs</div><div class="v" id="vAps">0</div><div class="sub" id="vTrust">0 trusted</div></div>
    <div class="card"><div class="k">Deauth Rate</div><div class="v" id="vDeauth">0/s</div><div class="sub" id="vDeauthTot">0 total</div></div>
    <div class="card"><div class="k">UART Link</div><div class="v" id="vUart">-</div><div class="sub" id="vCh">CH -</div></div>
  </div>

  <div class="card sec">
    <h2>Active Threat Alerts</h2>
    <div id="threatsBox"><div class="empty">No active threats detected.</div></div>
  </div>

  <div class="card sec">
    <h2>Detected Access Points</h2>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th>SSID</th><th>BSSID</th><th>CH</th><th>RSSI</th><th>Security</th><th>Status</th><th>Action</th></tr></thead>
        <tbody id="apsBody"><tr><td colspan="7" class="empty">Scanning...</td></tr></tbody>
      </table>
    </div>
  </div>

  <div class="card sec">
    <h2>Threat History Log</h2>
    <div class="tbl-wrap">
      <table>
        <thead><tr><th>Time</th><th>Type</th><th>SSID</th><th>BSSID</th><th>CH</th><th>RSSI</th><th>Details</th></tr></thead>
        <tbody id="histBody"><tr><td colspan="7" class="empty">No events recorded.</td></tr></tbody>
      </table>
    </div>
  </div>
</div>

<script>
function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function relearn(){
  await fetch('/api/relearn',{method:'POST'});
  poll();
}
async function trustAp(bssid){
  const fd=new URLSearchParams();
  fd.append('bssid',bssid);
  await fetch('/api/trust',{method:'POST',body:fd});
  poll();
}
async function poll(){
  try{
    const r=await fetch('/api/status');
    const d=await r.json();
    const b=document.getElementById('sysBadge');
    b.textContent=d.status;
    b.className='badge '+(d.status==='THREAT'?'b-threat':(d.status==='LEARNING'?'b-learn':'b-clean'));
    document.getElementById('sysSub').textContent=
      `Uptime: ${d.uptime_s}s | Free Heap: ${Math.round(d.heap_free/1024)} KB | RX: ${d.uart_rx_frames} (Err: ${d.uart_err_frames})`;
    document.getElementById('vBase').textContent=d.baseline_count+' APs';
    document.getElementById('vLearn').textContent=d.learning?`Scanning: ${d.learn_remaining_s}s left`:'Monitoring active';
    const trustedCnt=(d.aps||[]).filter(a=>a.status==='Trusted').length;
    document.getElementById('vAps').textContent=(d.aps||[]).length;
    document.getElementById('vTrust').textContent=trustedCnt+' trusted visible';
    document.getElementById('vDeauth').textContent=d.deauth_rate+'/s';
    document.getElementById('vDeauthTot').textContent=d.total_deauths+' total';
    document.getElementById('vUart').textContent=d.uart_ok?'OK':'LINK LOST';
    document.getElementById('vCh').textContent='Sniffer CH '+d.sniffer_ch;

    const tb=document.getElementById('threatsBox');
    if(!d.threats||d.threats.length===0){
      tb.innerHTML='<div class="empty">No active threats detected.</div>';
    }else{
      tb.innerHTML=d.threats.map(t=>`<div class="alert-box">
        <div class="alert-title">${esc(t.type)} - ${esc(t.ssid||'<HIDDEN>')} (${esc(t.bssid)})</div>
        <div class="sub">CH ${t.ch} | RSSI ${t.rssi} dBm | ${esc(t.detail)}</div>
      </div>`).join('');
    }

    const ab=document.getElementById('apsBody');
    const aps=(d.aps||[]).slice().sort((a,b)=>b.rssi-a.rssi);
    if(aps.length===0){
      ab.innerHTML='<tr><td colspan="7" class="empty">No APs observed yet.</td></tr>';
    }else{
      ab.innerHTML=aps.map(a=>`<tr>
        <td>${a.hidden?'<i>&lt;HIDDEN&gt;</i>':esc(a.ssid)}</td>
        <td class="mono">${esc(a.bssid)}</td>
        <td>${a.ch}</td>
        <td>${a.rssi} dBm</td>
        <td>${esc(a.sec)}</td>
        <td class="st-${esc(a.status)}">${esc(a.status)}</td>
        <td>${a.status!=='Trusted'?`<button class="sm" onclick="trustAp('${esc(a.bssid)}')">Trust AP</button>`:'-'}</td>
      </tr>`).join('');
    }

    const hb=document.getElementById('histBody');
    const hist=(d.history||[]).slice().reverse();
    if(hist.length===0){
      hb.innerHTML='<tr><td colspan="7" class="empty">No events recorded.</td></tr>';
    }else{
      hb.innerHTML=hist.map(h=>`<tr>
        <td>${h.time_s}s</td>
        <td class="st-Rogue">${esc(h.type)}</td>
        <td>${esc(h.ssid||'<HIDDEN>')}</td>
        <td class="mono">${esc(h.bssid)}</td>
        <td>${h.ch}</td>
        <td>${h.rssi} dBm</td>
        <td>${esc(h.detail)}</td>
      </tr>`).join('');
    }
  }catch(e){
    document.getElementById('sysBadge').textContent='OFFLINE';
  }
}
poll();
setInterval(poll,800);
</script>
</body>
</html>)rawliteral";
```

---

## 6. What You See on the I2C OLED

The small 0.96-inch OLED (`128x64` pixels) gives you instant feedback without needing to pull out your phone. When you first power on ESP#2, it briefly flashes `RogueAP Monitor Init` while setting up Wi-Fi and the serial link. After that, the screen refreshes roughly 4 to 5 times every second (every `220 ms`) using large `2x` text so you can read it easily from arm's length.

Depending on what is happening, the OLED automatically switches between **three screens**:

### 6.1 Screen 1: Learning Mode Screen (First 30 Seconds)

When ESP#2 turns on (or whenever you press the `BOOT` button or click Re-Learn on the web page), the OLED displays:

```text
SCAN BASE
LEFT: 24s
APs:   7
[##########......]
```

* **`SCAN BASE`**: Short for **"Scanning Baseline."** This tells you the detector is busy learning the normal Wi-Fi routers in your current room.
* **`LEFT: XXs`**: A countdown timer showing how many seconds are left in the 30-second learning scan (`30s` down to `0s`).
* **`APs: XX`**: The number of unique Wi-Fi routers (Access Points) saved into the trusted list so far (up to `64`; hidden networks without a visible name are skipped during baseline learning).
* **Bottom Progress Bar**: Fills steadily from left to right as the 30-second scan finishes.

### 6.2 Screen 2: Normal Monitoring Screen (When Airwaves Are Safe)

Once learning finishes and no attacks are detected, the OLED switches to the everyday monitoring screen:

```text
CLEAN          (o)
------------------
AP: 9 T: 7
CH:06 D:0
```

Here is what every label and symbol on this screen means:

* **`CLEAN`** (or **`UART LOST`**):
  * **`CLEAN`** means the airwaves look safe right now (no Evil Twin, no Deauth Flood, and no suspiciously close unknown hotspot).
  * **`UART LOST`** replaces `CLEAN` if ESP#2 has not heard a valid message from ESP#1 for `3.5 seconds` (for example, if a wire between `GPIO 16` and `GPIO 17` came loose or ESP#1 is unpowered).
* **Blinking Dot `(o)` (top-right corner)**: Flashes on and off every `0.5 seconds` while ESP#1 is connected. Think of it as a "live heartbeat" showing that the screen is alive and receiving fresh scan data.
* **`AP`** (for example, `AP: 9`): Stands for **Access Points (Visible Routers)**. It counts how many Wi-Fi routers ESP#1 heard nearby within the last 8 seconds.
* **`T`** (for example, `T: 7`): Stands for **Trusted**. It counts how many of those currently visible routers (`AP`) match your trusted baseline list (or were manually approved with the `Trust AP` button). For example, `AP: 9 T: 7` means 9 routers are currently in range: 7 are trusted routers from your room, and 2 are ordinary neighbor routers far enough away not to trigger an alert.
* **`CH`** (for example, `CH:06`): Stands for **Wi-Fi Channel** (`01` to `13`). It shows which 2.4 GHz channel **ESP#1** reported in its latest heartbeat as it sweeps through all 13 channels.
* **`D`** (for example, `D:0`): Stands for **Deauth Rate (Disconnect Packets per Second)**. It shows how many forced-disconnect packets were spotted in the last 1 second. Normally this stays at `0` (or occasionally `1` or `2` during normal device disconnects); if it jumps above `10`, the screen immediately switches to the Threat Alert screen.

### 6.3 Screen 3: Threat Alert Screen (When an Attack Happens)

As soon as an attack or rogue hotspot is spotted, the OLED switches to a high-contrast alert screen (if multiple threats happen together, it automatically shows the one with the strongest signal):

```text
[  EVIL TWIN!   ]
CampusWiFi
C06  -42dBm
[############....]
```

* **Top White Highlight Banner** (dark letters on a bright white bar so you notice it right away):
  * **`EVIL TWIN!`**: A copycat hotspot is pretending to be one of your trusted Wi-Fi names (using an unrecognized MAC address, weaker/open password security, or a sudden channel change).
  * **`DEAUTH FLD`**: Short for **"Deauth Flood"** (shortened to fit neatly on the screen). More than 10 disconnect packets per second are flooding the air.
  * **`CLOSE AP!`**: Short for **"Close Unknown AP."** An unfamiliar Wi-Fi hotspot with a very strong signal (`stronger than -50 dBm`) appeared close by.
* **Second Line (Flips Every 2.5 Seconds Between Name & MAC)**: Because the small OLED cannot fit both a full Wi-Fi name and a MAC address at once in large letters, this line alternates every `2.5 seconds` between:
  * **Wi-Fi Name (SSID)**: The first 10 characters of the network name (`<HIDDEN>` if hidden, or `802.11 MGM` during a deauth flood), and
  * **`..XX:XX:XX`**: The **last 3 pairs of hex digits (last 8 characters) of the device's MAC address (`BSSID`)**, with `..` in front to show the beginning was trimmed so you can identify the exact rogue hardware.
* **`CXX -YYdBm` (Third Line, for example `C06 -42dBm`)**:
  * **`C`** + channel number (e.g., `C06`): Short for **Channel** (`01` to `13`), telling you which Wi-Fi channel the threat is using.
  * **`-YYdBm`** (e.g., `-42dBm`): Live **signal strength (RSSI)** measured in `dBm`. Remember that because `dBm` values are negative, **numbers closer to `0` mean a stronger signal and a physically closer device** (`-80 dBm` is weak/far away, `-60 dBm` is medium range, and `-40 dBm` or `-35 dBm` means the transmitter is right next to you).
* **Bottom Signal Tracker Bar**: A live "warmer/colder" meter spanning `-90 dBm` (empty bar, far away) to `-30 dBm` (full bar, right beside you). Walking around while watching this bar fill up (alongside the faster-blinking LED) helps you pinpoint where a hidden hotspot is located.

### 6.4 Quick Cheat-Sheet of OLED Labels

| Label on Screen | What It Means |
| :--- | :--- |
| `SCAN BASE` | Scanning Baseline (first 30 seconds memorizing normal routers) |
| `LEFT: XXs` | Seconds remaining before learning mode finishes |
| `APs: XX` | Total trusted routers saved to the baseline list so far |
| `CLEAN` | Monitoring normally; no active threats right now |
| `UART LOST` | No data from ESP#1 for 3.5s (check the `GPIO 16`/`17` wires or ESP#1 power) |
| Blinking dot `(o)` | Live heartbeat confirming ESP#1 is sending updates and screen is updating |
| `AP` | Visible Access Points (total Wi-Fi routers heard in the last 8 seconds) |
| `T` | Trusted routers among the visible `AP` count |
| `CH` / `C` | Current 2.4 GHz Wi-Fi channel (`01` to `13`) |
| `D` | Deauth rate (disconnect packets seen in the last 1 second) |
| `EVIL TWIN!` | Alert: fake router copying a trusted Wi-Fi name, dropping security, or jumping channels |
| `DEAUTH FLD` | Alert: Deauth Flood (more than 10 disconnect packets/second) |
| `CLOSE AP!` | Alert: unfamiliar Wi-Fi hotspot transmitting very close by (`> -50 dBm`) |
| `..XX:XX:XX` | Last 8 characters of the suspicious router's MAC address (`BSSID`) |
| `-YYdBm` | Signal strength (closer to `0` means stronger and physically closer) |

---

## 7. Web Interface Description

**ESP#2 (Micro-USB)** creates its own Wi-Fi network and serves a complete dark-themed web dashboard stored right inside its flash memory. Because everything (HTML, CSS, and JavaScript) lives directly on the ESP32, the web interface loads quickly with zero internet connection needed.

### 7.1 How to Connect

* **Wi-Fi Name (SSID)**: `RogueAP-Monitor`
* **Wi-Fi Password**: `monitor1234`
* **Wi-Fi Channel**: Channel `6`
* **Dashboard Address**: `http://192.168.4.1/`

Connect your phone, tablet, or laptop to `RogueAP-Monitor`, open any web browser, and visit `http://192.168.4.1/`. The page automatically asks ESP#2 for fresh updates every **`0.8 seconds`** (`800 ms`) and safely escapes special characters in network names so weird router names cannot break the page layout.

### 7.2 What You See on the Web Dashboard

1. **Top Header & Control Button**:
   * **Status Badge**: Shows `LEARNING` (yellow) during the 30-second startup scan, `CLEAN` (green) when everything looks normal, pulsing `THREAT` (red) when an attack or rogue AP is active, or `OFFLINE` if your browser loses connection to ESP#2.
   * **Quick Health Line**: Displays how long ESP#2 has been running (`Uptime`), remaining memory (`Free Heap` in KB), and how many valid vs. broken messages arrived from ESP#1 (`RX` and `Err`).
   * **`Re-Learn Baseline (30s)` Button**: Clears the old trusted list and starts a brand-new 30-second room scan (handy whenever you carry the detector into a new room or classroom).

2. **Four Summary Cards**:
   * **Baseline**: Shows how many trusted Wi-Fi routers were learned (up to 64) and either the countdown timer (`Scanning: Xs left`) or `Monitoring active`.
   * **Visible APs**: Shows how many Wi-Fi routers are currently nearby (seen within the last 8 seconds) and how many of them match your trusted list.
   * **Deauth Rate**: Shows live disconnect packets per second (`/s`) plus the total number seen since power-on.
   * **UART Link**: Shows `OK` when ESP#1 is actively sending updates, or `LINK LOST` if nothing arrives for 3.5 seconds, along with the channel ESP#1 is scanning right now (`Sniffer CH <n>`).

3. **Active Threat Alerts Box**:
   * Displays bright red alert cards whenever `EVIL TWIN!`, `DEAUTH FLOOD!`, or `CLOSE UNKNOWN!` is triggered.
   * Each alert lists the threat type, Wi-Fi name (or `<HIDDEN>`), MAC address (`BSSID`), channel, signal strength (`RSSI` in dBm), and plain reason (for example, `"Unrecognized BSSID for trusted SSID"`, `"Encryption downgraded"`, `"Unexpected channel jump"`, `"Flood detected: X frames/sec"`, or `"Strong OPEN unknown AP"`).
   * If a rogue AP shuts off, its alert automatically clears after `4 seconds` (and `5 seconds` for a deauth flood), though a record stays in the log below.

4. **Detected Access Points Table**:
   * Lists every nearby router sorted from **strongest signal at the top to weakest at the bottom**, making close devices easy to spot right away.
   * Shows `SSID`, `BSSID` (MAC address), `CH` (Channel), `RSSI` (signal strength), `Security` (`OPEN`, `WEP`, `WPA`, `WPA2`, `WPA3`), color-coded `Status` (`Trusted` green, `Unknown` yellow, `Rogue` red), and an `Action` column.
   * **`Trust AP` Button**: If a legitimate router or classmate's hotspot gets marked `Unknown` or `Rogue` after the initial 30-second scan, clicking **Trust AP** immediately adds it to the trusted list and clears its alert.

5. **Threat History Log Table**:
   * Saves the **20 most recent threat events** (newest at the top) with timestamps, threat types, names, MAC addresses, channels, signal strengths, and details so you can still review what happened even if an attacker turns off their device.

### 7.3 Simple Overview of Behind-the-Scenes Web Requests

| Request | What It Does |
| :--- | :--- |
| `GET /` | Loads the main `RogueAP Monitor` web page in your browser |
| `GET /api/status` | Sends live JSON data (system status, active threats, visible APs, and threat history) every 0.8s |
| `POST /api/relearn` | Triggered by **Re-Learn Baseline (30s)** to reset ESP#1 stats and start a new 30s scan |
| `POST /api/trust` | Triggered by **Trust AP** (`bssid` parameter) to mark a specific router as trusted |

---

## 8. Conclusion

**RogueAP Monitor** is a practical, beginner-friendly yet genuinely capable Wi-Fi security project built with affordable off-the-shelf hardware. By splitting the work across **ESP#1 (USB Type-C)** for nonstop 13-channel scanning and **ESP#2 (Micro-USB)** for threat analysis, OLED display output, proximity LED blinking, and hosting the `RogueAP-Monitor` web dashboard, the project avoids the wireless drops and missed packets that happen when trying to squeeze everything onto a single ESP32.

Adding the **`10 uF` capacitor** across ESP#2 `3V3` and `GND` and the **`47 nF` capacitor** across the OLED `VCC` and `GND` keeps power stable and screen communication clean even during busy Wi-Fi activity. Together, the OLED screen, faster-blinking proximity LED, and offline browser dashboard make it easy for any student to understand, demonstrate, and expand. Possible next steps for extending this project include saving the trusted Wi-Fi list in permanent flash memory so it survives power loss, adding a small buzzer for sound alerts, or logging captured alerts to a microSD card.
