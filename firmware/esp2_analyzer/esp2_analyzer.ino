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
