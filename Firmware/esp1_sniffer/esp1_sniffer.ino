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
