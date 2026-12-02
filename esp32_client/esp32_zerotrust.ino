/*
  ESP32 Zero Trust IoT İstemcisi  (mTLS + AES-256-GCM + AAD + Replay koruması)
  Yüksek Lisans Tezi - IoT Zero Trust Haberleşme Sistemi

  Protokol (server.py ile birebir uyumlu):
    TLS    : mTLS. İstemci sertifikası CN'i == DEVICE_ID olmalı.
    Paket  : {"iv":"<24 hex>","ciphertext":"<hex( şifreli veri || 16 bayt GCM tag )>"}\n
    AAD    : DEVICE_ID (UTF-8). Sunucu AAD olarak sertifika CN'ini kullanır.
    Payload: {"device_id","timestamp"(epoch sn, ondalıklı),"nonce"(16 hex),"data":{...}}
    Yanıt  : sunucu aynı biçimde (aynı AAD) şifreli yanıt döner; bu kod çözer ve doğrular.

  Gereksinimler:
    - Arduino-ESP32 çekirdeği 2.0.x veya 3.x
    - secrets.h  (gen_secrets.sh ile üretin; GİT'E EKLEMEYİN)
    - NTP erişimi (geçerli zaman olmadan ne sertifika doğrulaması ne replay penceresi çalışır)

  Güvenlik notları:
    - Özel anahtar şu an flash'ta düz metin. Üretimde: Flash Encryption + Secure Boot v2
      (ve mümkünse ATECC608A veya Digital Signature çevre birimi: ESP32-S2/S3/C3).
    - IV ve nonce esp_fill_random() ile üretilir (WiFi açıkken donanım TRNG).
    - SERVER_HOST bir DNS adı olmalı ve sunucu sertifikasının DNS SAN'ında bulunmalı
      (generate_certs.sh'de GATEWAY_HOST=...). mbedTLS 2.x IP SAN eşleştirmesine güvenilmemeli.
*/

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <time.h>
#include <sys/time.h>
#include <esp_system.h>
#include "mbedtls/gcm.h"
#include "secrets.h"   // WIFI_SSID, WIFI_PASSWORD, SERVER_HOST, AES_KEY_HEX, ROOT_CA_PEM, CLIENT_CERT_PEM, CLIENT_KEY_PEM

// ---------------- Yapılandırma ----------------
static const char*    DEVICE_ID        = "esp32_sensor_01";   // sertifika CN'i ile AYNI olmalı
static const uint16_t SERVER_PORT      = 8443;
static const uint32_t SEND_INTERVAL_MS = 10000;
static const uint32_t RETRY_DELAY_MS   = 5000;
static const time_t   MIN_VALID_EPOCH  = 1735689600;          // 2025-01-01: altı = saat senkron değil
static const size_t   RESP_MAX         = 384;                 // kabul edilen en büyük yanıt (düz metin)
static const char*    DEMO_KEY_HEX     = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static WiFiClientSecure tls;
static uint8_t aesKey[32];

// ---------------- Yardımcılar: hex ----------------
static String bytesToHex(const uint8_t* d, size_t n) {
  static const char* H = "0123456789abcdef";
  String s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; i++) {
    s += H[d[i] >> 4];
    s += H[d[i] & 0x0F];
  }
  return s;
}

static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool hexToBytes(const String& hex, uint8_t* out, size_t maxLen, size_t& outLen) {
  size_t n = hex.length();
  if ((n % 2) != 0 || (n / 2) > maxLen) return false;
  for (size_t i = 0; i < n / 2; i++) {
    int h = hexNibble(hex[2 * i]);
    int l = hexNibble(hex[2 * i + 1]);
    if (h < 0 || l < 0) return false;
    out[i] = (uint8_t)((h << 4) | l);
  }
  outLen = n / 2;
  return true;
}

// Sunucu yanıtı Python json.dumps ile gelir ("key": "value", iki nokta sonrası boşluk olabilir).
static bool extractJsonString(const String& json, const char* key, String& out) {
  String pat = String("\"") + key + "\"";
  int k = json.indexOf(pat);
  if (k < 0) return false;
  int colon = json.indexOf(':', k + pat.length());
  if (colon < 0) return false;
  int q1 = json.indexOf('"', colon + 1);
  if (q1 < 0) return false;
  int q2 = json.indexOf('"', q1 + 1);
  if (q2 < 0) return false;
  out = json.substring(q1 + 1, q2);
  return true;
}

// ---------------- AES-256-GCM (mbedTLS) ----------------
static bool gcmEncrypt(const uint8_t* iv, const uint8_t* aad, size_t aadLen,
                       const uint8_t* in, size_t len, uint8_t* out, uint8_t* tag16) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, aesKey, 256);
  if (rc == 0) {
    rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, len, iv, 12, aad, aadLen,
                                   in, out, 16, tag16);
  }
  mbedtls_gcm_free(&ctx);
  return rc == 0;
}

// Etiket (tag) doğrulanmazsa false döner; çıktı o durumda kullanılmamalı.
static bool gcmDecrypt(const uint8_t* iv, const uint8_t* aad, size_t aadLen,
                       const uint8_t* in, size_t len, const uint8_t* tag16, uint8_t* out) {
  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);
  int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, aesKey, 256);
  if (rc == 0) {
    rc = mbedtls_gcm_auth_decrypt(&ctx, len, iv, 12, aad, aadLen, tag16, 16, in, out);
  }
  mbedtls_gcm_free(&ctx);
  return rc == 0;
}

// ---------------- Ağ / zaman ----------------
static bool connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return true;
  Serial.print("[WiFi] Bağlanılıyor: ");
  Serial.println(WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[WiFi] Bağlantı başarısız.");
    return false;
  }
  Serial.println("[WiFi] IP: " + WiFi.localIP().toString());
  return true;
}

static bool syncTime() {
  Serial.println("[NTP] Zaman senkronize ediliyor...");
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  uint32_t t0 = millis();
  while (time(nullptr) < MIN_VALID_EPOCH && millis() - t0 < 30000) {
    delay(250);
  }
  bool ok = time(nullptr) >= MIN_VALID_EPOCH;
  Serial.println(ok ? "[NTP] Zaman geçerli." : "[NTP] Zaman alınamadı!");
  return ok;
}

static String readLine(WiFiClientSecure& c, uint32_t timeoutMs) {
  String line;
  uint32_t t0 = millis();
  while (millis() - t0 < timeoutMs) {
    while (c.available()) {
      char ch = (char)c.read();
      if (ch == '\n') return line;
      line += ch;
      if (line.length() > 2 * RESP_MAX + 128) return String();   // aşırı büyük yanıt: at
    }
    if (!c.connected() && !c.available()) break;                 // sunucu kapattı (satır sonu olmadan)
    delay(10);
  }
  return line;
}

// ---------------- Bir ölçümü gönder ----------------
static bool sendReading() {
  // 1) Payload: taze zaman damgası + rastgele nonce
  uint8_t nonceRaw[8];
  esp_fill_random(nonceRaw, sizeof(nonceRaw));
  String nonceHex = bytesToHex(nonceRaw, sizeof(nonceRaw));

  struct timeval tv;
  gettimeofday(&tv, nullptr);
  float temperature = 22.5f + (float)(esp_random() % 50) / 10.0f;    // simüle sensör
  float humidity    = 50.0f + (float)(esp_random() % 200) / 10.0f;

  char payload[256];
  int plen = snprintf(payload, sizeof(payload),
      "{\"device_id\":\"%s\",\"timestamp\":%lld.%03ld,\"nonce\":\"%s\","
      "\"data\":{\"temperature\":%.1f,\"humidity\":%.1f}}",
      DEVICE_ID, (long long)tv.tv_sec, (long)(tv.tv_usec / 1000),
      nonceHex.c_str(), temperature, humidity);
  if (plen <= 0 || plen >= (int)sizeof(payload)) {
    Serial.println("[-] Payload tamponu yetersiz.");
    return false;
  }
  Serial.println("[DATA] Düz metin payload: " + String(payload));

  // 2) AES-256-GCM (AAD = DEVICE_ID)
  uint8_t iv[12];
  esp_fill_random(iv, sizeof(iv));
  uint8_t ct[sizeof(payload)];
  uint8_t tag[16];
  const uint8_t* aad = (const uint8_t*)DEVICE_ID;
  size_t aadLen = strlen(DEVICE_ID);
  if (!gcmEncrypt(iv, aad, aadLen, (const uint8_t*)payload, (size_t)plen, ct, tag)) {
    Serial.println("[-] AES-GCM şifreleme hatası.");
    return false;
  }

  String packet = "{\"iv\":\"";
  packet += bytesToHex(iv, sizeof(iv));
  packet += "\",\"ciphertext\":\"";
  packet += bytesToHex(ct, (size_t)plen);
  packet += bytesToHex(tag, sizeof(tag));
  packet += "\"}\n";

  // 3) mTLS bağlantısı
  Serial.println("[*] mTLS bağlantısı kuruluyor: " + String(SERVER_HOST));
  if (!tls.connect(SERVER_HOST, SERVER_PORT)) {
    char err[100];
    tls.lastError(err, sizeof(err));
    Serial.println("[-] mTLS bağlantısı başarısız: " + String(err));
    return false;
  }
  Serial.println("[+] mTLS el sıkışması başarılı.");
  tls.print(packet);

  // 4) Yanıtı oku, çöz, doğrula
  String line = readLine(tls, 5000);
  tls.stop();
  if (line.length() == 0) {
    Serial.println("[-] Gateway yanıt vermedi.");
    return false;
  }

  String ivHex, ctHex;
  if (!extractJsonString(line, "iv", ivHex) || !extractJsonString(line, "ciphertext", ctHex)) {
    // Sunucu şifrelemeden önce hata verirse düz JSON döner (ör. Malformed payload).
    Serial.println("[GATEWAY HATA (düz)] " + line);
    return false;
  }

  uint8_t rIv[12];
  uint8_t rBuf[RESP_MAX + 16];
  size_t ivLen = 0, total = 0;
  if (!hexToBytes(ivHex, rIv, sizeof(rIv), ivLen) || ivLen != 12 ||
      !hexToBytes(ctHex, rBuf, sizeof(rBuf), total) || total < 16) {
    Serial.println("[-] Yanıt biçimi geçersiz.");
    return false;
  }
  size_t msgLen = total - 16;
  uint8_t plain[RESP_MAX + 1];
  if (!gcmDecrypt(rIv, aad, aadLen, rBuf, msgLen, rBuf + msgLen, plain)) {
    Serial.println("[-] Yanıt doğrulanamadı (GCM etiketi/AAD hatalı)! Yanıt GÜVENİLMEZ.");
    return false;
  }
  plain[msgLen] = '\0';
  Serial.println("[GATEWAY YANITI (çözüldü)] " + String((const char*)plain));

  return strstr((const char*)plain, "\"success\"") != nullptr;
}

// ---------------- Arduino ----------------
void setup() {
  Serial.begin(115200);
  delay(1000);
  Serial.println("\n[ESP32] Zero Trust IoT düğümü başlatılıyor: " + String(DEVICE_ID));

  size_t keyLen = 0;
  if (!hexToBytes(String(AES_KEY_HEX), aesKey, sizeof(aesKey), keyLen) || keyLen != 32) {
    Serial.println("[FATAL] AES_KEY_HEX tam 64 hex karakter (32 bayt) olmalı.");
    while (true) delay(1000);
  }
  if (strcmp(AES_KEY_HEX, DEMO_KEY_HEX) == 0) {
    Serial.println("[UYARI] DEMO anahtarı kullanılıyor! Üretimde cihaz başına rastgele anahtar kullanın.");
  }

  tls.setCACert(ROOT_CA_PEM);
  tls.setCertificate(CLIENT_CERT_PEM);
  tls.setPrivateKey(CLIENT_KEY_PEM);
  tls.setTimeout(10);              // saniye
  tls.setHandshakeTimeout(15);     // saniye
}

void loop() {
  if (!connectWiFi()) { delay(RETRY_DELAY_MS); return; }
  if (time(nullptr) < MIN_VALID_EPOCH && !syncTime()) { delay(RETRY_DELAY_MS); return; }

  bool ok = sendReading();
  Serial.println(ok ? "[+] Gateway doğruladı.\n" : "[FAIL] Gönderim/doğrulama başarısız.\n");
  delay(ok ? SEND_INTERVAL_MS : RETRY_DELAY_MS);
}
