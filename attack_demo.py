#!/usr/bin/env python3
"""
IoT Zero Trust Gateway - Canlı Saldırı & Savunma Demosu

Tehdit modeli (sunumda söylenecek):
  Faz 2 : Sertifikası olmayan harici saldırgan.
  Faz 3 : Geçerli istemci sertifikasına sahip, daha önce iletilmiş bir uygulama paketini
          (ör. TLS sonlandıran bir proxy/log/kayıt üzerinden elde edilmiş) tekrar oynatan saldırgan.
  Faz 4 : Çalınmış/ele geçirilmiş BİR cihaz sertifikasıyla BAŞKA bir cihazın kimliğine bürünmeye çalışan saldırgan.

Her faz sunucunun (AES-GCM ile şifreli) yanıtını ÇÖZER ve beklenen sonucu doğrular;
sunucu kapalıysa veya beklenmeyen bir şey olursa FAIL yazar (yanlış pozitif yok).
"""
import os
import socket
import ssl
import sys
import time
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = os.environ.get("GATEWAY_HOST", "127.0.0.1")
SERVER_NAME = os.environ.get("GATEWAY_NAME", "localhost")   # sunucu sertifikasının SAN'ında olmalı
PORT_UNSECURE = 8080
PORT_ZEROTRUST = 8443
_DEMO_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
SHARED_AES_KEY = bytes.fromhex(os.environ.get("IOT_AES_KEY_HEX", _DEMO_KEY))

RPI_ID = "rpi-sensor-node-02"
ESP_ID = "esp32_sensor_01"
results = []   # (faz adı, True/False)

def print_banner(title):
    print("\n" + "=" * 70)
    print(f"  DEMO PHASE: {title}")
    print("=" * 70)

def record(name, ok, detail=""):
    results.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -> {detail}" if detail else ""))

def tls_context(cert=None, key=None):
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.load_verify_locations(cafile="certs/ca.crt")
    if cert:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx            # check_hostname=True (varsayılan): SAN doğrulaması açık

def encrypt_packet(payload, aad_str):
    iv = os.urandom(12)
    ct = AESGCM(SHARED_AES_KEY).encrypt(iv, json.dumps(payload).encode(), aad_str.encode())
    return json.dumps({"iv": iv.hex(), "ciphertext": ct.hex()}).encode()

def decode_response(raw, aad_str):
    """Sunucu yanıtı: şifreli paket (AAD=CN) veya düz JSON hata. Çözülmüş dict döner."""
    j = json.loads(raw.decode())
    if "iv" in j and "ciphertext" in j:
        plain = AESGCM(SHARED_AES_KEY).decrypt(bytes.fromhex(j["iv"]), bytes.fromhex(j["ciphertext"]), aad_str.encode())
        return json.loads(plain)
    return j

def send_packet(ctx, packet_bytes, aad_str):
    with socket.create_connection((HOST, PORT_ZEROTRUST), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname=SERVER_NAME) as conn:
            conn.sendall(packet_bytes)
            return decode_response(conn.recv(8192), aad_str)

def make_payload(device_id, nonce=None):
    return {"device_id": device_id, "timestamp": time.time(),
            "nonce": nonce or os.urandom(8).hex(), "data": {"temperature": 23.5, "humidity": 50.0}}

# ---------------------------------------------------------------- Faz 1
def demo_phase_1_unprotected_injection():
    print_banner("1. Port 8080 - Unprotected Plaintext Injection (MITM Risk)")
    try:
        with socket.create_connection((HOST, PORT_UNSECURE), timeout=10) as s:
            msg = "FAKE_SENSOR_DATA: temperature=999.9, status=compromised_by_attacker\n"
            print(f"[MALICIOUS PAYLOAD] Sending plaintext: {msg.strip()}")
            s.sendall(msg.encode())
            resp = s.recv(1024).decode().strip()
            print(f"[SERVER RESPONSE] {resp}")
        record("Faz 1: korumasız port sahte veriyi kabul etti (zafiyet gösterildi)", "accepted" in resp)
    except Exception as e:
        record("Faz 1", False, f"sunucuya ulaşılamadı: {e!r}")

# ---------------------------------------------------------------- Faz 2
def demo_phase_2_mtls_bypass_attempt():
    print_banner("2. Port 8443 - Sertifikasız Bağlantı Denemesi (mTLS Bypass)")
    ctx = tls_context()      # İstemci sertifikası YOK
    try:
        with socket.create_connection((HOST, PORT_ZEROTRUST), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=SERVER_NAME) as conn:
                conn.sendall(b"unauthorized_probe")
                data = conn.recv(1024)       # TLS1.3'te ret alert'i burada görünür
                record("Faz 2: sertifikasız istemci engellenmeli", False, f"veri alındı: {data!r}")
    except ssl.SSLError as e:
        record("Faz 2: sunucu sertifikasız istemciyi TLS katmanında reddetti", True, f"{e.reason or e}")
    except (ConnectionResetError, BrokenPipeError) as e:
        record("Faz 2: sunucu sertifikasız istemciyi TLS katmanında reddetti", True, repr(e))
    except OSError as e:     # ConnectionRefused / timeout => test GEÇERSİZ, 'başarı' sayılmaz
        record("Faz 2", False, f"sunucuya ulaşılamadı, test geçersiz: {e!r}")

# ---------------------------------------------------------------- Faz 3
def demo_phase_3_replay_attack():
    print_banner("3. Port 8443 - Replay (aynı paketin tekrar gönderilmesi)")
    print("[*] Saldırgan: geçerli istemci kimliği + daha önce iletilmiş paketi elde etmiş.")
    ctx = tls_context("certs/rpi-sensor-node-02.crt", "certs/rpi-sensor-node-02.key")
    try:
        packet = encrypt_packet(make_payload(RPI_ID), RPI_ID)    # nonce her çalıştırmada rastgele
        print("[*] 1) Meşru paket gönderiliyor...")
        r1 = send_packet(ctx, packet, RPI_ID)
        print(f"    Sunucu (çözülmüş): {r1}")
        record("Faz 3a: ilk paket kabul edildi", r1.get("status") == "success")

        time.sleep(0.5)
        print("[*] 2) AYNI paket baytları yeni TLS oturumunda tekrar gönderiliyor (replay)...")
        r2 = send_packet(ctx, packet, RPI_ID)
        print(f"    Sunucu (çözülmüş): {r2}")
        record("Faz 3b: replay reddedildi (nonce reuse)",
               r2.get("status") == "rejected" and "Nonce" in r2.get("reason", ""))
    except Exception as e:
        record("Faz 3", False, f"{e!r}")

def demo_phase_3c_stale_timestamp():
    print("\n[*] 3c) Eski zaman damgalı (60 sn) paket (anahtarı bilen saldırgan)...")
    ctx = tls_context("certs/rpi-sensor-node-02.crt", "certs/rpi-sensor-node-02.key")
    try:
        p = make_payload(RPI_ID)
        p["timestamp"] = time.time() - 60.0
        r = send_packet(ctx, encrypt_packet(p, RPI_ID), RPI_ID)
        print(f"    Sunucu (çözülmüş): {r}")
        record("Faz 3c: bayat zaman damgası reddedildi",
               r.get("status") == "rejected" and "Timestamp" in r.get("reason", ""))
    except Exception as e:
        record("Faz 3c", False, f"{e!r}")

# ---------------------------------------------------------------- Faz 4
def demo_phase_4_identity_spoofing():
    print_banner("4. Port 8443 - Kimlik Taklidi (CN != device_id)")
    print(f"[*] Saldırgan ESP32 sertifikasıyla bağlanıp payload'da '{RPI_ID}' kimliğini iddia ediyor...")
    ctx = tls_context("certs/esp32_sensor_01.crt", "certs/esp32_sensor_01.key")
    try:
        # AAD = kendi CN'i (sunucunun beklediği), payload'daki device_id = başkası
        r = send_packet(ctx, encrypt_packet(make_payload(RPI_ID), ESP_ID), ESP_ID)
        print(f"    Sunucu (çözülmüş): {r}")
        record("Faz 4: kimlik taklidi reddedildi (CN != device_id)",
               r.get("status") == "rejected" and "CN mismatch" in r.get("reason", ""))
    except Exception as e:
        record("Faz 4", False, f"{e!r}")

def main():
    print("\n" + "#" * 70)
    print("#  IOT ZERO TRUST GATEWAY - LIVE ATTACK & DEFENSE DEMONSTRATION  #")
    print("#" * 70)
    if "IOT_AES_KEY_HEX" not in os.environ:
        print("[UYARI] IOT_AES_KEY_HEX tanımlı değil, DEMO anahtarı kullanılıyor (üretimde yasak).")
    print("\n[INFO] server.py başka bir terminalde çalışıyor olmalı!")
    auto = "--auto" in sys.argv
    steps = [("Phase 1 (Unprotected Injection)", demo_phase_1_unprotected_injection),
             ("Phase 2 (mTLS Unauthorized Bypass)", demo_phase_2_mtls_bypass_attempt),
             ("Phase 3 (Replay / Nonce Reuse)", lambda: (demo_phase_3_replay_attack(), demo_phase_3c_stale_timestamp())),
             ("Phase 4 (Identity Spoofing)", demo_phase_4_identity_spoofing)]
    for name, fn in steps:
        if not auto:
            input(f"\nPress ENTER to start Live Demo {name}...")
        fn()

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 70)
    print(f"  SONUÇ: {passed}/{len(results)} kontrol başarılı")
    for n, ok in results:
        print(f"   [{'PASS' if ok else 'FAIL'}] {n}")
    print("=" * 70 + "\n")
    sys.exit(0 if passed == len(results) else 1)

if __name__ == "__main__":
    main()
