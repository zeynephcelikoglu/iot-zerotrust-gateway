#!/usr/bin/env python3
"""Zero Trust IoT istemcisi (Raspberry Pi / dizüstü).

Ortam değişkenleri:
  GATEWAY_HOST   Gateway IP/DNS adı          (varsayılan 127.0.0.1)
  GATEWAY_NAME   Sunucu sertifikası SAN adı  (varsayılan localhost; DNS adı kullanıyorsanız onu yazın)
  DEVICE_ID      Cihaz kimliği = sertifika CN (varsayılan rpi-sensor-node-02)
  IOT_AES_KEY_HEX  64 hex karakter AES-256 anahtarı (yoksa DEMO anahtarı + uyarı)
"""
import os
import socket
import ssl
import sys
import time
import json
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = os.environ.get("GATEWAY_HOST", "127.0.0.1")
SERVER_NAME = os.environ.get("GATEWAY_NAME", "localhost")
PORT = 8443
DEVICE_ID = os.environ.get("DEVICE_ID", "rpi-sensor-node-02")
_DEMO_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
SHARED_AES_KEY = bytes.fromhex(os.environ.get("IOT_AES_KEY_HEX", _DEMO_KEY))
CERTS = Path(__file__).resolve().parent.parent / "certs"

def main():
    print("[*] Initializing Zero Trust Client...")
    if "IOT_AES_KEY_HEX" not in os.environ:
        print("[UYARI] IOT_AES_KEY_HEX tanımlı değil, DEMO anahtarı kullanılıyor (üretimde yasak).")

    ca_file = CERTS / "ca.crt"
    cert_file = CERTS / f"{DEVICE_ID}.crt"
    key_file = CERTS / f"{DEVICE_ID}.key"
    if not all(p.exists() for p in (ca_file, cert_file, key_file)):
        print(f"[-] Error: {ca_file.name}/{cert_file.name}/{key_file.name} bulunamadı ({CERTS}).")
        sys.exit(1)

    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.load_verify_locations(cafile=str(ca_file))
    context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    # check_hostname VARSAYILAN (True): sunucu sertifikası SAN'ı SERVER_NAME ile eşleşmeli.

    print(f"[*] Connecting to Zero Trust Gateway at {HOST}:{PORT} (SNI/SAN: {SERVER_NAME}) via mTLS...")
    try:
        with socket.create_connection((HOST, PORT), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=SERVER_NAME) as ssock:
                print(f"[+] mTLS Handshake successful! {ssock.version()} / {ssock.cipher()[0]}")

                payload = {
                    "device_id": DEVICE_ID,
                    "timestamp": time.time(),
                    "nonce": os.urandom(8).hex(),
                    "data": {"temperature": 24.8, "humidity": 48.5, "pressure": 1013.25},
                }
                print(f"[DATA] Original Payload: {json.dumps(payload, indent=2)}")

                aesgcm = AESGCM(SHARED_AES_KEY)
                aad = DEVICE_ID.encode()              # sunucu AAD olarak sertifika CN'ini kullanır
                iv = os.urandom(12)
                ct = aesgcm.encrypt(iv, json.dumps(payload).encode(), aad)
                ssock.sendall(json.dumps({"iv": iv.hex(), "ciphertext": ct.hex()}).encode())

                raw = ssock.recv(8192)
                if not raw:
                    print("[-] Gateway boş yanıt döndü.")
                    sys.exit(1)
                resp = json.loads(raw.decode())
                if "iv" in resp:
                    plain = aesgcm.decrypt(bytes.fromhex(resp["iv"]), bytes.fromhex(resp["ciphertext"]), aad)
                    result = json.loads(plain)
                else:
                    result = resp                      # şifrelenmeden gelen hata (ör. Malformed payload)
                print(f"[+] Gateway Response (Decrypted): {result}")
                sys.exit(0 if result.get("status") == "success" else 2)
    except SystemExit:
        raise
    except Exception as e:
        print(f"[-] Connection failed: {e!r}")
        sys.exit(1)

if __name__ == "__main__":
    main()
