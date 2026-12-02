#!/usr/bin/env python3
import socket
import ssl
import threading
import time
import json
import os
import sys
import math
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- ANSI COLORS FOR TERMINAL LOGGING ---
RESET = "\033[0m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
BOLD = "\033[1m"
BRIGHT_RED = "\033[1;91m"
BRIGHT_GREEN = "\033[1;92m"

# --- CONFIGURATION ---
UNSECURED_PORT = 8080
ZEROTRUST_PORT = 8443
HOST = "0.0.0.0"

# Pre-shared 256-bit AES key for application-layer encryption (AES-256-GCM)
_DEMO_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
SHARED_AES_KEY = bytes.fromhex(os.environ.get("IOT_AES_KEY_HEX", _DEMO_KEY))
if len(SHARED_AES_KEY) != 32:
    sys.exit("IOT_AES_KEY_HEX 32 bayt (64 hex karakter) olmalı")

# Replay attack protection parameters with TTL cache
MAX_TIME_DRIFT_SECONDS = 30
seen_nonces = {}  # (device_id, nonce) -> timestamp
nonce_lock = threading.Lock()

MAX_ZT_CONNECTIONS = 20      # eşzamanlı Zero Trust bağlantı üst sınırı
HANDSHAKE_TIMEOUT = 5.0      # sn

def sanitize(text, limit=300):
    """Saldırgan kontrollü metindeki ANSI/kontrol karakterlerini kaçışlayarak logla."""
    return text.encode('unicode_escape').decode('ascii')[:limit]

def log(tag, message, color=CYAN):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"{BLUE}[{timestamp}]{RESET} {color}[{tag}]{RESET} {message}")

def get_cn_from_cert(peercert):
    if not peercert:
        return "Unknown"
    subject = peercert.get('subject', ())
    for rdn in subject:
        for attr, value in rdn:
            if attr == 'commonName':
                return value
    return "Unknown"

def clean_expired_nonces():
    current_time = time.time()
    with nonce_lock:
        expired = [k for k, ts in seen_nonces.items() if current_time - ts > (2 * MAX_TIME_DRIFT_SECONDS)]
        for k in expired:
            del seen_nonces[k]

# ==========================================
# 1. UNPROTECTED SERVER (PORT 8080)
# ==========================================
def handle_unsecured_client(client_socket, client_address):
    log("INSECURE-TCP", f"Incoming connection from {client_address[0]}:{client_address[1]} on port {UNSECURED_PORT}", YELLOW)
    try:
        client_socket.settimeout(10.0)
        data = client_socket.recv(4096)
        if data:
            try:
                decoded = data.decode('utf-8', errors='ignore')
            except Exception:
                decoded = str(data)
            
            print(f"\n{BRIGHT_RED}╔════════════════════════════════════════════════════════════════╗{RESET}")
            print(f"{BRIGHT_RED}║ UNPROTECTED TRAFFIC DETECTED (VULNERABLE TO MITM / SNIFFING) ║{RESET}")
            print(f"{BRIGHT_RED}╚════════════════════════════════════════════════════════════════╝{RESET}")
            log("PLAINTEXT-DATA", f"From {client_address[0]}: {sanitize(decoded.strip())}", RED)
            
            response = json.dumps({"status": "warning", "message": "Insecure connection accepted. Data was unencrypted."}).encode('utf-8')
            client_socket.sendall(response + b"\n")
    except Exception as e:
        log("INSECURE-ERROR", f"Error handling unsecured client {client_address}: {e}", RED)
    finally:
        client_socket.close()
        log("INSECURE-TCP", f"Connection closed for {client_address[0]}", YELLOW)

def make_listener(port, backlog=32):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, port))
    srv.listen(backlog)
    return srv

def run_unsecured_server(server):
    log("SERVER-INIT", f"Unsecured TCP Server listening on port {UNSECURED_PORT} (Port 8080)", YELLOW)
    with ThreadPoolExecutor(max_workers=10) as executor:
        while True:
            try:
                client_socket, client_address = server.accept()
                executor.submit(handle_unsecured_client, client_socket, client_address)
            except Exception as e:
                log("SERVER-ERROR", f"Unsecured server error: {e}", RED)
                time.sleep(0.1)

# ==========================================
# 2. ZERO TRUST SERVER (PORT 8443)
# ==========================================
def handle_zerotrust_client(ssl_socket, client_address):
    try:
        ssl_socket.do_handshake()   # handshake worker'da: accept döngüsü bloklanmaz
        peer_cert = ssl_socket.getpeercert()
        client_cn = get_cn_from_cert(peer_cert)
        log("ZeroTrust-mTLS", f"Secure mTLS Handshake Successful! Client CN: '{client_cn}' from {client_address[0]}:{client_address[1]}", GREEN)
        
        ssl_socket.settimeout(15.0)
        raw_data = ssl_socket.recv(8192)
        if not raw_data:
            return

        try:
            packet = json.loads(raw_data.decode('utf-8'))
            iv = bytes.fromhex(packet["iv"])
            ciphertext = bytes.fromhex(packet["ciphertext"])
        except Exception as err:
            log("ZeroTrust-ERROR", f"Malformed payload structure from {client_cn}: {err}", RED)
            ssl_socket.sendall(json.dumps({"status": "error", "message": "Malformed payload"}).encode('utf-8'))
            return

        # AAD bound to client CN
        associated_data = client_cn.encode('utf-8')

        # --- AES-256-GCM DECRYPTION WITH AAD ---
        try:
            aesgcm = AESGCM(SHARED_AES_KEY)
            decrypted_bytes = aesgcm.decrypt(iv, ciphertext, associated_data)
            payload = json.loads(decrypted_bytes.decode('utf-8'))
            log("AES-256-GCM", f"Payload successfully decrypted for device: {payload.get('device_id', 'unknown')}", GREEN)
        except Exception as crypto_err:
            print(f"\n{BRIGHT_RED}╔════════════════════════════════════════════════════════════════╗{RESET}")
            print(f"{BRIGHT_RED}║ ATTACK / DECRYPTION FAILURE (INVALID KEY OR TAMPERED AAD)   ║{RESET}")
            print(f"{BRIGHT_RED}╚════════════════════════════════════════════════════════════════╝{RESET}")
            log("SECURITY-ALERT", f"Decryption/AAD failed from {client_cn}: {crypto_err}", BRIGHT_RED)
            ssl_socket.sendall(json.dumps({"status": "error", "message": "Decryption failed or unauthorized AAD"}).encode('utf-8'))
            return

        # --- STRICT IDENTITY BINDING (Payload device_id == mTLS client_cn) ---
        claimed_device_id = payload.get("device_id")
        if not claimed_device_id or claimed_device_id != client_cn:
            print(f"\n{BRIGHT_RED}╔════════════════════════════════════════════════════════════════╗{RESET}")
            print(f"{BRIGHT_RED}║ ATTACK DETECTED: IDENTITY SPOOFING / CN MISMATCH            ║{RESET}")
            print(f"{BRIGHT_RED}╚════════════════════════════════════════════════════════════════╝{RESET}")
            log("SECURITY-ALERT", f"Identity mismatch! Cert CN '{client_cn}' does not match payload device_id '{claimed_device_id}'", BRIGHT_RED)
            ssl_socket.sendall(json.dumps({"status": "rejected", "reason": "Identity spoofing detected: CN mismatch"}).encode('utf-8'))
            return

        # --- MANDATORY NONCE & TIMESTAMP VALIDATION ---
        msg_timestamp = payload.get("timestamp")
        nonce = payload.get("nonce")

        if msg_timestamp is None or not isinstance(msg_timestamp, (int, float)) or not math.isfinite(msg_timestamp):
            log("REPLAY-ERROR", f"Missing or invalid timestamp from {client_cn}", BRIGHT_RED)
            ssl_socket.sendall(json.dumps({"status": "rejected", "reason": "Invalid or missing timestamp"}).encode('utf-8'))
            return

        if not nonce or not isinstance(nonce, str):
            log("REPLAY-ERROR", f"Missing or invalid nonce from {client_cn}", BRIGHT_RED)
            ssl_socket.sendall(json.dumps({"status": "rejected", "reason": "Mandatory nonce missing"}).encode('utf-8'))
            return

        current_time = time.time()
        time_diff = abs(current_time - msg_timestamp)
        clean_expired_nonces()

        nonce_key = (client_cn, nonce)
        with nonce_lock:
            if time_diff > MAX_TIME_DRIFT_SECONDS:
                print(f"\n{BRIGHT_RED}╔════════════════════════════════════════════════════════════════╗{RESET}")
                print(f"{BRIGHT_RED}║ ATTACK DETECTED: REPLAY ATTACK (TIMESTAMP OUT OF WINDOW)    ║{RESET}")
                print(f"{BRIGHT_RED}╚════════════════════════════════════════════════════════════════╝{RESET}")
                log("REPLAY-ATTACK", f"Stale message! Message time: {msg_timestamp}, Server time: {current_time}, Drift: {time_diff:.2f}s", BRIGHT_RED)
                response = {"status": "rejected", "reason": "Replay attack detected: Timestamp expired"}
            elif nonce_key in seen_nonces:
                print(f"\n{BRIGHT_RED}╔════════════════════════════════════════════════════════════════╗{RESET}")
                print(f"{BRIGHT_RED}║ ATTACK DETECTED: REPLAY ATTACK (NONCE REUSE / DUPLICATE)    ║{RESET}")
                print(f"{BRIGHT_RED}╚════════════════════════════════════════════════════════════════╝{RESET}")
                log("REPLAY-ATTACK", f"Duplicate nonce reuse detected: {nonce} for device {client_cn}", BRIGHT_RED)
                response = {"status": "rejected", "reason": "Replay attack detected: Nonce reuse"}
            else:
                seen_nonces[nonce_key] = current_time
                print(f"\n{BRIGHT_GREEN}╔════════════════════════════════════════════════════════════════╗{RESET}")
                print(f"{BRIGHT_GREEN}║ ZERO TRUST VERIFICATION SUCCESSFUL (AUTHENTICATED & FRESH)  ║{RESET}")
                print(f"{BRIGHT_GREEN}╚════════════════════════════════════════════════════════════════╝{RESET}")
                log("ZERO-TRUST", f"Device ID / CN: {client_cn}", GREEN)
                log("ZERO-TRUST", f"Sensor Data: {payload.get('data')}", GREEN)
                log("ZERO-TRUST", f"Timestamp Drift: {time_diff:.3f}s", GREEN)
                
                response = {
                    "status": "success", 
                    "message": "Zero Trust Gateway verified payload successfully.",
                    "server_timestamp": current_time
                }

        # Encrypt response back with AES-256-GCM and AAD
        resp_iv = os.urandom(12)
        resp_plaintext = json.dumps(response).encode('utf-8')
        resp_ciphertext = aesgcm.encrypt(resp_iv, resp_plaintext, associated_data)

        resp_packet = {
            "iv": resp_iv.hex(),
            "ciphertext": resp_ciphertext.hex()
        }
        ssl_socket.sendall(json.dumps(resp_packet).encode('utf-8') + b"\n")

    except ssl.SSLError as ssl_err:
        print(f"\n{BRIGHT_RED}╔════════════════════════════════════════════════════════════════╗{RESET}")
        print(f"{BRIGHT_RED}║ ATTACK / SSL ERROR (UNAUTHORIZED CERTIFICATE OR HANDSHAKE)  ║{RESET}")
        print(f"{BRIGHT_RED}╚════════════════════════════════════════════════════════════════╝{RESET}")
        log("SSL-ATTACK", f"mTLS handshake error from {client_address}: {ssl_err}", BRIGHT_RED)
    except Exception as e:
        log("ZeroTrust-ERROR", f"Error processing Zero Trust client {client_address}: {e}", RED)
    finally:
        try:
            ssl_socket.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        ssl_socket.close()
        log("ZeroTrust-mTLS", f"Secure connection closed for {client_address[0]}", GREEN)

def build_zerotrust_context():
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certfile="certs/server.crt", keyfile="certs/server.key")
    context.load_verify_locations(cafile="certs/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2   # ESP32 (mbedTLS 2.x) TLS1.2 konuşur
    return context

def _zt_worker(ssl_socket, client_address, slots):
    try:
        handle_zerotrust_client(ssl_socket, client_address)
    finally:
        slots.release()

def run_zerotrust_server(context, server):
    log("SERVER-INIT", f"Zero Trust mTLS + AES-GCM Server listening on port {ZEROTRUST_PORT} (Port 8443)", GREEN)
    slots = threading.BoundedSemaphore(MAX_ZT_CONNECTIONS)
    with ThreadPoolExecutor(max_workers=MAX_ZT_CONNECTIONS) as executor:
        while True:
            try:
                client_socket, client_address = server.accept()
            except Exception as e:
                log("SERVER-ERROR", f"Zero Trust accept error: {e}", RED)
                time.sleep(0.1)
                continue
            if not slots.acquire(blocking=False):      # kuyruk şişmesini engelle
                log("DOS-GUARD", f"Connection limit reached, dropping {client_address[0]}", YELLOW)
                client_socket.close()
                continue
            try:
                client_socket.settimeout(HANDSHAKE_TIMEOUT)
                ssl_socket = context.wrap_socket(client_socket, server_side=True,
                                                 do_handshake_on_connect=False)
                executor.submit(_zt_worker, ssl_socket, client_address, slots)
            except Exception as e:
                log("SERVER-ERROR", f"Error wrapping socket for {client_address}: {e}", RED)
                client_socket.close()
                slots.release()

def main():
    print(f"\n{BOLD}{MAGENTA}================================================================{RESET}")
    print(f"{BOLD}{MAGENTA}       IoT ZERO TRUST GATEWAY & SECURE COMMUNICATION SERVER      {RESET}")
    print(f"{BOLD}{MAGENTA}================================================================{RESET}")

    # Tüm kaynaklar (sertifika, anahtar, portlar) thread'lerden ÖNCE hazırlanır;
    # herhangi biri başarısız olursa süreç tamamen sonlanır (korumasız port tek başına kalmaz).
    if "IOT_AES_KEY_HEX" not in os.environ:
        log("WARNING", "IOT_AES_KEY_HEX tanımlı değil: DEMO anahtarı kullanılıyor (üretimde yasak).", YELLOW)
    try:
        context = build_zerotrust_context()
        zt_listener = make_listener(ZEROTRUST_PORT)
        un_listener = make_listener(UNSECURED_PORT)
    except FileNotFoundError as e:
        log("FATAL", f"Certificate/key file missing under certs/ ({e}). Run ./generate_certs.sh first.", BRIGHT_RED)
        sys.exit(1)
    except (ssl.SSLError, OSError) as e:
        log("FATAL", f"Startup failed: {e}", BRIGHT_RED)
        sys.exit(1)

    t1 = threading.Thread(target=run_unsecured_server, args=(un_listener,), daemon=True)
    t2 = threading.Thread(target=run_zerotrust_server, args=(context, zt_listener), daemon=True)
    t1.start()
    t2.start()

    try:
        while True:
            time.sleep(1)
            if not (t1.is_alive() and t2.is_alive()):   # watchdog
                log("FATAL", "A server thread died unexpectedly. Shutting down.", BRIGHT_RED)
                sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[*] Shutting down IoT Zero Trust Gateway...{RESET}")
        sys.exit(0)

if __name__ == "__main__":
    main()
