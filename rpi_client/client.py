#!/usr/bin/env python3
import socket
import ssl
import time
import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = "127.0.0.1"
PORT = 8443
SHARED_AES_KEY = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

def main():
    print(f"[*] Initializing Zero Trust Client (Raspberry Pi simulator)...")
    
    ca_file = "certs/ca.crt"
    cert_file = "certs/client.crt"
    key_file = "certs/client.key"

    if not all(os.path.exists(f) for f in [ca_file, cert_file, key_file]):
        print("[-] Error: Certificates not found! Run './generate_certs.sh' first.")
        return

    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.load_verify_locations(cafile=ca_file)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    context.check_hostname = False

    print(f"[*] Connecting to Zero Trust Gateway at {HOST}:{PORT} via mTLS...")

    try:
        with socket.create_connection((HOST, PORT)) as sock:
            with context.wrap_socket(sock, server_hostname="localhost") as ssock:
                print("[+] mTLS Handshake successful! Connection secured.")

                device_id = "rpi-sensor-node-02"
                payload = {
                    "device_id": device_id,
                    "timestamp": time.time(),
                    "nonce": os.urandom(8).hex(),
                    "data": {
                        "temperature": 24.8,
                        "humidity": 48.5,
                        "pressure": 1013.25
                    }
                }

                print(f"[DATA] Original Payload: {json.dumps(payload, indent=2)}")

                aesgcm = AESGCM(SHARED_AES_KEY)
                iv = os.urandom(12)
                plaintext = json.dumps(payload).encode('utf-8')
                associated_data = device_id.encode('utf-8')
                ciphertext = aesgcm.encrypt(iv, plaintext, associated_data)

                packet = {
                    "iv": iv.hex(),
                    "ciphertext": ciphertext.hex()
                }

                ssock.sendall(json.dumps(packet).encode('utf-8'))

                response_data = ssock.recv(4096)
                if response_data:
                    resp_packet = json.loads(response_data.decode('utf-8'))
                    resp_iv = bytes.fromhex(resp_packet["iv"])
                    resp_ciphertext = bytes.fromhex(resp_packet["ciphertext"])
                    
                    decrypted_resp = aesgcm.decrypt(resp_iv, resp_ciphertext, associated_data)
                    print(f"[+] Gateway Response (Decrypted): {json.loads(decrypted_resp.decode('utf-8'))}")

    except Exception as e:
        print(f"[-] Connection failed: {e}")

if __name__ == "__main__":
    main()
