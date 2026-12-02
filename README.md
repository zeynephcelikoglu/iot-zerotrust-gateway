# IoT Zero Trust Gateway

A Zero Trust communication prototype for IoT devices (ESP32, Raspberry Pi) running on untrusted networks. It combines **mutual TLS (mTLS)**, **application-layer AES-256-GCM**, **identity binding**, and **replay protection**. An unprotected TCP port and a Zero Trust port run **on the same server**, so the security difference can be shown with a live attack demo.

---

## Scope & Status (Honest Summary)

| Component | Status |
|---|---|
| mTLS (per-device X.509 certificate, EKU separation, hostname verification) | Implemented and tested |
| Application-layer AES-256-GCM + AAD (AAD = certificate CN) | Implemented and tested |
| CN ↔ `device_id` identity binding | Implemented and tested |
| Replay protection (±30 s time window + `(CN, nonce)` TTL store) | Implemented and tested |
| Python client (Raspberry Pi / laptop) | Implemented and tested |
| ESP32 client (AES-GCM, NTP, mTLS) | Written; protocol compatibility verified against the server, **not yet tested on real hardware** |
| Hardware root of trust (ATECC608A / TPM / ESP32 Digital Signature) | **Not in this prototype** (Future Work) |
| Certificate revocation (CRL/OCSP), key rotation | **Not implemented** (Future Work) |
| `nac-system` / `blackhole_project` integration | **Not in code**; design proposal only (Future Work) |

> "Hardware" in this prototype means the ESP32 and Raspberry Pi edge devices. Storing private keys in a hardware security module is not implemented yet.

---

## System Architecture & Defense Pipeline

One gateway process exposes two ports. Port 8080 is the vulnerable baseline, port 8443 is the Zero Trust channel:

```
 [ESP32 / Raspberry Pi]
   device cert (CN = device_id)
   + shared AES-256 key
          |
          |  TCP 8080  plaintext, no identity ------------------+
          |                                                     |
          |  TCP 8443  mTLS (TLS 1.2 / 1.3)                     v
          v                                          [ Unprotected listener ]
   [ Gateway  (server.py) ]                          accepts anything (demo only)
          |
          |  1. mTLS handshake      CA-signed cert, clientAuth EKU, CertificateVerify
          |  2. AES-256-GCM + AAD   AAD = CN read from the TLS session, 16-byte tag
          |  3. Identity binding    payload.device_id == certificate CN
          |  4. Time window         |now - timestamp| <= 30 s
          |  5. Nonce / TTL store   (CN, nonce) unseen in the last 60 s
          v
   [ Encrypted response ]  new 12-byte IV, same AAD, sent back through the open mTLS tunnel


   [ Root CA (offline) ] ---- signs ----> server.crt (serverAuth) + <device>.crt (clientAuth)
```

**Port 8080 (unprotected):** Plaintext TCP with no authentication. Exists only for comparison and the attack demo. It must not exist in production.

**Port 8443 (Zero Trust):** Every request passes these checks in order:

1. **mTLS:** A client whose certificate is not signed by this CA, or lacks the `clientAuth` EKU, is rejected at the TLS layer (`TLSV13_ALERT_CERTIFICATE_REQUIRED`).
2. **AES-256-GCM + AAD:** The server uses the CN from the TLS certificate as AAD, so a packet cannot be decrypted under a different identity. A single flipped bit invalidates the 16-byte tag.
3. **Identity binding:** `payload.device_id == certificate CN`, otherwise `CN mismatch`.
4. **Replay protection:** The timestamp must be within ±30 s and the `(CN, nonce)` pair must not have been seen in the last 60 s. The store is TTL-based, so memory does not grow without bound.

### Packet Format

```json
{ "iv": "<24 hex chars = 12 bytes>", "ciphertext": "<hex( encrypted_payload || 16-byte GCM tag )>" }
```

Decrypted payload:

```json
{ "device_id": "rpi-sensor-node-02", "timestamp": 1796152372.17, "nonce": "<16 hex chars = 8 bytes>",
  "data": { "temperature": 24.8, "humidity": 48.5, "pressure": 1013.25 } }
```

The server answers in the same format (fresh IV, same AAD). The client verifies the response tag; a response that fails verification is untrusted.

---

## Security Goals → Mechanism → Evidence

| Goal | Mechanism | Demo / Test Evidence |
|---|---|---|
| Device authentication | Per-device X.509, CA-signed | Phase 2 |
| Server authentication | Server certificate + SAN/hostname check on the client | Connection with a wrong name is rejected |
| Role separation | EKU: server `serverAuth`, devices `clientAuth` | `openssl verify -purpose sslserver` fails on a client certificate |
| Confidentiality + integrity | TLS + AES-256-GCM (AEAD) | Wrong key → `Decryption failed` |
| Identity spoofing prevention | AAD = CN, `device_id == CN` | Phase 4 |
| Replay prevention | Time window + nonce TTL store | Phase 3a / 3b / 3c |
| Service continuity | Handshake in worker threads, connection cap, 5 s handshake timeout | 15 idle connections add ≈ 0 latency for a legitimate client |
| Log safety | Attacker-controlled text is escaped (no ANSI injection) | Tested |

---

## Deployment & Environment

**1. Clone & Setup:**
```bash
git clone <repo_url> && cd iot-zerotrust-gateway
pip install -r requirements.txt
```

**2. Generate Certificates (Root CA + server + two devices):**
```bash
bash generate_certs.sh

# Keep the Root CA private key offline, away from the gateway and devices:
mkdir -p ca-private && mv certs/ca.key ca-private/
```
Generated files:
- `certs/` → `ca.crt`, `server.crt/.key`, `rpi-sensor-node-02.crt/.key`, `esp32_sensor_01.crt/.key` (and `client.crt/.key`, a copy of the RPi pair kept for the legacy simple client)
- `ca-private/` → **Root CA private key** (never copy it to the gateway or any device)

The server certificate is valid for `localhost` and `127.0.0.1`. For an ESP32 on a LAN, add your gateway DNS name (e.g. `iot-gateway.lab`) under `[alt_names]` in `generate_certs.sh` before generating.

**3. Shared AES Key (same value on the server and every client):**
```bash
export IOT_AES_KEY_HEX=$(openssl rand -hex 32)
```
If `IOT_AES_KEY_HEX` is not set, a **public demo key** is used and a warning is printed. Never use it outside a presentation.

**4. Launch the Gateway:**
```bash
python3 server.py
```
The server exits **completely** if a certificate/key is missing or a port is already in use, so the unprotected port never stays up alone.

**5. Verification & Troubleshooting:**
```bash
# Both listeners should be up
ss -ltnp | grep -E ':(8080|8443)'      # macOS: lsof -iTCP -sTCP:LISTEN -P | grep -E '8080|8443'

# Inspect certificates
openssl x509 -in certs/server.crt -noout -subject -ext subjectAltName,extendedKeyUsage
openssl x509 -in certs/esp32_sensor_01.crt -noout -subject -enddate

# "Certificate/key file missing" on startup -> run: bash generate_certs.sh
# "Hostname mismatch" on the client        -> set GATEWAY_NAME to a SAN of server.crt
```

---

## Clients

### Raspberry Pi / Laptop (`rpi_client/client.py`)
```bash
python3 rpi_client/client.py
GATEWAY_HOST=192.168.1.100 GATEWAY_NAME=iot-gateway.lab python3 rpi_client/client.py
```

| Variable | Meaning | Default |
|---|---|---|
| `GATEWAY_HOST` | IP/DNS to connect to | `127.0.0.1` |
| `GATEWAY_NAME` | Server certificate SAN name to verify | `localhost` |
| `DEVICE_ID` | Device identity = certificate CN | `rpi-sensor-node-02` |
| `IOT_AES_KEY_HEX` | AES-256 key (64 hex chars) | demo key + warning |

The client exits with code `0` only when the gateway returns `status: success`. A Raspberry Pi has no RTC, so its clock must be NTP-synchronized; otherwise timestamp and certificate validity checks fail.

### ESP32 (`esp32_client/esp32_zerotrust.ino`)
```bash
export IOT_AES_KEY_HEX=<same value as the server>
WIFI_SSID='network-name' WIFI_PASSWORD='password' GATEWAY_HOST=iot-gateway.lab \
    bash esp32_client/gen_secrets.sh       # generates esp32_client/secrets.h
```
Then build and upload `esp32_zerotrust.ino` with the Arduino IDE (Arduino-ESP32 2.0.x or 3.x).
- `SERVER_HOST` must be a **DNS name** present in the server certificate's DNS SAN.
- On most core versions mbedTLS speaks TLS 1.2 only; the server accepts TLS 1.2 and above.
- The device syncs time via NTP at boot and does not send until the time is valid.
- The response GCM tag is verified; an unverifiable response is treated as untrusted.

---

## Which File Goes Where?

| File | Gateway | RPi | ESP32 |
|---|:-:|:-:|:-:|
| `certs/ca.crt` | yes | yes | yes (inside `secrets.h`) |
| `certs/server.crt`, `server.key` | yes | no | no |
| `certs/<device>.crt`, `.key` | no | own pair only | own pair only |
| `ca-private/ca.key` | **none** | no | no |
| `IOT_AES_KEY_HEX` | yes | yes | yes |

---

## Test Scenarios (Live Demo Guide)

Open two terminals in the project root.

### 1. Start the Gateway (Terminal 1)
```bash
export IOT_AES_KEY_HEX=$(openssl rand -hex 32)
python3 server.py
```

### 2. Full Attack & Defense Demo (Terminal 2)
```bash
export IOT_AES_KEY_HEX=<same value as Terminal 1>
python3 attack_demo.py            # press ENTER before each phase
python3 attack_demo.py --auto     # no prompts, for repeat runs / CI
```
The demo **decrypts and verifies** the server's encrypted answers. If the server is down or a result is unexpected it prints `FAIL` and exits with code 1 (no false positives).

| Phase | Attacker | Expected Result |
|---|---|---|
| 1 | Injects fake data into the unprotected port | Accepted (vulnerability shown) |
| 2 | External attacker without a client certificate | Rejected at the TLS layer (`TLSV13_ALERT_CERTIFICATE_REQUIRED`) |
| 3a / 3b | Valid-certificate attacker resends a previously delivered packet **byte for byte** | First packet accepted, replay: `Nonce reuse` |
| 3c | Key-holding attacker sends a 60 s old timestamp | `Timestamp expired` |
| 4 | Impersonates the RPi identity using the ESP32 certificate | `CN mismatch` |

Expected summary:
```
SONUÇ: 6/6 kontrol başarılı
   [PASS] Faz 1: korumasız port sahte veriyi kabul etti (zafiyet gösterildi)
   [PASS] Faz 2: sunucu sertifikasız istemciyi TLS katmanında reddetti
   [PASS] Faz 3a: ilk paket kabul edildi
   [PASS] Faz 3b: replay reddedildi (nonce reuse)
   [PASS] Faz 3c: bayat zaman damgası reddedildi
   [PASS] Faz 4: kimlik taklidi reddedildi (CN != device_id)
```

### 3. Manual Step-by-Step Checks

**Unprotected port (8080), plaintext injection:**
```bash
printf 'FAKE_SENSOR_DATA: temperature=999.9, status=compromised_by_attacker\n' | nc 127.0.0.1 8080
# -> {"status": "warning", "message": "Insecure connection accepted. Data was unencrypted."}
```

**Legitimate device over the Zero Trust port (8443):**
```bash
python3 rpi_client/client.py
# -> [+] mTLS Handshake successful! TLSv1.3 / TLS_AES_256_GCM_SHA384
# -> [+] Gateway Response (Decrypted): {'status': 'success', ...}
```

**Wrong server name (hostname verification):**
```bash
GATEWAY_NAME=wrong.example python3 rpi_client/client.py
# -> CERTIFICATE_VERIFY_FAILED: Hostname mismatch
```

**Wrong AES key (application-layer protection):**
```bash
IOT_AES_KEY_HEX=$(openssl rand -hex 32) python3 rpi_client/client.py
# -> {'status': 'error', 'message': 'Decryption failed or unauthorized AAD'}
```

**Role separation (EKU):**
```bash
openssl verify -CAfile certs/ca.crt -purpose sslserver certs/server.crt            # OK
openssl verify -CAfile certs/ca.crt -purpose sslclient certs/esp32_sensor_01.crt    # OK
openssl verify -CAfile certs/ca.crt -purpose sslserver certs/esp32_sensor_01.crt    # fails: unsuitable certificate purpose
```

**Compare the wire (optional, needs Wireshark/tcpdump):**
```bash
sudo tcpdump -i lo0 -A 'tcp port 8080 or tcp port 8443'    # Linux: -i lo
# 8080 shows readable text, 8443 shows only TLS records
```

**Replay threat-model note:** Passively capturing a packet inside a TLS session and replaying it is already prevented by TLS. Application-layer replay protection covers cases where the packet is obtained **outside** TLS: a TLS-terminating proxy or load balancer, log/record files, a compromised intermediate component, or a stolen device certificate.

---

## Server Behavior Reference

| Setting | Value |
|---|---|
| Ports | `8080` (unprotected), `8443` (Zero Trust) |
| Max concurrent Zero Trust connections | 20 (extra connections are dropped: `DOS-GUARD`) |
| Handshake timeout | 5 s |
| Time window | ±30 s |
| Nonce store TTL | 60 s |
| Minimum TLS version | 1.2 |

Server answers (all except the first are AES-GCM encrypted):

| Condition | Response |
|---|---|
| Malformed JSON (sent in plaintext) | `{"status":"error","message":"Malformed payload"}` |
| Tag/AAD/key failure | `Decryption failed or unauthorized AAD` |
| `device_id != CN` | `Identity spoofing detected: CN mismatch` |
| Missing/invalid timestamp or nonce | `Invalid or missing timestamp` / `Mandatory nonce missing` |
| Outside time window | `Replay attack detected: Timestamp expired` |
| Duplicate nonce | `Replay attack detected: Nonce reuse` |
| All checks passed | `{"status":"success", ...}` |

---

## Verification Status

Test environment: Python 3.10+, OpenSSL 3.x, `cryptography` 50.x, TLS 1.3, Linux.

- [x] `generate_certs.sh` works; CA `basicConstraints`/`keyUsage`, certificate EKU/SAN are correct
- [x] `rpi_client/client.py` → `success`; wrong `GATEWAY_NAME` is rejected
- [x] `attack_demo.py --auto` → 6/6 PASS; with the server down it reports FAIL (no false positives)
- [x] Wrong AES key → `Decryption failed`
- [x] Server exits completely when port 8443 is busy or certificates are missing
- [x] 15 idle connections → legitimate client latency ≈ 0.1 s
- [x] NaN / missing / empty nonce and invalid timestamps are rejected
- [x] ESP32 packet format (hex, AAD, tag placement, response parsing) verified against the server
- [ ] **End-to-end test on ESP32 hardware** (build, heap usage, handshake time, NTP)
- [ ] Measurements: handshake latency, messages/s, ESP32 heap and power consumption
- [ ] Wireshark capture: 8080 plaintext vs 8443 encrypted

---

## Known Limitations & Future Work

1. **Shared AES key:** All devices use the same key. AAD + certificate CN prevent identity spoofing, but if the key leaks, application-layer confidentiality is lost (TLS confidentiality remains). Target: per-device key (e.g. `HKDF(master, info=CN)`) or per-session ECDHE key derivation.
2. **No certificate revocation:** A stolen device certificate stays valid until it expires. Target: CRL (`VERIFY_CRL_CHECK_LEAF`) or short-lived certificates + a CN allow-list.
3. **No hardware root of trust:** Private keys sit in files/flash. Target: Flash Encryption + Secure Boot v2 and ATECC608A or the Digital Signature peripheral on ESP32; TPM 2.0 on Raspberry Pi.
4. **Time dependency:** The replay window relies on a trustworthy clock; NTP access is assumed.
5. **Message framing:** The protocol reads with a single `recv()` (fine for small single-packet messages). Target: length-prefixed framing.
6. **No authorization:** Any certificate-holding device may write; there is no per-device policy (ACL).
7. **Availability vs. RPL Blackhole:** The gateway protects data in transit (no reading, tampering, impersonation, or replay). It does not stop a malicious RPL node from silently **dropping** packets before they reach the gateway; that is an availability problem needing separate controls (RPL security modes, rank verification, neighbor monitoring/IDS, application-level acknowledgements and retransmission).
8. **`nac-system` / `blackhole_project` integration:** Proposed: block the source IP with `nftables`/`iptables` after repeated failed handshakes, and bind NAC device-state information to a CN allow-list. Not coded in this prototype.

---

## Project Components

| Component | Language | Description |
|-----------|----------|-------------|
| `server.py` | Python | Gateway: unprotected listener (8080) + Zero Trust listener (8443) |
| `generate_certs.sh` | Bash | Creates the Root CA, server certificate, and two device certificates |
| `rpi_client/client.py` | Python | Raspberry Pi / laptop client (env-configurable) |
| `esp32_client/esp32_zerotrust.ino` | C++ (Arduino) | ESP32 client: mbedTLS AES-GCM, NTP, mTLS |
| `esp32_client/gen_secrets.sh` | Bash | Builds `secrets.h` (Wi-Fi, AES key, certificates) |
| `attack_demo.py` | Python | Live attack & defense demo (Phases 1–4, `--auto` mode) |
| `requirements.txt` | - | `cryptography>=41.0.0` |

---

## References
- NIST SP 800-207, *Zero Trust Architecture*
- NIST SP 800-38D, *GCM and GMAC*
- RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2), RFC 5280 (X.509)
- ETSI EN 303 645, *Cyber Security for Consumer IoT*

## Recommended `.gitignore`
```
certs/
ca-private/
esp32_client/secrets.h
*.key
```