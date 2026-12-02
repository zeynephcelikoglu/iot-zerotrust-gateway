#!/bin/bash
set -e

# Create certs directory
mkdir -p certs
cd certs

echo "[*] Generating Root CA..."
openssl genrsa -out ca.key 4096

cat > ca.ext <<EOF
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
EOF

openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 -out ca.crt \
    -subj "/C=TR/ST=Ankara/L=Ankara/O=YuksekLisans/OU=IoT-ZeroTrust/CN=IoT Root CA" \
    -extfile ca.ext

echo "[*] Generating Server Certificate..."
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr \
    -subj "/C=TR/ST=Ankara/L=Ankara/O=YuksekLisans/OU=IoT-ZeroTrust/CN=localhost"

cat > server.ext <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 365 -sha256 -extfile server.ext

echo "[*] Generating Client Certificate for rpi-sensor-node-02..."
openssl genrsa -out rpi-sensor-node-02.key 2048
openssl req -new -key rpi-sensor-node-02.key -out rpi-sensor-node-02.csr \
    -subj "/C=TR/ST=Ankara/L=Ankara/O=YuksekLisans/OU=IoT-ZeroTrust/CN=rpi-sensor-node-02"

cat > client_rpi.ext <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF

openssl x509 -req -in rpi-sensor-node-02.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out rpi-sensor-node-02.crt -days 365 -sha256 -extfile client_rpi.ext

cp rpi-sensor-node-02.crt client.crt
cp rpi-sensor-node-02.key client.key

echo "[*] Generating Client Certificate for esp32_sensor_01..."
openssl genrsa -out esp32_sensor_01.key 2048
openssl req -new -key esp32_sensor_01.key -out esp32_sensor_01.csr \
    -subj "/C=TR/ST=Ankara/L=Ankara/O=YuksekLisans/OU=IoT-ZeroTrust/CN=esp32_sensor_01"

cat > client_esp32.ext <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF

openssl x509 -req -in esp32_sensor_01.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out esp32_sensor_01.crt -days 365 -sha256 -extfile client_esp32.ext

# Cleanup CSR and ext files
rm -f *.csr *.ext *.srl

echo "[+] Certificates generated successfully in certs/ directory:"
ls -la
