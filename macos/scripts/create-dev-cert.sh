#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "create-dev-cert.sh: macOS only" >&2
    exit 1
fi

umask 077

CERT_NAME="pvault-mac-dev"
KEYCHAIN="${HOME}/Library/Keychains/login.keychain-db"

if security find-identity -v -p codesigning 2>/dev/null | grep -F "\"${CERT_NAME}\"" >/dev/null \
    || security find-certificate -c "${CERT_NAME}" "$KEYCHAIN" >/dev/null 2>&1; then
    echo "create-dev-cert.sh: signing identity or certificate '${CERT_NAME}' already exists" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "${TMP_DIR}/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_codesign
prompt = no

[dn]
CN = pvault-mac-dev

[v3_codesign]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF

# Always use macOS built-in LibreSSL (/usr/bin/openssl) so Homebrew OpenSSL 3
# never emits AES-256-CBC/PBES2 PKCS#12 rejected by macOS `security import`.
/usr/bin/openssl req -x509 \
    -newkey rsa:2048 \
    -nodes \
    -days 3650 \
    -config "${TMP_DIR}/openssl.cnf" \
    -keyout "${TMP_DIR}/key.pem" \
    -out "${TMP_DIR}/cert.pem"

TRANSFER_PASS="$(/usr/bin/openssl rand -hex 16)"

/usr/bin/openssl pkcs12 -export \
    -inkey "${TMP_DIR}/key.pem" \
    -in "${TMP_DIR}/cert.pem" \
    -out "${TMP_DIR}/cert.p12" \
    -passout "pass:${TRANSFER_PASS}"

security import "${TMP_DIR}/cert.p12" \
    -k "$KEYCHAIN" \
    -P "$TRANSFER_PASS" \
    -T /usr/bin/codesign

security add-trusted-cert \
    -r trustRoot \
    -p codeSign \
    -k "$KEYCHAIN" \
    "${TMP_DIR}/cert.pem"

echo "Created and trusted self-signed code-signing identity '${CERT_NAME}' in ${KEYCHAIN}"
