#!/bin/sh
# Rebuilds the PE / Authenticode test fixtures (Linux: mingw-w64, osslsigncode, openssl).
# The binaries are committed so tests on Windows and Linux need none of these tools.
# Everything here is generated for tests; the certificates are self-signed test certificates.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/app.c" <<'C'
#include <windows.h>
#ifndef GREETING
#define GREETING "v1"
#endif
int main(void) { MessageBoxA(0, GREETING, "Asgard test", 0); return 0; }
C
cat > "$work/lib.c" <<'C'
__declspec(dllexport) int asgard_add(int a, int b) { return a + b; }
__declspec(dllexport) int asgard_sub(int a, int b) { return a - b; }
C
version_rc() {  # $1 version (a,b,c,d)  $2 dotted  $3 company
cat > "$work/ver.rc" <<RC
1 VERSIONINFO
FILEVERSION $1
PRODUCTVERSION $1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "$3"
      VALUE "FileDescription", "Asgard test application"
      VALUE "FileVersion", "$2"
      VALUE "ProductName", "Asgard Fixture"
      VALUE "ProductVersion", "$2"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
RC
x86_64-w64-mingw32-windres "$work/ver.rc" -O coff -o "$work/ver.o"
}

CC="x86_64-w64-mingw32-gcc -Os -s -Wl,--no-insert-timestamp"
version_rc "1,0,0,0" "1.0.0.0" "Asgard Lab"
$CC -o app_v1.exe "$work/app.c" "$work/ver.o" -mwindows
version_rc "1,1,0,0" "1.1.0.0" "Asgard Lab Ltd"
$CC -DGREETING='"version two"' -o app_v2.exe "$work/app.c" "$work/ver.o" -mwindows -luser32 -lshell32
$CC -shared -o lib.dll "$work/lib.c"

# Self-signed test root, an intermediate CA, a code-signing and a time-stamping certificate.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Asgard Test Root" \
  -keyout "$work/ca.key" -out test_root.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
issue() {  # $1 name  $2 subject  $3 extensions  $4 issuer cert  $5 issuer key
  openssl req -newkey rsa:2048 -nodes -subj "$2" -keyout "$work/$1.key" -out "$work/$1.csr"
  printf "$3" > "$work/$1.ext"
  openssl x509 -req -in "$work/$1.csr" -CA "$4" -CAkey "$5" -CAcreateserial \
    -CAserial "$work/ca.srl" -days 3650 -extfile "$work/$1.ext" -out "$work/$1.pem"
}
issue inter "/CN=Asgard Test Intermediate CA" \
  'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' \
  test_root.pem "$work/ca.key"
issue signer "/CN=Asgard Test Signer/O=Asgard Lab" \
  'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' \
  "$work/inter.pem" "$work/inter.key"
issue tsa "/CN=Asgard Test Time Stamping" \
  'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n' \
  test_root.pem "$work/ca.key"
cat "$work/signer.pem" "$work/inter.pem" > "$work/chain.pem"
cp "$work/tsa.pem" test_tsa.pem
cp "$work/tsa.key" test_tsa.key  # test key: used to add a legacy countersignature in tests

sign() {  # $1 input  $2 output  $3... extra osslsigncode options
  in=$1; out=$2; shift 2
  osslsigncode sign -certs "$work/chain.pem" -key "$work/signer.key" -n "Asgard test app" \
    -in "$in" -out "$work/out.exe" "$@"
  mv -f "$work/out.exe" "$out"
}
sign app_v2.exe app_v2_signed.exe -h sha256
# RFC 3161 time stamp from a local test TSA, at a fixed time inside the certificates' validity.
sign app_v2.exe app_v2_timestamped.exe -h sha256 \
  -TSA-certs "$work/tsa.pem" -TSA-key "$work/tsa.key" -TSA-time "$(date -u +%s)"
# A second (nested) SHA-512 signature on top of the SHA-256 one.
osslsigncode sign -nest -certs "$work/chain.pem" -key "$work/signer.key" -h sha512 \
  -in app_v2_signed.exe -out "$work/nested.exe"
mv -f "$work/nested.exe" app_v2_nested.exe
sign lib.dll lib_signed_sha1.dll -h sha1
# ECDSA (P-256) signer under the same intermediate.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=Asgard Test EC Signer" \
  -keyout "$work/ecsigner.key" -out "$work/ecsigner.csr"
openssl x509 -req -in "$work/ecsigner.csr" -CA "$work/inter.pem" -CAkey "$work/inter.key" \
  -CAserial "$work/ca.srl" -days 3650 -extfile "$work/signer.ext" -out "$work/ecsigner.pem"
cat "$work/ecsigner.pem" "$work/inter.pem" > "$work/ecchain.pem"
osslsigncode sign -certs "$work/ecchain.pem" -key "$work/ecsigner.key" -h sha384 \
  -in app_v2.exe -out "$work/ec.exe"
mv -f "$work/ec.exe" app_v2_ecdsa.exe
