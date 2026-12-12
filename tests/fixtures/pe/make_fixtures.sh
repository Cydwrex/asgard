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

# Self-signed test CA and code-signing certificate.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Asgard Test Root" \
  -keyout "$work/ca.key" -out test_root.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -subj "/CN=Asgard Test Signer/O=Asgard Lab" \
  -keyout "$work/signer.key" -out "$work/signer.csr"
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > "$work/ext"
openssl x509 -req -in "$work/signer.csr" -CA test_root.pem -CAkey "$work/ca.key" \
  -CAcreateserial -CAserial "$work/ca.srl" -days 3650 -extfile "$work/ext" -out "$work/signer.pem"
osslsigncode sign -certs "$work/signer.pem" -key "$work/signer.key" \
  -n "Asgard test app" -h sha256 -in app_v2.exe -out "$work/signed.exe"
mv -f "$work/signed.exe" app_v2_signed.exe
