#!/usr/bin/env bash
# Hermetic except for the locally installed Android SDK + Java compiler. No Gradle,
# dependencies, network, derived game source, or permanent signing credentials.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
: "${ANDROID_JAR:?Set ANDROID_JAR to the API-36 android.jar}"
: "${ANDROID_BUILD_TOOLS:?Set ANDROID_BUILD_TOOLS to the Android SDK build-tools 36.0.0 directory}"
outdir=$(realpath -m "${1:-out}")
mkdir -p "$outdir"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tools=$(realpath "$ANDROID_BUILD_TOOLS")
android=$(realpath "$ANDROID_JAR")
for bin in aapt2 d8 zipalign apksigner; do test -x "$tools/$bin"; done
grep -qx 'Pkg.Revision=36.0.0' "$tools/source.properties"
mkdir "$work/classes" "$work/dex"
sources=(src/org/bita/d4/keystoreprobe/ProbeActivity.java)
if [[ -n ${ECJ_JAR:-} ]]; then
  java -jar "$(realpath "$ECJ_JAR")" -1.8 -nowarn     -classpath "$android" -d "$work/classes" "${sources[@]}"
else
  javac -source 8 -target 8 -classpath "$android" -d "$work/classes" "${sources[@]}"
fi
mapfile -d '' -t classes < <(find "$work/classes" -name '*.class' -print0)
"$tools/d8" --min-api 31 --lib "$android" --output "$work/dex" "${classes[@]}"
"$tools/aapt2" link -I "$android" --manifest AndroidManifest.xml   --min-sdk-version 31 --target-sdk-version 35 -o "$work/base.apk"
(cd "$work/dex"; zip -q -0 "$work/base.apk" classes.dex)
"$tools/zipalign" -f -p 4 "$work/base.apk" "$work/aligned.apk"
# Ephemeral APK installer signature (distinct from the phone's diagnostic AndroidKeyStore
# key). The temporary private key is destroyed, and the next rebuild has a different cert.
pass=$(openssl rand -hex 24)
export PROBE_APK_PASS="$pass"
keytool -genkeypair -keystore "$work/test-signing.p12" -storetype PKCS12   -storepass:env PROBE_APK_PASS -keyalg RSA -keysize 3072 -validity 365   -alias bita-d4-diagnostic-installer -dname 'CN=BITA Synthetic D4 Diagnostic Installer' >/dev/null 2>&1
"$tools/apksigner" sign --ks "$work/test-signing.p12" --ks-pass env:PROBE_APK_PASS   --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true   --v4-signing-enabled false --out "$work/signed.apk" "$work/aligned.apk"
unset PROBE_APK_PASS pass
"$tools/zipalign" -c -p 4 "$work/signed.apk"
"$tools/apksigner" verify --verbose --print-certs "$work/signed.apk"
"$tools/aapt2" dump permissions "$work/signed.apk" | tee "$work/permissions.txt"
test "$(grep -c '^uses-permission:' "$work/permissions.txt")" -eq 1
grep -qx "uses-permission: name='android.permission.USE_BIOMETRIC'" "$work/permissions.txt"
cp "$work/signed.apk" "$outdir/bita-d4-hardware-probe.apk"
(cd "$outdir"; sha256sum bita-d4-hardware-probe.apk > SHA256SUMS; cat SHA256SUMS)
