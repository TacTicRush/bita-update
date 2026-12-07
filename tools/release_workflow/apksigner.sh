#!/usr/bin/env bash
# No credentials; the runner uses the Android SDK's fixed build-tools version.
set -euo pipefail
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
: "${sdk:?Android SDK is unavailable}"
apksigner="$sdk/build-tools/36.0.0/apksigner"
if [[ ! -x "$apksigner" ]]; then
  sdkmanager --sdk_root="$sdk" 'build-tools;36.0.0'
fi
[[ -x "$apksigner" ]]
"$apksigner" version
# No untrusted input is passed to the runner environment file.
printf 'BITA_APKSIGNER=%s\n' "$apksigner" >> "$GITHUB_ENV"
