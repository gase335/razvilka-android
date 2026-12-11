#!/usr/bin/env bash
# Сервер CSQTT 2.1.9 (совместим с ядром Развилки, протокол CSQTT-WIRE-3) для
# вкладки «VPS»: берём deploy.sh и бинарники csqtt-linux-* из официального
# APK релиза v2.1.9 и кладём в assets. Суммы закреплены — подмена не пройдёт.
set -euo pipefail
cd "$(dirname "$0")/.."
DST=android-app/app/src/main/assets
URL=https://github.com/amurcanov/csqtt/releases/download/v2.1.9/CSQTT-arm64-v8a.apk
APK_SHA=e0dde838d9df49be2ecab38adaecf808231ab5d65ddb6b4024a24fc2db879e04
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

curl -fsSL -o "$TMP/csqtt.apk" "$URL"
echo "$APK_SHA  $TMP/csqtt.apk" | sha256sum -c -
mkdir -p "$DST/licenses"
for f in deploy.sh csqtt-linux-amd64 csqtt-linux-arm64 csqtt-linux-armv7 csqtt.server-provenance.json; do
    unzip -p "$TMP/csqtt.apk" "assets/$f" > "$DST/$f"
done
unzip -p "$TMP/csqtt.apk" assets/licenses/CSQTT-LICENSE > "$DST/licenses/CSQTT-LICENSE"
sha256sum -c - <<SUMS
9740816075518c9d1d09524db0a9abb48a73b554a8dba6963f40b800ce65f9d3  $DST/csqtt-linux-amd64
fe83c47804a0bf03f9d28bef8fb08a1d3809ba7b270f47396291d025959b0782  $DST/csqtt-linux-arm64
3f85a5d9e71cb3efa5fdcf6ca255c3870f3491d05138f53197c21a81e1fd603d  $DST/csqtt-linux-armv7
SUMS
