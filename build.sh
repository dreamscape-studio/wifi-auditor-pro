#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_SDK:-$HOME/android-sdk}"
BT="$SDK/build-tools/34.0.0"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
JAVA_HOME="${JAVA_HOME:-$HOME/tools/jdk-17.0.21.1+2}"
export PATH="$JAVA_HOME/bin:$PATH"
BUILD="$ROOT/build"
DIST="$ROOT/dist"
rm -rf "$BUILD"
mkdir -p "$BUILD/gen" "$BUILD/classes" "$BUILD/dex" "$DIST"
(cd "$ROOT/libs" && sha256sum -c SHA256SUMS)
mkdir -p "$BUILD/test-classes"
javac -encoding UTF-8 -d "$BUILD/test-classes" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/AuditEngine.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/PasswordStrength.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/VendorDb.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/AdvancedAudit.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/CapabilityIntel.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/SurveyStore.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/FindingEngine.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/NetworkRecon.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/AuditChecks.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/KnowledgeBase.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/ThreatIntel.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/AdminTools.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/ScreenDirectory.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/PentestWorkflow.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/WirelessIntel.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/ActiveTestingIntel.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/DeviceFingerprint.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/ChannelVisuals.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/UiModel.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/NetworkTools.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/DataTrust.java" \
  "$ROOT/src/main/java/com/dreamscape/wifiauditor/Monitoring.java" \
  "$ROOT/src/test/java/com/dreamscape/wifiauditor/CoreTest.java"
java -cp "$BUILD/test-classes" com.dreamscape.wifiauditor.CoreTest

"$BT/aapt2" compile --dir "$ROOT/res" -o "$BUILD/compiled.zip"
"$BT/aapt2" link \
  -o "$BUILD/unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT/AndroidManifest.xml" \
  --java "$BUILD/gen" \
  "$BUILD/compiled.zip"

find "$ROOT/src/main/java" "$BUILD/gen" -name '*.java' > "$BUILD/sources.txt"
javac -encoding UTF-8 -source 8 -target 8 \
  -classpath "$ANDROID_JAR:$ROOT/libs/zxing-core-3.5.3.jar" \
  -d "$BUILD/classes" @"$BUILD/sources.txt"

find "$BUILD/classes" -name '*.class' > "$BUILD/classes.txt"
R8_JAR="$SDK/cmdline-tools/latest/lib/r8.jar"
if [[ -f "$R8_JAR" ]]; then
  java -cp "$R8_JAR" com.android.tools.r8.R8 --release --min-api 24     --lib "$ANDROID_JAR"     --pg-conf "$ROOT/proguard-rules.pro"     --output "$BUILD/dex"     @"$BUILD/classes.txt" "$ROOT/libs/zxing-core-3.5.3.jar"
else
  "$BT/d8" --lib "$ANDROID_JAR" --min-api 24 --output "$BUILD/dex" @"$BUILD/classes.txt" "$ROOT/libs/zxing-core-3.5.3.jar"
fi
cp "$BUILD/unsigned.apk" "$BUILD/with-dex.apk"
(cd "$BUILD/dex" && zip -q "$BUILD/with-dex.apk" classes.dex)
"$BT/zipalign" -f 4 "$BUILD/with-dex.apk" "$BUILD/aligned.apk"

KEYSTORE="${WIFI_AUDITOR_KEYSTORE:-$HOME/.local/share/wifi-auditor-pro/wifi-auditor-pro-release.jks}"
KEYSTORE_CONFIG="${WIFI_AUDITOR_KEYSTORE_CONFIG:-$HOME/.config/wifi-auditor-pro/keystore.properties}"
if [[ -z "${WIFI_AUDITOR_KEYSTORE_PASSWORD:-}" && -f "$KEYSTORE_CONFIG" ]]; then
  # shellcheck disable=SC1090
  source "$KEYSTORE_CONFIG"
  WIFI_AUDITOR_KEYSTORE_PASSWORD="${KEYSTORE_PASSWORD:-}"
fi
if [[ -z "${WIFI_AUDITOR_KEYSTORE_PASSWORD:-}" ]]; then
  echo "Set WIFI_AUDITOR_KEYSTORE_PASSWORD or create $KEYSTORE_CONFIG" >&2
  exit 1
fi
mkdir -p "$(dirname "$KEYSTORE")"
if [[ ! -f "$KEYSTORE" && "${WIFI_AUDITOR_ALLOW_NEW_KEYSTORE:-}" != "1" ]]; then
  echo "Release keystore not found: $KEYSTORE" >&2
  echo "Restore it, or set WIFI_AUDITOR_ALLOW_NEW_KEYSTORE=1 only for a brand-new app identity." >&2
  exit 1
fi
if [[ ! -f "$KEYSTORE" ]]; then
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -storepass "$WIFI_AUDITOR_KEYSTORE_PASSWORD" \
    -keypass "$WIFI_AUDITOR_KEYSTORE_PASSWORD" \
    -alias wifi-auditor-pro \
    -keyalg RSA -keysize 4096 -validity 10000 \
    -dname 'CN=DreamScape, OU=WiFi Auditor Pro, O=DreamScape, C=EG' >/dev/null
  chmod 600 "$KEYSTORE"
fi

"$BT/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-pass "pass:$WIFI_AUDITOR_KEYSTORE_PASSWORD" \
  --key-pass "pass:$WIFI_AUDITOR_KEYSTORE_PASSWORD" \
  --ks-key-alias wifi-auditor-pro \
  --out "$DIST/WiFiAuditorPro-4.9.0.apk" \
  "$BUILD/aligned.apk"

"$BT/apksigner" verify --verbose --print-certs "$DIST/WiFiAuditorPro-4.9.0.apk"
"$BT/aapt" dump badging "$DIST/WiFiAuditorPro-4.9.0.apk" | head -20
wc -c "$DIST/WiFiAuditorPro-4.9.0.apk"
sha256sum "$DIST/WiFiAuditorPro-4.9.0.apk"

# Debug APK (Master Order 4.0 delivery): debuggable, standard debug key.
# It does NOT install over the release build (different signing key).
sed 's/android:usesCleartextTraffic="false"/android:usesCleartextTraffic="false" android:debuggable="true"/' \
  "$ROOT/AndroidManifest.xml" > "$BUILD/AndroidManifest-debug.xml"
"$BT/aapt2" link -o "$BUILD/unsigned-debug.apk" -I "$ANDROID_JAR" \
  --manifest "$BUILD/AndroidManifest-debug.xml" "$BUILD/compiled.zip"
cp "$BUILD/unsigned-debug.apk" "$BUILD/with-dex-debug.apk"
(cd "$BUILD/dex" && zip -q "$BUILD/with-dex-debug.apk" classes.dex)
"$BT/zipalign" -f 4 "$BUILD/with-dex-debug.apk" "$BUILD/aligned-debug.apk"
DEBUG_KEYSTORE="${WIFI_AUDITOR_DEBUG_KEYSTORE:-$HOME/.android/debug.keystore}"
mkdir -p "$(dirname "$DEBUG_KEYSTORE")"
if [[ ! -f "$DEBUG_KEYSTORE" ]]; then
  keytool -genkeypair -v -keystore "$DEBUG_KEYSTORE" -storepass android \
    -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 \
    -validity 10000 -dname 'CN=Android Debug,O=Android,C=US' >/dev/null
  chmod 600 "$DEBUG_KEYSTORE"
fi
"$BT/apksigner" sign --ks "$DEBUG_KEYSTORE" --ks-pass pass:android \
  --key-pass pass:android --ks-key-alias androiddebugkey \
  --out "$DIST/WiFiAuditorPro-4.9.0-debug.apk" "$BUILD/aligned-debug.apk"
"$BT/apksigner" verify --verbose "$DIST/WiFiAuditorPro-4.9.0-debug.apk"
wc -c "$DIST/WiFiAuditorPro-4.9.0-debug.apk"
sha256sum "$DIST/WiFiAuditorPro-4.9.0-debug.apk"
