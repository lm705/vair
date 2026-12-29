#!/bin/sh
# Signs the release APK of build.sh. Makes the key if there is none. The password
# is typed here and goes nowhere else: Gradle does not see the key.
set -eu
cd "$(dirname "$0")"
: "${ANDROID_HOME:?the Android SDK is needed}"
KEY=${VAIR_ANDROID_KEY:-$HOME/.vair/android.p12}
TOOLS=$ANDROID_HOME/build-tools/36.0.0
APK=android/app/build/outputs/apk/release
VERSION=$(sed -n 's/.*versionName = "\(.*\)".*/\1/p' android/app/build.gradle.kts)
OUT=release/Vair_$VERSION.apk # not beside the other: Gradle empties that folder
# The JDK of the java that runs: keytool is often not on the PATH, and apksigner
# asks for JAVA_HOME.
[ -n "${JAVA_HOME:-}" ] ||
	JAVA_HOME=$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.home = //p' | tr -d '\r')
export JAVA_HOME
SIGNER=$TOOLS/apksigner
[ ! -f "$SIGNER.bat" ] || SIGNER=$SIGNER.bat

if [ ! -f "$KEY" ]; then
	echo "No key yet. Think of a password for the new one, at least 6 characters."
	mkdir -p "$(dirname "$KEY")"
	"$JAVA_HOME/bin/keytool" -genkeypair -keystore "$KEY" -storetype PKCS12 -alias vair \
		-keyalg RSA -keysize 4096 -validity 20000 -dname CN=Vair
fi
# 16: the libraries inside start on a boundary of 16 KB, for the phones with such
# memory pages.
mkdir -p release
"$TOOLS/zipalign" -P 16 -f 4 "$APK/app-release-unsigned.apk" "$OUT"
echo "The password of the key:"
"$SIGNER" sign --ks "$KEY" --ks-key-alias vair --v4-signing-enabled false "$OUT"
"$SIGNER" verify --print-certs "$OUT" | grep SHA-256
echo "Signed: $OUT"
