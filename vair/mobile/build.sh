#!/bin/sh
# Builds the Android app: the engines (libvair.aar), then the APK.
# Needs Go, a JDK of 17 or later, the lists of the routing modes in ../bin (lists.sh),
# and ANDROID_HOME with the packages platforms;android-37.1, build-tools;36.0.0 and an NDK. ABIS picks the processors: android/arm64 is every
# phone of today, android/amd64 an emulator.
set -eu
cd "$(dirname "$0")"
: "${ANDROID_HOME:?the Android SDK is needed}"
ABIS=${ABIS:-android/arm64,android/amd64}
VARIANT=${VARIANT:-assembleDebug}

# with_low_memory and the two linkname tags are what sing-box builds its own app
# with. Android 15 has phones with memory pages of 16 KB.
TAGS=with_gvisor,with_quic,with_wireguard,with_utls,with_low_memory,badlinkname,tfogo_checklinkname0
go build -o .tools/ golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
sh lists.sh
mkdir -p android/app/libs android/app/src/main/assets
go run ./tools/licences -own ../../LICENSE -tags "$TAGS" ./libvair >android/app/src/main/assets/licences.txt
SINGBOX=$(go list -mod=mod -m -f '{{.Version}}' github.com/sagernet/sing-box)
PATH="$PWD/.tools:$PATH" GOFLAGS=-mod=mod gomobile bind -target="$ABIS" -androidapi 26 -javapkg=io.github.lm705.vair -trimpath \
	-tags "$TAGS" \
	-ldflags "-checklinkname=0 -s -w -X github.com/sagernet/sing-box/constant.Version=${SINGBOX#v} -extldflags=-Wl,-z,max-page-size=16384" \
	-o android/app/libs/libvair.aar ./libvair
cd android
./gradlew --no-daemon "$VARIANT"
