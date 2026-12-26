#!/bin/sh
# Makes a release: an archive of the source out of git, and the APK out of that
# archive, unpacked in a folder of its own. So the source given with an APK, as
# the GPL asks, is the source it was built from, whatever the working copies are
# in the middle of. sign.sh is next.
set -eu
cd "$(dirname "$0")"
VERSION=$(sed -n 's/.*versionName = "\(.*\)".*/\1/p' android/app/build.gradle.kts)
NAME=Vair_${VERSION}_source
HERE=$PWD
[ -z "$(git status --porcelain)" ] || { echo "commit first: the release is made of what is in git" >&2; exit 1; }

sh lists.sh
mkdir -p release
work=$(mktemp -d "$HERE/release/build.XXXXXX")
trap 'rm -rf "$work"' EXIT
top=$work/$NAME
mkdir -p "$top/vair/mobile"
(cd ../.. && git archive HEAD LICENSE vair/go.mod vair/go.sum vair/internal) | tar -xf - -C "$top"
git archive HEAD -- . ":!design" | tar -xf - -C "$top/vair/mobile"
cp internal/rules/files/* "$top/vair/mobile/internal/rules/files/"
cat >"$top/README.txt" <<END
The source of Vair $VERSION for Android, under the GPL-3.0 (LICENSE).

vair/mobile    the app and its library; README.md there says how it is built
vair/internal  what it takes of the desktop program

Commit $(git rev-parse HEAD) of https://github.com/lm705/vair.

The other libraries, xray-core and sing-box among them, are loaded by the build in
the versions vair/mobile/go.mod and android/app/build.gradle.kts name:

    cd vair/mobile
    ANDROID_HOME=... ABIS=android/arm64 VARIANT=assembleRelease sh build.sh
END

# The same files make the same archive, and nobody's name is in it.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(git log -1 --format=%ct)" -C "$work" -cf - "$NAME" | gzip -n9 >"release/$NAME.tar.gz"

(cd "$top/vair/mobile" && ABIS=android/arm64 VARIANT=assembleRelease sh build.sh)
out=$HERE/android/app/build/outputs/apk/release
mkdir -p "$out"
cp "$top/vair/mobile/android/app/build/outputs/apk/release/app-release-unsigned.apk" "$out/"
# Tells the lines of a crash in a report: R8 numbers them anew.
cp "$top/vair/mobile/android/app/build/outputs/mapping/release/mapping.txt" "release/Vair_${VERSION}_mapping.txt"
echo "Built: release/$NAME.tar.gz and the APK for sign.sh"
