#!/usr/bin/env bash
# POSIX twin of download-engines.ps1: fetches the engine binaries and the geo
# rule-sets into bin/ so `go build` can //go:embed them. The binaries are NOT
# committed to git — see .gitignore.
#
# Usage:
#   scripts/download-engines.sh                     # linux/amd64, the pinned engines (adds nfqws2)
#   scripts/download-engines.sh --os windows        # cross-fetch for a Windows build (adds winws2)
#   scripts/download-engines.sh --arch arm64
#   scripts/download-engines.sh --xray v26.12.22 --singbox v1.14.11 --zapret v1.0.9
#
# The geo files are OS-independent, so they are fetched once regardless of --os.
#
# The engine versions are pinned, each archive with its SHA-256 (see
# download-engines.ps1 for why): a download that differs stops the script. A
# version that is not pinned is checked against the SHA-256 GitHub lists for
# the release asset, and the script stops when that cannot be read.
set -euo pipefail

cd "$(dirname "$0")/.."

OS=linux
ARCH=amd64
XRAY_VERSION=""
SINGBOX_VERSION=""
ZAPRET_VERSION=""

# The versions a release ships with. Update with the hashes below, after testing.
# From 26.9 xray refuses VLESS/Trojan without TLS to a public address; those
# configurations run on sing-box — see download-engines.ps1. The Windows pins
# are also in download-engines.ps1; scripts/enginepins checks that the two
# scripts agree.
PINNED_XRAY=v26.12.22
PINNED_SINGBOX=v1.14.11
# zapret2 (bol-van): winws2, the Windows DPI engine, fetched only for --os windows.
PINNED_ZAPRET=v1.0.9

# pinned_sha256 prints the SHA-256 GitHub lists for a pinned release asset.
pinned_sha256() {
  case "$1" in
    XTLS/Xray-core/v26.12.22/Xray-linux-64.zip)        echo 70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e ;;
    XTLS/Xray-core/v26.12.22/Xray-linux-arm64-v8a.zip) echo 8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6 ;;
    XTLS/Xray-core/v26.12.22/Xray-windows-64.zip)      echo 911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d ;;
    SagerNet/sing-box/v1.14.11/sing-box-1.14.11-linux-amd64.tar.gz) echo 4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec ;;
    SagerNet/sing-box/v1.14.11/sing-box-1.14.11-linux-arm64.tar.gz) echo ec4d676f4f92b6f75065eb9b8e5ea9a3f4181d0624ba1517b5bebd4409bf4182 ;;
    SagerNet/sing-box/v1.14.11/sing-box-1.14.11-windows-amd64.zip)  echo 8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405 ;;
    bol-van/zapret2/v1.0.9/zapret2-v1.0.9.zip)                      echo e0c9bcc6044e285717bab15a2d32f9cb2ea1c266f51bcea03277d6509e47789f ;;
  esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --os)      OS="$2";      shift 2 ;;
    --arch)    ARCH="$2";    shift 2 ;;
    --xray)    XRAY_VERSION="$2";    shift 2 ;;
    --singbox) SINGBOX_VERSION="$2"; shift 2 ;;
    --zapret)  ZAPRET_VERSION="$2";  shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

step() { printf '  >>  %s\n' "$*"; }
ok()   { printf '  OK  %s\n' "$*"; }
fail() { printf '  ER  %s\n' "$*" >&2; exit 1; }

mkdir -p bin

# fetch downloads with retries — GitHub and the raw hosts are exactly the ones
# likely to be flaky or blocked for this project's audience.
fetch() {
  url="$1"; dest="$2"
  printf '      %s\n' "$url"
  for attempt in 1 2 3 4; do
    if curl -fsSL --connect-timeout 15 --max-time 300 -A vair-build -o "$dest" "$url"; then
      return 0
    fi
    [ "$attempt" -lt 4 ] && sleep $((attempt * 2))
  done
  fail "download failed after 4 attempts: $url"
}

# expected_sha256 prints the hash a release asset must have: the pinned one, or
# for another version the one GitHub lists in the release's asset "digest".
#
# The feed is read into a VARIABLE first, deliberately: piping curl straight
# into a reader that stops early closes the pipe underneath curl, which in Git
# Bash surfaces as "curl: (23) Failure writing output to destination" and, with
# `set -o pipefail` above, takes the whole script down. tr -d '\r' guards a CRLF
# response, whose stray carriage return would otherwise end up in the hash.
expected_sha256() {
  repo="$1"; tag="$2"; asset="$3"
  pinned=$(pinned_sha256 "$repo/$tag/$asset")
  if [ -n "$pinned" ]; then echo "$pinned"; return 0; fi
  body=$(curl -fsSL --max-time 120 -A vair-build "https://api.github.com/repos/$repo/releases/tags/$tag") || return 0
  # The API sends JSON in one line or pretty-printed; split it at the commas and
  # braces so each field stands alone. In each asset object "name" comes before
  # "digest", and the uploader object between them has no "name" field.
  printf '%s' "$body" | tr -d '\r' | tr ',{}' '\n\n\n' | awk -v asset="$asset" '
    { gsub(/": +"/, "\":\"") }
    index($0, "\"name\":\"" asset "\"") { hit = 1; next }
    hit && index($0, "\"digest\":\"sha256:") { sub(/.*sha256:/, ""); sub(/".*/, ""); print; exit }'
}

# fetch_verified downloads a release asset and stops unless its SHA-256 is the
# expected one.
fetch_verified() {
  repo="$1"; tag="$2"; asset="$3"; dest="$4"
  want=$(expected_sha256 "$repo" "$tag" "$asset")
  [ -n "$want" ] || fail "no SHA-256 to check $asset ($repo $tag) against — pin it in this script"
  fetch "https://github.com/$repo/releases/download/$tag/$asset" "$dest"
  got=$(sha256sum "$dest" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    rm -f "$dest"
    fail "$asset does not match its SHA-256 (expected $want, got $got)"
  fi
  ok "$asset SHA-256 checked"
}

# ── engine binaries ──────────────────────────────────────────────────────────
# Asset naming differs per project and per OS, so the mapping is explicit rather
# than pattern-built: a wrong guess yields a 404 that only shows up at runtime.
case "$OS/$ARCH" in
  linux/amd64)   XRAY_ASSET="Xray-linux-64.zip";        SB_SUFFIX="linux-amd64" ;;
  linux/arm64)   XRAY_ASSET="Xray-linux-arm64-v8a.zip"; SB_SUFFIX="linux-arm64" ;;
  windows/amd64) XRAY_ASSET="Xray-windows-64.zip";      SB_SUFFIX="windows-amd64" ;;
  *) fail "unsupported --os/--arch combination: $OS/$ARCH" ;;
esac

EXE=""
[ "$OS" = "windows" ] && EXE=".exe"

[ -n "$XRAY_VERSION" ]    || XRAY_VERSION="$PINNED_XRAY"
[ -n "$SINGBOX_VERSION" ] || SINGBOX_VERSION="$PINNED_SINGBOX"
[ -n "$ZAPRET_VERSION" ]  || ZAPRET_VERSION="$PINNED_ZAPRET"

step "xray $XRAY_VERSION ($OS/$ARCH)"
fetch_verified XTLS/Xray-core "$XRAY_VERSION" "$XRAY_ASSET" bin/xray.zip
rm -rf bin/xray-tmp && mkdir -p bin/xray-tmp
unzip -qo bin/xray.zip -d bin/xray-tmp
mv "bin/xray-tmp/xray$EXE" "bin/xray$EXE"
chmod 0755 "bin/xray$EXE"
rm -rf bin/xray-tmp bin/xray.zip
ok "bin/xray$EXE"

step "sing-box $SINGBOX_VERSION ($OS/$ARCH)"
SB_VER_NUM="${SINGBOX_VERSION#v}"
if [ "$OS" = "windows" ]; then
  fetch_verified SagerNet/sing-box "$SINGBOX_VERSION" "sing-box-$SB_VER_NUM-$SB_SUFFIX.zip" bin/sb.zip
  rm -rf bin/sb-tmp && mkdir -p bin/sb-tmp
  unzip -qo bin/sb.zip -d bin/sb-tmp
  find bin/sb-tmp -name "sing-box$EXE" -exec mv {} "bin/sing-box$EXE" \;
  rm -rf bin/sb-tmp bin/sb.zip
else
  fetch_verified SagerNet/sing-box "$SINGBOX_VERSION" "sing-box-$SB_VER_NUM-$SB_SUFFIX.tar.gz" bin/sb.tgz
  rm -rf bin/sb-tmp && mkdir -p bin/sb-tmp
  tar -xzf bin/sb.tgz -C bin/sb-tmp
  find bin/sb-tmp -name "sing-box" -type f -exec mv {} bin/sing-box \;
  rm -rf bin/sb-tmp bin/sb.tgz
fi
chmod 0755 "bin/sing-box$EXE"
ok "bin/sing-box$EXE"

# ── winws2, the DPI engine, and its runtime — Windows only ───────────────────
# From zapret2 (bol-van): winws2.exe plus cygwin1.dll (the Cygwin build's C
# runtime) and WinDivert (the userspace DLL and its driver .sys). One release
# zip carries every platform's binaries; we take the windows-x86_64 set. The
# zip's own SHA-256 already covers the download, and each extracted file is
# checked again against its pinned hash — the same belt-and-braces the bundle
# gate uses. nfqws2, the Linux DPI engine, comes from the same zip — see the
# Linux block just below.
if [ "$OS" = "windows" ]; then
  [ "$ARCH" = "amd64" ] || fail "winws2 is only built for windows/amd64 (zapret2 has no $ARCH Windows binary)"
  step "winws2 (zapret2 $ZAPRET_VERSION)"
  fetch_verified bol-van/zapret2 "$ZAPRET_VERSION" "zapret2-$ZAPRET_VERSION.zip" bin/zapret2.zip
  rm -rf bin/zapret2-tmp && mkdir -p bin/zapret2-tmp
  unzip -qo bin/zapret2.zip -d bin/zapret2-tmp
  ZDIR="bin/zapret2-tmp/zapret2-$ZAPRET_VERSION/binaries/windows-x86_64"
  # name:sha256, the four files winws2 needs to run.
  for pair in \
    "winws2.exe:9f03a077ddf22cc5704176bd5c2bcbf54246f83bf3f04d001301f91e2408ed2d" \
    "cygwin1.dll:103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b" \
    "WinDivert.dll:16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0" \
    "WinDivert64.sys:8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"; do
    name="${pair%%:*}"; want="${pair##*:}"
    got=$(sha256sum "$ZDIR/$name" | cut -d' ' -f1)
    [ "$got" = "$want" ] || { rm -rf bin/zapret2-tmp bin/zapret2.zip; fail "$name does not match its SHA-256 (expected $want, got $got)"; }
    mv "$ZDIR/$name" "bin/$name"
    chmod 0755 "bin/$name"
  done
  rm -rf bin/zapret2-tmp bin/zapret2.zip
  ok "bin/winws2.exe + cygwin1.dll + WinDivert.dll + WinDivert64.sys"
fi

# ── nfqws2, the DPI engine — Linux only ──────────────────────────────────────
# The twin of winws2, from the same zapret2 release zip (one zip carries every
# platform's binaries); we take the linux-<arch> nfqws2. It is a statically
# linked ELF, so unlike the Windows build it needs no runtime files beside it.
# The zip's own SHA-256 covers the download, and the extracted binary is checked
# again against its pinned per-arch hash — the same belt-and-braces as winws2.
if [ "$OS" = "linux" ]; then
  case "$ARCH" in
    amd64) ZLINUX_DIR="linux-x86_64"; NFQWS2_SHA=4b2e7811b1f69968792702dc69a9b899055d42ac3195738fe2476cade6811936 ;;
    arm64) ZLINUX_DIR="linux-arm64";  NFQWS2_SHA=adfab62bed1d16c8994968413efbfabef399eca09f6f542466d44857eb2f0484 ;;
    *) fail "nfqws2: no pinned zapret2 $ZAPRET_VERSION binary for linux/$ARCH" ;;
  esac
  step "nfqws2 (zapret2 $ZAPRET_VERSION, $ZLINUX_DIR)"
  fetch_verified bol-van/zapret2 "$ZAPRET_VERSION" "zapret2-$ZAPRET_VERSION.zip" bin/zapret2.zip
  rm -rf bin/zapret2-tmp && mkdir -p bin/zapret2-tmp
  unzip -qo bin/zapret2.zip -d bin/zapret2-tmp
  NFQWS2_SRC="bin/zapret2-tmp/zapret2-$ZAPRET_VERSION/binaries/$ZLINUX_DIR/nfqws2"
  got=$(sha256sum "$NFQWS2_SRC" | cut -d' ' -f1)
  [ "$got" = "$NFQWS2_SHA" ] || { rm -rf bin/zapret2-tmp bin/zapret2.zip; fail "nfqws2 does not match its SHA-256 (expected $NFQWS2_SHA, got $got)"; }
  mv "$NFQWS2_SRC" bin/nfqws2
  chmod 0755 bin/nfqws2
  rm -rf bin/zapret2-tmp bin/zapret2.zip
  ok "bin/nfqws2"
fi

# ── geo data and rule-sets (OS-independent) ──────────────────────────────────
# Skipped when already present: these are the offline baseline the app falls back
# to when the upstreams are blocked, and they change rarely. Delete a file to
# force a refresh.
geo() {
  dest="bin/$1"; url="$2"
  if [ -s "$dest" ]; then printf '  ..  %s (present)\n' "$dest"; return 0; fi
  fetch "$url" "$dest"
  ok "$dest"
}

step "geo data"
geo geoip.dat   "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
geo geosite.dat "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"

SING_GEOIP=https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set
SING_GEOSITE=https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set
geo geoip-ru.srs   "$SING_GEOIP/geoip-ru.srs"
geo geoip-cn.srs   "$SING_GEOIP/geoip-cn.srs"
geo geoip-ir.srs   "$SING_GEOIP/geoip-ir.srs"
geo geoip-kz.srs   "$SING_GEOIP/geoip-kz.srs"
geo geosite-ru.srs "$SING_GEOSITE/geosite-category-ru.srs"
geo geosite-cn.srs "$SING_GEOSITE/geosite-cn.srs"
geo geosite-ir.srs "$SING_GEOSITE/geosite-category-ir.srs"

RUNET=https://raw.githubusercontent.com/runetfreedom
geo geosite-ru-blocked.srs "$RUNET/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-ru-blocked.srs"
geo geoip-ru-blocked.srs   "$RUNET/russia-v2ray-rules-dat/release/sing-box/rule-set-geoip/geoip-ru-blocked.srs"
geo geosite-ru-blocked.dat "$RUNET/russia-blocked-geosite/release/geosite-ru-only.dat"
geo geoip-ru-blocked.dat   "$RUNET/russia-blocked-geoip/release/ru-blocked.dat"
geo gfw.txt "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/gfw.txt"

printf '\n  done: engines for %s/%s + geo data in bin/\n' "$OS" "$ARCH"
