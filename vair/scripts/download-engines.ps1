# download-engines.ps1 - fetch the proxy engines + geo databases + RU rule-sets
# into vair\bin\ so `wails3 build` can //go:embed them. The binaries are NOT committed
# to the repository (they are large and update independently); run this once
# before building:
#
#     powershell -ExecutionPolicy Bypass -File scripts\download-engines.ps1
#
# The engine versions are pinned below, each archive with its SHA-256: a build
# gets the engines the release was tested with, byte for byte, and a download
# that differs - a re-uploaded asset, a damaged transfer - stops the script
# instead of ending up inside Vair.exe. "Latest" used to be the default, and for
# Xray-core it meant the newest release NOT marked pre-release, which could be
# months behind the one carrying a security fix.
#
# Another version: -XrayVersion vX.Y.Z / -SingboxVersion vX.Y.Z /
# -ZapretVersion vX.Y.Z. Its archive is checked against the SHA-256 GitHub lists
# for the release asset; when that cannot be read the script stops. The geo/RU
# URLs mirror the ones the app itself refreshes from at runtime (see
# core/ruleset.go); files already in bin\ are kept unless -RefreshGeo is given.

param(
    [string]$XrayVersion    = "",
    [string]$SingboxVersion = "",
    [string]$ZapretVersion  = "",
    [switch]$RefreshGeo
)

$ErrorActionPreference = "Stop"
# Windows PowerShell 5.1 redraws Invoke-WebRequest's progress bar for every
# chunk, which slows a 30 MB download down several times over.
$ProgressPreference = "SilentlyContinue"
# The script lives in scripts\; everything below works from vair\.
Set-Location (Split-Path -Parent $PSScriptRoot)

# The versions a release ships with, and the SHA-256 of each archive as GitHub
# lists it for the asset. Update both together, after testing the new engine.
#
# From 26.9 xray refuses to start a VLESS outbound with no TLS and no VLESS
# encryption, or a Trojan outbound without TLS, to a public address ("vless
# without TLS or other encryption is prohibited"). Such configurations are
# common in subscriptions; they run on sing-box (internal/enginecfg/plaintext.go), so the
# pin is no longer held below 26.9. 26.10.21 dropped root certificates whose
# keys were broken, 26.10.31 turned MPTCP off by default.
#
# The same pins are in download-engines.sh; scripts/enginepins checks that the
# two scripts agree.
$PinnedXray    = "v26.12.22"
$PinnedSingbox = "v1.14.12"
# zapret2 (bol-van): winws2, the DPI engine, with its runtime.
$PinnedZapret  = "v1.0.9"
$PinnedSha256 = @{
    "XTLS/Xray-core/v26.12.22/Xray-windows-64.zip"                 = "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d"
    "SagerNet/sing-box/v1.14.12/sing-box-1.14.12-windows-amd64.zip" = "9ac21f14aa2b5e7c9f93109959403fcdbce16932af774e134c34f0ee0da89a47"
    "bol-van/zapret2/v1.0.9/zapret2-v1.0.9.zip"                     = "e0c9bcc6044e285717bab15a2d32f9cb2ea1c266f51bcea03277d6509e47789f"
}
# The files winws2 needs.
$WinwsFiles = "winws2.exe", "cygwin1.dll", "WinDivert.dll", "WinDivert64.sys"

# TLS 1.2 and newer only: Windows PowerShell 5.1 offers 1.0 and 1.1 by default.
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    [Net.ServicePointManager]::SecurityProtocol = `
        [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
} catch {}

function Step { Write-Host "  >>  $args" -ForegroundColor Cyan }
function OK   { Write-Host "  OK  $args" -ForegroundColor Green }
function Fail { Write-Host "  ER  $args" -ForegroundColor Red; exit 1 }

New-Item -ItemType Directory -Force -Path "bin" | Out-Null

function Download-File {
    param([string]$Url, [string]$Dest)
    Write-Host "      $Url" -ForegroundColor DarkGray
    # Retry a few times (transient CDN blips), then fall back to WebClient.
    for ($i = 1; $i -le 4; $i++) {
        try {
            Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing `
                -Headers @{ "User-Agent" = "vair-build" } -TimeoutSec 300
            return
        } catch {
            if ($i -eq 4) {
                Write-Host "      retrying with WebClient..." -ForegroundColor DarkGray
                (New-Object System.Net.WebClient).DownloadFile($Url, $Dest)
                return
            }
            Start-Sleep -Seconds ([Math]::Min(10, $i * 2))
        }
    }
}

# Expected-Sha256 is the pinned hash for a release asset, or, for a version
# that is not pinned, the one GitHub lists for it. "" means nothing to check
# against, which the caller treats as a failure.
function Expected-Sha256 {
    param([string]$Repo, [string]$Tag, [string]$Asset)
    $key = "$Repo/$Tag/$Asset"
    if ($PinnedSha256.ContainsKey($key)) { return $PinnedSha256[$key] }
    try {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" `
            -Headers @{ "User-Agent" = "vair-build" } -TimeoutSec 120
    } catch {
        return ""
    }
    $a = $rel.assets | Where-Object { $_.name -eq $Asset } | Select-Object -First 1
    if (-not $a -or -not $a.digest -or -not $a.digest.StartsWith("sha256:")) { return "" }
    return $a.digest.Substring(7)
}

# Expand-Fresh unpacks an archive into an empty folder: one a stopped run left
# behind still held the files of the version before.
function Expand-Fresh {
    param([string]$Zip, [string]$Dir)
    if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
    Expand-Archive -Path $Zip -DestinationPath $Dir
}

# Fetch-Verified downloads a release asset and stops the script unless its
# SHA-256 is the expected one.
function Fetch-Verified {
    param([string]$Repo, [string]$Tag, [string]$Asset, [string]$Dest)
    $want = Expected-Sha256 $Repo $Tag $Asset
    if (-not $want) { Fail "no SHA-256 to check $Asset ($Repo $Tag) against - pin it in this script" }
    Download-File "https://github.com/$Repo/releases/download/$Tag/$Asset" $Dest
    $got = (Get-FileHash -Algorithm SHA256 -Path $Dest).Hash.ToLowerInvariant()
    if ($got -ne $want.ToLowerInvariant()) {
        Remove-Item $Dest -Force
        Fail "$Asset does not match its SHA-256 (expected $want, got $got)"
    }
    OK "$Asset SHA-256 checked"
}

# -- xray-core (zip -> xray.exe) -----------------------------------------------
Step "xray-core..."
if (-not $XrayVersion) { $XrayVersion = $PinnedXray }
OK "version $XrayVersion"
$zip = "bin\xray.zip"
Fetch-Verified "XTLS/Xray-core" $XrayVersion "Xray-windows-64.zip" $zip
Expand-Fresh $zip "bin\xray-tmp"
Copy-Item "bin\xray-tmp\xray.exe" "bin\xray.exe" -Force
Remove-Item "bin\xray-tmp" -Recurse -Force; Remove-Item $zip -Force
OK "bin\xray.exe"

# -- sing-box (zip -> sing-box.exe) --------------------------------------------
Step "sing-box..."
if (-not $SingboxVersion) { $SingboxVersion = $PinnedSingbox }
OK "version $SingboxVersion"
$sbVer = $SingboxVersion.TrimStart("v")
$zip = "bin\sing-box.zip"
Fetch-Verified "SagerNet/sing-box" $SingboxVersion "sing-box-$sbVer-windows-amd64.zip" $zip
Expand-Fresh $zip "bin\sb-tmp"
Copy-Item "bin\sb-tmp\sing-box-$sbVer-windows-amd64\sing-box.exe" "bin\sing-box.exe" -Force
Remove-Item "bin\sb-tmp" -Recurse -Force; Remove-Item $zip -Force
OK "bin\sing-box.exe"

# -- winws2, the DPI engine (zip -> winws2.exe, cygwin1.dll, WinDivert) --------
# One zapret2 zip carries every platform's binaries, and its SHA-256 covers them;
# the windows-x86_64 set is taken.
Step "winws2..."
if (-not $ZapretVersion) { $ZapretVersion = $PinnedZapret }
OK "zapret2 $ZapretVersion"
$zip = "bin\zapret2.zip"
Fetch-Verified "bol-van/zapret2" $ZapretVersion "zapret2-$ZapretVersion.zip" $zip
Expand-Fresh $zip "bin\zapret2-tmp"
$zdir = "bin\zapret2-tmp\zapret2-$ZapretVersion\binaries\windows-x86_64"
foreach ($name in $WinwsFiles) { Copy-Item (Join-Path $zdir $name) "bin\$name" -Force }
Remove-Item "bin\zapret2-tmp" -Recurse -Force; Remove-Item $zip -Force
OK "bin\winws2.exe + cygwin1.dll + WinDivert.dll + WinDivert64.sys"

# -- geo databases + RU rule-sets (URLs mirror core/ruleset.go) --------
$files = @(
    @{ n = "geoip.dat";              u = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat" }
    @{ n = "geosite.dat";            u = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat" }
    @{ n = "geosite-ru.srs";         u = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs" }
    @{ n = "geoip-ru.srs";           u = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs" }
    @{ n = "geosite-ru-blocked.srs"; u = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-ru-blocked.srs" }
    @{ n = "geoip-ru-blocked.srs";   u = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geoip/geoip-ru-blocked.srs" }
    @{ n = "geosite-ru-blocked.dat"; u = "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geosite/release/geosite-ru-only.dat" }
    @{ n = "geoip-ru-blocked.dat";   u = "https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/ru-blocked.dat" }
    @{ n = "geosite-cn.srs";         u = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs" }
    @{ n = "geoip-cn.srs";           u = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs" }
    @{ n = "geosite-ir.srs";         u = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ir.srs" }
    @{ n = "geoip-ir.srs";           u = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs" }
    @{ n = "geoip-kz.srs";           u = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-kz.srs" }
    @{ n = "gfw.txt";                u = "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/gfw.txt" }
)
# The newest is taken, so there is no SHA-256 to hold a file to: it only has to
# be the kind of file its name says. It gets its name once it is whole - a
# download cut off half-way used to stay in bin\ as "present" and go into the
# build.
function Test-Geo {
    param([string]$Name, [string]$Path)
    $b = [byte[]](Get-Content -Path $Path -Encoding Byte -TotalCount 3)
    if (-not $b -or $b.Length -lt 3) { return $false }
    if ($Name.EndsWith(".srs")) { return ($b[0] -eq 0x53 -and $b[1] -eq 0x52 -and $b[2] -eq 0x53) } # "SRS"
    if ($Name.EndsWith(".dat")) { return ($b[0] -eq 0x0a) } # the first field of a geoip or geosite list
    return ($b[0] -ne 0x3c) # "<", a web page
}
foreach ($f in $files) {
    $dest = "bin\" + $f.n
    if (-not $RefreshGeo -and (Test-Path $dest) -and (Get-Item $dest).Length -gt 0) {
        Write-Host ("  ..  " + $dest + " (present)") -ForegroundColor DarkGray
        continue
    }
    Step $f.n
    Download-File $f.u "$dest.part"
    if (-not (Test-Geo $f.n "$dest.part")) { Remove-Item "$dest.part" -Force; Fail "$($f.u) is not the file $($f.n) has to be" }
    Move-Item "$dest.part" $dest -Force
    OK $dest
}

Write-Host ""
OK "All engines are in bin\ - now run:  wails3 build"
