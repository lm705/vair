# Vair

[Русский](README.md) | **English** | [فارسی](README_FA.md) | [中文](README_ZH.md)

[![Release](https://img.shields.io/github/v/release/lm705/vair?label=Release)](https://github.com/lm705/vair/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/lm705/vair/total?label=Downloads&logo=github)](https://github.com/lm705/vair/releases)
[![Latest version downloads](https://img.shields.io/github/downloads/lm705/vair/latest/total?label=Latest%20version)](https://github.com/lm705/vair/releases/latest)
[![Stars](https://img.shields.io/github/stars/lm705/vair?style=flat&label=Stars)](https://github.com/lm705/vair)
[![License](https://img.shields.io/github/license/lm705/vair?label=License)](LICENSE)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-blue)<br>
[![Telegram](https://img.shields.io/badge/Telegram-vair705-26A5E4?logo=telegram&logoColor=white)](https://t.me/vair705)
[![Wiki](https://img.shields.io/badge/Wiki-in%20Russian-6E5494?logo=gitbook&logoColor=white)](https://github.com/lm705/vair/wiki)
[![Codeberg](https://img.shields.io/badge/Mirror-Codeberg-2185D0?logo=codeberg&logoColor=white)](https://codeberg.org/lm705/vair)
[![Tribute](https://img.shields.io/badge/Support-Tribute-EA4AAA?logo=githubsponsors&logoColor=white)](https://t.me/tribute/app?startapp=dXb6)

> ⚠️ This is an AI translation and may be inaccurate. The [Russian version](README.md) is the source of truth.

Vair is a VPN client for Windows and Linux with built-in [zapret](https://github.com/bol-van/zapret2) for DPI bypass.

It supports the **VLESS, VMess, Trojan, Shadowsocks (including SS2022 and ShadowTLS), Hysteria2, Hysteria, TUIC, AnyTLS, WireGuard and SSH** protocols, as well as **SOCKS5, HTTP and HTTPS** proxies. It runs on the [Xray-core](https://github.com/XTLS/Xray-core) and [sing-box](https://github.com/SagerNet/sing-box) engines.

Vair tests the latency, speed and exit IP of configurations. You can connect to any of them. In **AUTO** mode the app picks the fastest working configuration itself. If the server stops answering, AUTO switches to another one.

Configurations come from subscriptions, files and links. To get started, the **SOURCES** tab holds a ready list of free ones.

> ℹ️ **Note:** that built-in list is collected and tested **inside Russia only**, so it may not work in your country. In that case add your own subscriptions and configurations — everything below works exactly the same with them.

[<img src="screenshots/main-window.png" alt="Vair main window: configurations of different protocols with test results" width="900">](screenshots/main-window.png)

<details>
<summary><b>More screenshots</b></summary>

<br>

**The AUTO panel: the connection, the candidates and the IP check**

[<img src="screenshots/auto-panel.png" alt="The AUTO panel: the connection, the candidates and the IP check" width="450">](screenshots/auto-panel.png)

**The DPI panel: the bypass for chosen sites and the strategy**

[<img src="screenshots/dpi-panel.png" alt="The DPI panel: the site bypass on, the choice of sites and of the strategy" width="360">](screenshots/dpi-panel.png)

**AUTO leaves a server that stopped answering (illustration)**

<img src="screenshots/auto-switch.gif" alt="Illustration: AUTO notices that a server does not answer and switches to the next one" width="456">

**Settings: the Tunnel section and the kill-switch description**

[<img src="screenshots/settings.png" alt="Settings, the Tunnel section, the kill-switch description open" width="720">](screenshots/settings.png)

**The Connections panel: which programs go where through Vair**

[<img src="screenshots/connections.png" alt="The Connections panel: programs, destinations and traffic through the tunnel" width="900">](screenshots/connections.png)

**A configuration's measurement history**

[<img src="screenshots/history.png" alt="Measurement history: delay, speed and the latest checks" width="520">](screenshots/history.png)

</details>

## Feedback

- **Bugs and suggestions** — in [**Issues**](https://github.com/lm705/vair/issues), in any language. Attach a diagnostics report: **Settings → System → Save diagnostics…**.
- **News, releases and test builds** — the Telegram channel [**t.me/vair705**](https://t.me/vair705) *(in Russian)*.
- **Write to me directly** — [**t.me/mial705**](https://t.me/mial705).

## Download

All files are on the [**Releases**](https://github.com/lm705/vair/releases/latest) page. If GitHub does not open, the latest release is on the mirror too: [**Codeberg**](https://codeberg.org/lm705/vair/releases/latest).

| File | System | What it is |
|---|---|---|
| `Vair_<version>_setup.exe` | Windows 10 and 11, 64-bit | The installer. Installs the program for all users together with the helper service: after that TUN, the kill-switch and the DPI bypass work without administrator rights. |
| `Vair.exe` | Windows 10 and 11, 64-bit | The portable version: no installation, engines inside. Without the installed service, TUN and the DPI bypass need administrator rights. |
| `vair_<version>-1_amd64.deb` | Debian 13+, Ubuntu 24.04+, Kali | A package with the helper service and the engines. |
| `vair-<version>-1.x86_64.rpm` | recent Fedora | The same. |
| `vair-<version>-1-x86_64.pkg.tar.zst` | Arch | The same. |

```bash
sudo apt install ./vair_*_amd64.deb             # Debian, Ubuntu, Kali
sudo dnf install ./vair-*.x86_64.rpm            # Fedora
sudo pacman -U ./vair-*-x86_64.pkg.tar.zst      # Arch
```

**Requirements.** Windows — the WebView2 Runtime: it is built into Windows 11, and the installer adds it when it is missing. Linux — x86_64, GTK 4.10+ and WebKitGTK 6.0 (Ubuntu 22.04 will not do); the DPI bypass needs `nftables`, which the package recommends. The xray, sing-box and DPI bypass engines (winws2 with WinDivert on Windows, nfqws2 on Linux) come with the program.

**Checking the files.** The Windows files are not signed with a certificate, so on the first launch Windows may show “Windows protected your PC”: click “More info” → “Run anyway”. The SHA-256 of each file is shown on the release page on GitHub. An update from inside the program downloads a file only if the signature of the update list is valid, and installs it only if the SHA-256 matches.

More in [Installation and launch](https://github.com/lm705/vair/wiki/Установка-и-запуск) *(in Russian)*.

## Quick start

1. Install and launch Vair.
2. Open the **SOURCES** tab and press **RELOAD** — a fresh list of configurations is fetched.
3. Press **PING ALL** or **SPEED ALL** and connect to any working one — or turn on **AUTO** and the app will do it for you.

Your own configurations: copy the links and press **Ctrl+V** in the program window; for a subscription, create a tab with the **+** button next to the tabs and enter its address in the tab's settings. More in [Getting started](https://github.com/lm705/vair/wiki/Начало-работы) *(in Russian)*.

## Features

- **Formats.** TLS and REALITY, Xray 26 link parameters, Clash and mihomo subscriptions, Xray and sing-box JSON configurations.
- **Modes.** System proxy (HTTP/SOCKS) or TUN — all system traffic through the tunnel.
- [**DPI bypass**](https://github.com/lm705/vair/wiki/Обход-DPI) (experimental). Chosen sites — Discord, YouTube, other sets or your own — open directly, without the VPN. For a connection to a VPN server that the provider blocks, the engine changes the start of the connection: the TLS and REALITY handshake, the first QUIC packet (Hysteria, Hysteria2, TUIC) and the WireGuard handshake. Strategies from Flowseal, Zapret GUI and Igareck AntiDPI, and a picker that tries them on the sites or by pinging the servers.
- [**AUTO**](https://github.com/lm705/vair/wiki/Авто-подключение). Tests the candidates, connects to the fastest working one and leaves a server that stopped answering.
- [**Testing**](https://github.com/lm705/vair/wiki/Тестирование). Latency, speed, exit IP and which services are reachable through each server — one configuration at a time or a whole tab. Results persist between launches, and each configuration has a measurement history.
- **Routing.** All traffic through the VPN; everything except the sites of selected countries (🇷🇺 🇨🇳 🇮🇷 🇰🇿); only resources blocked in Russia or in China; only selected sites. Custom rules for domains, IP addresses, ports, protocols and applications, their order, and rules in JSON the Xray way.
- [**Chains**](https://github.com/lm705/vair/wiki/Цепочки). Connecting through several servers in a row, including servers on different engines. A browser TLS fingerprint (uTLS) and Mux.
- [**Connections**](https://github.com/lm705/vair/wiki/Соединения). Which program connects where, by which rule and with how much traffic; connections that bypass the VPN are in a separate table.
- [**Tabs and sources**](https://github.com/lm705/vair/wiki/Вкладки-и-источники). Subscription links, files and private GitHub repositories, scheduled refresh, filters, and each tab's own set of columns. Lists of up to ~250,000 configurations work without noticeable lag.
- **Phone access.** A proxy for devices on the local network and [controlling the app from a phone](https://github.com/lm705/pc-vpn-to-phone).
- **Diagnostics report.** One zip file with what it takes to sort out a problem; server and site addresses in it are replaced with tokens, and passwords and keys are left out.
- **Other.** QR codes, manual configuration creation, autostart, dark and light themes with your own colours and a background picture, Russian and English interface.

### Windows and Linux

|  | Windows | Linux |
|---|:---:|:---:|
| PROXY and TUN | ✓ | ✓ |
| TUN Kill-switch and DNS leak protection | ✓ | ✓ |
| Leak check after connecting | ✓ | ✓ |
| PROXY Kill-switch | ✓ | |
| Persistent kill-switch (the block stays after the program is closed and after a reboot) | ✓ | |
| DPI bypass for sites | ✓ | ✓ |
| DPI bypass for VPN servers: TLS and REALITY, QUIC, WireGuard | ✓ | ✓ |
| Working without administrator rights (through the helper service) | ✓ | ✓ |
| Portable version | ✓ | |
| Diagnostics report | ✓ | ✓ |

## Documentation

The [**Wiki**](https://github.com/lm705/vair/wiki) is the full manual *(in Russian)*. The pages needed most often:

- [Getting started](https://github.com/lm705/vair/wiki/Начало-работы)
- [Connection modes](https://github.com/lm705/vair/wiki/Режимы-подключения)
- [Settings](https://github.com/lm705/vair/wiki/Настройки)
- [DPI bypass](https://github.com/lm705/vair/wiki/Обход-DPI)
- [Known issues](https://github.com/lm705/vair/wiki/Известные-проблемы) and [FAQ](https://github.com/lm705/vair/wiki/FAQ)
- 📱 [How to use this PC's VPN on your phone](https://github.com/lm705/pc-vpn-to-phone) — sharing over Wi-Fi and access from anywhere via Tailscale

## vless_alive.txt and all_alive.txt

A list of free VLESS configurations that work within Russia.

Up-to-date files: [vless_alive.txt](https://raw.githubusercontent.com/lm705/vair/main/vless_alive.txt), [all_alive.txt](https://raw.githubusercontent.com/lm705/vair/main/all_alive.txt).

Preloaded in the **SOURCES** tab of the application. The **RELOAD** button fetches the latest version of the file.

`all_alive.txt` differs in that it holds configurations of every protocol: VLESS, VMess, Trojan, Shadowsocks, Hysteria2 and TUIC.

Configurations are updated every hour, passing automatic availability and speed checks on a server located in one of the most heavily censored regions of Russia. Unavailable and slow configurations are filtered out. Most configurations are functional at the time of each update.

> ⚠️ **From 19 October 2026 the list is no longer updated hourly.** I have moved (and I recommend the same — there is less time than it seems), so I can no longer keep up a regular schedule. Someone else will keep updating it in their free time, without a fixed cadence. The availability and speed checks stay, but the configurations may be less fresh than before — it is worth adding sources of your own as well.

Configurations are collected from open public sources. Collection and automatic checking are done by the [vair-collector](https://github.com/lm705/vair-collector) script.

The country listed in the name may differ from the actual exit IP.

## Acknowledgements

**Engines**

* [Xray-core](https://github.com/XTLS/Xray-core) — the proxy engine.
* [sing-box](https://github.com/SagerNet/sing-box) — the TUN tunnel and the protocols Xray does not have.
* [zapret2](https://github.com/bol-van/zapret2) (bol-van) — the DPI bypass engine: winws2 on Windows and nfqws2 on Linux.
* [WinDivert](https://github.com/basil00/WinDivert) — packet capture for winws2; [Cygwin](https://cygwin.com/) — the environment winws2 is built on.

**DPI bypass: strategies, lists and ideas**

* [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) (Flowseal) — strategies for sites and for QUIC and WireGuard servers.
* [Zapret GUI](https://git.zapret.moe/zapretdiscordyoutube/zapretgui) (loop-uh, censorliber) — strategies and site lists.
* [Igareck AntiDPI](https://github.com/igareck/anti-dpi-for-russia) (Igor Krauch) — the idea of a DPI bypass for the connection to the VPN server, and the strategies for it.

**Routing data**

* [v2fly/geoip](https://github.com/v2fly/geoip) and [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — `geoip.dat` and `geosite.dat`.
* [SagerNet/sing-geoip](https://github.com/SagerNet/sing-geoip) and [SagerNet/sing-geosite](https://github.com/SagerNet/sing-geosite) — rule sets by country.
* [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat), [russia-blocked-geosite](https://github.com/runetfreedom/russia-blocked-geosite) and [russia-blocked-geoip](https://github.com/runetfreedom/russia-blocked-geoip) — lists of resources blocked in Russia.
* [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) — the list of resources blocked in China.

**Interface and libraries**

* [Wails](https://github.com/wailsapp/wails) — the program window, in Go and WebView.
* [React](https://react.dev/), [Vite](https://vite.dev/) and [TanStack Virtual](https://github.com/TanStack/virtual) — the interface and a table of hundreds of thousands of rows.
* [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) — SQLite in pure Go.
* [gozxing](https://github.com/makiuchi-d/gozxing) and [go-qrcode](https://github.com/skip2/go-qrcode) — reading and making QR codes.
* [go-yaml](https://github.com/go-yaml/yaml) — Clash and mihomo subscriptions.
* [go-winio](https://github.com/microsoft/go-winio), [go-ole](https://github.com/go-ole/go-ole) and [godbus](https://github.com/godbus/dbus) — talking to the Windows service, the Windows firewall, the tray and notifications on Linux.
* [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) — the font; country flags — [Twemoji](https://github.com/jdecked/twemoji) via [country-flag-emoji-polyfill](https://github.com/talkjs/country-flag-emoji-polyfill).
* [Inno Setup](https://jrsoftware.org/isinfo.php) — the Windows installer; [nFPM](https://github.com/goreleaser/nfpm) — the Linux packages.

**Ideas**

* [Mullvad VPN](https://github.com/mullvad/mullvadvpn-app) — the leak check after connecting, and installing Windows Filtering Platform filters in one transaction (as [WireGuard for Windows](https://git.zx2c4.com/wireguard-windows/) and [Tailscale](https://github.com/tailscale/tailscale) also do).

## Support

- [**Tribute**](https://t.me/tribute/app?startapp=dXb6) — in Telegram
- [**DALINK**](https://dalink.to/lm705) (open it without a VPN for prices to show in RUB)

| Network | Address |
|---|---|
| ERC20 (USDT, ETH) | `0x37072eb42019a258a801df002e5c8d5542709165` |
| TRC20 (USDT) | `TGz3wkGFL7PNjSoxpDnM5WgXEvod3qfz3k` |
| SOL (USDT) | `F7pVS8N74ARDJYmiTqFeViRVHZhXJ8toJsxyrmWstfmi` |
| TON (USDT, TON) | `UQBxGaG0hBVKarg6TJVaqvCN0hOFAodQjnCZ9rdnUaWxcbDV` |
| BTC | `18X54xGMxqNW7zfJikLm7yQMpKpP94uVJ2` |

The "payment" address information is provided for informational purposes only.

## License and disclaimer

Vair is distributed under the [GPL-3.0](LICENSE) license.

This software is provided "as is", without any express or implied warranties.

The program is a technical tool for working with network protocols. **This is not advertising, promotion, or provision of VPN services.** The program is not a VPN provider, does not include its own servers, and does not provide services for accessing blocked resources.

The `vless_alive.txt` and `all_alive.txt` files contain configurations collected from publicly available sources on the Internet. The author is not the owner or operator of, and does not control, the servers listed in the configurations. Availability, security, and privacy when using these servers are not guaranteed.

The user bears full and sole responsibility for compliance with the laws of their jurisdiction when using this software.

## Repository statistics

<a href="https://www.star-history.com/?repos=lm705%2Fvair&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=lm705/vair&type=date&theme=dark&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=lm705/vair&type=date&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=lm705/vair&type=date&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
 </picture>
</a>
