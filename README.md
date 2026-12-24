# Vair

**Русский** | [English](README_EN.md) | [فارسی](README_FA.md) | [中文](README_ZH.md)

[![Release](https://img.shields.io/github/v/release/lm705/vair?label=Release)](https://github.com/lm705/vair/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/lm705/vair/total?label=Downloads&logo=github)](https://github.com/lm705/vair/releases)
[![Latest version downloads](https://img.shields.io/github/downloads/lm705/vair/latest/total?label=Latest%20version)](https://github.com/lm705/vair/releases/latest)
[![Stars](https://img.shields.io/github/stars/lm705/vair?style=flat&label=Stars)](https://github.com/lm705/vair)
[![License](https://img.shields.io/github/license/lm705/vair?label=License)](LICENSE)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-blue)<br>
[![Telegram](https://img.shields.io/badge/Telegram-vair705-26A5E4?logo=telegram&logoColor=white)](https://t.me/vair705)
[![Wiki](https://img.shields.io/badge/Wiki-Guide-6E5494?logo=gitbook&logoColor=white)](https://github.com/lm705/vair/wiki)
[![Codeberg](https://img.shields.io/badge/Mirror-Codeberg-2185D0?logo=codeberg&logoColor=white)](https://codeberg.org/lm705/vair)
[![Tribute](https://img.shields.io/badge/Support-Tribute-EA4AAA?logo=githubsponsors&logoColor=white)](https://t.me/tribute/app?startapp=dXb6)

Vair — VPN-клиент для Windows и Linux со встроенным [zapret](https://github.com/bol-van/zapret2) для обхода DPI.

Поддерживает протоколы **VLESS, VMess, Trojan, Shadowsocks (включая SS2022 и ShadowTLS), Hysteria2, Hysteria, TUIC, AnyTLS, WireGuard и SSH**, а также прокси **SOCKS5, HTTP и HTTPS**. Работает на движках [Xray-core](https://github.com/XTLS/Xray-core) и [sing-box](https://github.com/SagerNet/sing-box).

Vair проверяет задержку, скорость и выходной IP конфигураций. Подключиться можно к любой из них. В режиме **AUTO** программа сама выбирает самую быструю рабочую конфигурацию. Если сервер перестал отвечать, AUTO переключается на другой.

Конфигурации добавляются из подписок, файлов и ссылок. Для начала во вкладке **SOURCES** есть готовый список бесплатных.

[<img src="screenshots/main-window.png" alt="Главное окно Vair: конфигурации разных протоколов с результатами тестов" width="900">](screenshots/main-window.png)

<details>
<summary><b>Ещё скриншоты</b></summary>

<br>

**Панель AUTO: подключение, кандидаты и проверка IP**

[<img src="screenshots/auto-panel.png" alt="Панель AUTO: подключение, кандидаты и проверка IP" width="450">](screenshots/auto-panel.png)

**Панель DPI: обход для выбранных сайтов и стратегия**

[<img src="screenshots/dpi-panel.png" alt="Панель DPI: обход для сайтов включён, выбор сайтов и стратегии" width="360">](screenshots/dpi-panel.png)

**AUTO уходит с сервера, который перестал отвечать (иллюстрация)**

<img src="screenshots/auto-switch.gif" alt="Иллюстрация: AUTO замечает, что сервер не отвечает, и переключается на следующий" width="456">

**Настройки: раздел Tunnel и описание kill-switch**

[<img src="screenshots/settings.png" alt="Настройки, раздел Tunnel, открыто описание kill-switch" width="720">](screenshots/settings.png)

**Панель Connections: какие программы и куда ходят через Vair**

[<img src="screenshots/connections.png" alt="Панель Connections: программы, адреса и трафик через туннель" width="900">](screenshots/connections.png)

**История замеров конфигурации**

[<img src="screenshots/history.png" alt="История замеров: задержка, скорость и последние проверки" width="520">](screenshots/history.png)

</details>

## Обратная связь

- **Ошибки и предложения** — в [**Issues**](https://github.com/lm705/vair/issues), на любом языке. Приложите отчёт для диагностики: **Settings → System → Save diagnostics… / Настройки → Система → Сохранить диагностику…**.
- **Новости, релизы и тестовые сборки** — Telegram-канал [**t.me/vair705**](https://t.me/vair705).
- **Написать лично** — [**t.me/mial705**](https://t.me/mial705).

## Скачать

Все файлы — на странице [**Releases**](https://github.com/lm705/vair/releases/latest). Если GitHub не открывается, последний выпуск есть и на зеркале — [**Codeberg**](https://codeberg.org/lm705/vair/releases/latest).

| Файл | Система | Что это |
|---|---|---|
| `Vair_<версия>_setup.exe` | Windows 10 и 11, 64-бит | Установщик. Ставит программу для всех пользователей и службу Vair: после этого TUN, kill-switch и обход DPI работают без прав администратора. |
| `Vair.exe` | Windows 10 и 11, 64-бит | Портативная версия: без установки, движки внутри. Без установленной службы TUN и обходу DPI нужны права администратора. |
| `vair_<версия>-1_amd64.deb` | Debian 13+, Ubuntu 24.04+, Kali | Пакет со службой Vair и движками. |
| `vair-<версия>-1.x86_64.rpm` | свежая Fedora | То же. |
| `vair-<версия>-1-x86_64.pkg.tar.zst` | Arch | То же. |

```bash
sudo apt install ./vair_*_amd64.deb             # Debian, Ubuntu, Kali
sudo dnf install ./vair-*.x86_64.rpm            # Fedora
sudo pacman -U ./vair-*-x86_64.pkg.tar.zst      # Arch
```

**Требования.** Windows — WebView2 Runtime: в Windows 11 он встроен, а если его нет, установщик поставит его сам. Linux — x86_64, GTK 4.10+ и WebKitGTK 6.0 (Ubuntu 22.04 не подойдёт); обходу DPI нужен `nftables`, пакет рекомендует его к установке. Движки xray, sing-box и обхода DPI (winws2 с WinDivert на Windows, nfqws2 на Linux) входят в комплект.

**Проверка файлов.** Файлы для Windows не подписаны сертификатом, поэтому при первом запуске Windows может показать «Система Windows защитила ваш компьютер» (Windows protected your PC): нажмите «Подробнее» → «Выполнить в любом случае». SHA-256 каждого файла показан на странице релиза на GitHub. Обновление изнутри программы скачивает файл, только если подпись списка обновлений верна, и ставит его, только если совпал SHA-256.

Подробнее — [Установка и запуск](https://github.com/lm705/vair/wiki/Установка-и-запуск).

## Быстрый старт

1. Установите и запустите Vair.
2. Откройте вкладку **SOURCES** и нажмите **RELOAD** — загрузится свежий список конфигураций.
3. Нажмите **PING ALL** или **SPEED ALL** и подключитесь к любой рабочей — или включите **AUTO**, и программа сделает это сама.

Свои конфигурации: скопируйте ссылки и нажмите **Ctrl+V** в окне программы, а для подписки создайте вкладку кнопкой **+** рядом с вкладками и укажите её адрес в настройках вкладки. Подробнее — [Начало работы](https://github.com/lm705/vair/wiki/Начало-работы).

## Возможности

- **Форматы.** TLS и REALITY, параметры ссылок Xray 26, подписки Clash и mihomo, JSON-конфигурации Xray и sing-box.
- **Режимы.** Системный прокси (HTTP/SOCKS) или TUN — весь трафик системы через туннель.
- [**Обход DPI**](https://github.com/lm705/vair/wiki/Обход-DPI) (экспериментальный). Выбранные сайты — Discord, YouTube, другие наборы или свои — открываются напрямую, без VPN. Для подключения к VPN-серверу, которое блокирует провайдер, движок меняет начало соединения: рукопожатие TLS и REALITY, первый пакет QUIC (Hysteria, Hysteria2, TUIC) и рукопожатие WireGuard. Стратегии Flowseal, Zapret GUI и Igareck AntiDPI и их подбор — по сайтам или по пингу серверов.
- [**AUTO**](https://github.com/lm705/vair/wiki/Авто-подключение). Тестирует кандидатов, подключается к самому быстрому рабочему и уходит с сервера, который перестал отвечать.
- [**Тестирование**](https://github.com/lm705/vair/wiki/Тестирование). Задержка, скорость, выходной IP и доступность сервисов через каждый сервер — по одной конфигурации или всей вкладкой. Результаты сохраняются между запусками, у каждой конфигурации есть история замеров.
- **Маршрутизация.** Весь трафик через VPN; всё, кроме сайтов выбранных стран (🇷🇺 🇨🇳 🇮🇷 🇰🇿); только ресурсы, заблокированные в России или в Китае; только выбранные сайты. Свои правила для доменов, IP-адресов, портов, протоколов и приложений, их порядок и правила в JSON, как в Xray.
- [**Цепочки**](https://github.com/lm705/vair/wiki/Цепочки). Подключение через несколько серверов подряд, в том числе через узлы разных движков. Браузерный TLS-отпечаток (uTLS) и Mux.
- [**Соединения**](https://github.com/lm705/vair/wiki/Соединения). Какая программа куда подключается, по какому правилу и сколько трафика; соединения мимо VPN — отдельной таблицей.
- [**Вкладки и источники**](https://github.com/lm705/vair/wiki/Вкладки-и-источники). Подписки по ссылке, файлы и приватные репозитории GitHub, обновление по расписанию, фильтры, свой набор столбцов у каждой вкладки. Списки до ~250 000 конфигураций работают без заметных задержек.
- **Доступ с телефона.** Прокси для устройств в локальной сети и [управление программой с телефона](https://github.com/lm705/pc-vpn-to-phone).
- **Отчёт для диагностики.** Один zip-файл с тем, что нужно для разбора проблемы; адреса серверов и сайтов в нём заменены метками, пароли и ключи не попадают.
- **Прочее.** QR-коды, создание конфигураций вручную, автозапуск, тёмная и светлая темы со своими цветами и фоновой картинкой, интерфейс на русском и английском.

### Windows и Linux

|  | Windows | Linux |
|---|:---:|:---:|
| PROXY и TUN | ✓ | ✓ |
| TUN Kill-switch и защита от утечек DNS | ✓ | ✓ |
| Проверка утечек после подключения | ✓ | ✓ |
| PROXY Kill-switch | ✓ | |
| Постоянный kill-switch (блокировка остаётся после закрытия программы и перезагрузки) | ✓ | |
| Обход DPI для сайтов | ✓ | ✓ |
| Обход DPI для VPN-серверов: TLS и REALITY, QUIC, WireGuard | ✓ | ✓ |
| Работа без прав администратора (через службу Vair) | ✓ | ✓ |
| Портативная версия | ✓ | |
| Отчёт для диагностики | ✓ | ✓ |

## Документация

[**Wiki**](https://github.com/lm705/vair/wiki) — полное руководство. Чаще всего нужны:

- [Начало работы](https://github.com/lm705/vair/wiki/Начало-работы)
- [Режимы подключения](https://github.com/lm705/vair/wiki/Режимы-подключения)
- [Настройки](https://github.com/lm705/vair/wiki/Настройки)
- [Обход DPI](https://github.com/lm705/vair/wiki/Обход-DPI)
- [Известные проблемы](https://github.com/lm705/vair/wiki/Известные-проблемы) и [FAQ](https://github.com/lm705/vair/wiki/FAQ)
- 📱 [Как пользоваться VPN этого ПК на телефоне](https://github.com/lm705/pc-vpn-to-phone) — раздача по Wi-Fi и доступ из любой точки через Tailscale

## vless_alive.txt и all_alive.txt

Список бесплатных VLESS-конфигураций, работающих на территории России.

Актуальные файлы: [vless_alive.txt](https://raw.githubusercontent.com/lm705/vair/main/vless_alive.txt), [all_alive.txt](https://raw.githubusercontent.com/lm705/vair/main/all_alive.txt).

Предзагружен во вкладку **SOURCES** программы. Кнопка **RELOAD** подгружает свежую версию файла.

`all_alive.txt` отличается тем, что в нём собраны конфигурации всех протоколов: VLESS, VMess, Trojan, Shadowsocks, Hysteria2 и TUIC.

Конфигурации обновляются каждый час, проходя автоматическую проверку на доступность и скорость на сервере в одном из самых глухих в плане блокировок регионов России. Недоступные и медленные конфигурации отфильтровываются. Большинство конфигураций работоспособны на момент обновления.

> ⚠️ **С 19 октября 2026 года список перестаёт обновляться каждый час.** Я сменил местоположение (и вам рекомендую — времени меньше, чем кажется), поэтому больше не могу поддерживать регулярное обновление. Список продолжит обновлять другой человек — по мере свободного времени, без расписания. Проверка на доступность и скорость сохраняется, но конфигурации могут быть менее свежими, чем раньше, поэтому имеет смысл добавить и свои источники.

Конфигурации собираются из открытых источников. Сбор и автоматическая проверка выполняются скриптом [vair-collector](https://github.com/lm705/vair-collector).

Страна в названии может отличаться от выходного IP.

## Благодарности

**Движки**

* [Xray-core](https://github.com/XTLS/Xray-core) — движок прокси.
* [sing-box](https://github.com/SagerNet/sing-box) — туннель TUN и протоколы, которых нет в Xray.
* [zapret2](https://github.com/bol-van/zapret2) (bol-van) — движок обхода DPI: winws2 на Windows и nfqws2 на Linux.
* [WinDivert](https://github.com/basil00/WinDivert) — перехват пакетов для winws2; [Cygwin](https://cygwin.com/) — среда, на которой собран winws2.

**Обход DPI: стратегии, списки и идеи**

* [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) (Flowseal) — стратегии для сайтов и для серверов QUIC и WireGuard.
* [Zapret GUI](https://git.zapret.moe/zapretdiscordyoutube/zapretgui) (loop-uh, censorliber) — стратегии и списки сайтов.
* [Igareck AntiDPI](https://github.com/igareck/anti-dpi-for-russia) (Igor Krauch) — идея обхода DPI для подключения к VPN-серверу и стратегии для него.

**Базы для маршрутизации**

* [v2fly/geoip](https://github.com/v2fly/geoip) и [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — `geoip.dat` и `geosite.dat`.
* [SagerNet/sing-geoip](https://github.com/SagerNet/sing-geoip) и [SagerNet/sing-geosite](https://github.com/SagerNet/sing-geosite) — наборы правил по странам.
* [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat), [russia-blocked-geosite](https://github.com/runetfreedom/russia-blocked-geosite) и [russia-blocked-geoip](https://github.com/runetfreedom/russia-blocked-geoip) — списки ресурсов, заблокированных в России.
* [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) — список ресурсов, заблокированных в Китае.

**Интерфейс и библиотеки**

* [Wails](https://github.com/wailsapp/wails) — окно программы на Go и WebView.
* [React](https://react.dev/), [Vite](https://vite.dev/) и [TanStack Virtual](https://github.com/TanStack/virtual) — интерфейс и таблица на сотни тысяч строк.
* [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) — SQLite на чистом Go.
* [gozxing](https://github.com/makiuchi-d/gozxing) и [go-qrcode](https://github.com/skip2/go-qrcode) — чтение и создание QR-кодов.
* [go-yaml](https://github.com/go-yaml/yaml) — подписки Clash и mihomo.
* [go-winio](https://github.com/microsoft/go-winio), [go-ole](https://github.com/go-ole/go-ole) и [godbus](https://github.com/godbus/dbus) — связь со службой Windows, брандмауэр Windows, трей и уведомления на Linux.
* [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) — шрифт; флаги стран — [Twemoji](https://github.com/jdecked/twemoji) через [country-flag-emoji-polyfill](https://github.com/talkjs/country-flag-emoji-polyfill).
* [Inno Setup](https://jrsoftware.org/isinfo.php) — установщик для Windows; [nFPM](https://github.com/goreleaser/nfpm) — пакеты для Linux.

**Идеи**

* [Mullvad VPN](https://github.com/mullvad/mullvadvpn-app) — проверка утечек после подключения и то, как ставить фильтры Windows Filtering Platform одной транзакцией (так же делают [WireGuard для Windows](https://git.zx2c4.com/wireguard-windows/) и [Tailscale](https://github.com/tailscale/tailscale)).

## Поддержка

- [**Tribute**](https://t.me/tribute/app?startapp=dXb6) — в Telegram
- [**DALINK**](https://dalink.to/lm705) (для отображения валюты RUB заходите без VPN)

| Сеть | Адрес |
|---|---|
| ERC20 (USDT, ETH) | `0x37072eb42019a258a801df002e5c8d5542709165` |
| TRC20 (USDT) | `TGz3wkGFL7PNjSoxpDnM5WgXEvod3qfz3k` |
| SOL (USDT) | `F7pVS8N74ARDJYmiTqFeViRVHZhXJ8toJsxyrmWstfmi` |
| TON (USDT, TON) | `UQBxGaG0hBVKarg6TJVaqvCN0hOFAodQjnCZ9rdnUaWxcbDV` |
| BTC | `18X54xGMxqNW7zfJikLm7yQMpKpP94uVJ2` |

Информация о "платежных" адресах размещена в ознакомительных целях.

## Лицензия и дисклеймер

Vair распространяется по лицензии [GPL-3.0](LICENSE).

Программа предоставляется «как есть» (*as is*), без каких-либо явных или подразумеваемых гарантий.

Программа является техническим инструментом для работы с сетевыми протоколами. **Это не реклама, не продвижение и не предоставление VPN-услуг.** Программа не является VPN-провайдером, не содержит собственных серверов и не оказывает услуг по обеспечению доступа к заблокированным ресурсам.

Файлы `vless_alive.txt` и `all_alive.txt` содержат конфигурации, собранные из открытых источников в сети Интернет. Автор не является владельцем, оператором и не контролирует серверы, указанные в конфигурациях. Доступность, безопасность и конфиденциальность при использовании этих серверов не гарантируется.

Пользователь самостоятельно несёт полную ответственность за соблюдение законодательства своей юрисдикции при использовании данного ПО.

## Статистика репозитория

<a href="https://www.star-history.com/?repos=lm705%2Fvair&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=lm705/vair&type=date&theme=dark&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=lm705/vair&type=date&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=lm705/vair&type=date&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
 </picture>
</a>
