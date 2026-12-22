# Vair

[Русский](README.md) | [English](README_EN.md) | **فارسی** | [中文](README_ZH.md)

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

> ⚠️ این ترجمه توسط هوش مصنوعی انجام شده و ممکن است نادقیق باشد. نسخهٔ [روسی](README.md) مرجع اصلی است.

Vair یک کلاینت VPN برای Windows و Linux با [zapret](https://github.com/bol-van/zapret2) داخلی برای عبور از DPI است.

از پروتکل‌های **VLESS، VMess، Trojan، Shadowsocks (شامل SS2022 و ShadowTLS)، Hysteria2، Hysteria، TUIC، AnyTLS، WireGuard و SSH** و همچنین پروکسی‌های **SOCKS5، HTTP و HTTPS** پشتیبانی می‌کند. بر پایهٔ موتورهای [Xray-core](https://github.com/XTLS/Xray-core) و [sing-box](https://github.com/SagerNet/sing-box) کار می‌کند.

Vair تأخیر، سرعت و IP خروجی پیکربندی‌ها را بررسی می‌کند. می‌توانید به هر کدام از آن‌ها وصل شوید. در حالت **AUTO** برنامه خودش سریع‌ترین پیکربندی سالم را انتخاب می‌کند. اگر سرور دیگر پاسخ ندهد، AUTO به سرور دیگری سوئیچ می‌کند.

پیکربندی‌ها از اشتراک‌ها، فایل‌ها و لینک‌ها اضافه می‌شوند. برای شروع، در تب **SOURCES** فهرست آماده‌ای از پیکربندی‌های رایگان وجود دارد.

> ℹ️ **توجه:** این فهرست داخلی فقط **در خاک روسیه** جمع‌آوری و آزمایش می‌شود، بنابراین ممکن است در کشور شما کار نکند. در این صورت اشتراک‌ها و پیکربندی‌های خودتان را اضافه کنید — همهٔ امکانات زیر با آن‌ها هم دقیقاً به همین شکل کار می‌کند.

[<img src="screenshots/main-window.png" alt="پنجرهٔ اصلی Vair: پیکربندی‌های پروتکل‌های مختلف با نتایج آزمایش" width="900">](screenshots/main-window.png)

<details>
<summary><b>تصاویر بیشتر</b></summary>

<br>

**پنل AUTO: اتصال، گزینه‌ها و بررسی IP**

[<img src="screenshots/auto-panel.png" alt="پنل AUTO: اتصال، گزینه‌ها و بررسی IP" width="450">](screenshots/auto-panel.png)

**پنل DPI: عبور از DPI برای سایت‌های انتخابی و استراتژی**

[<img src="screenshots/dpi-panel.png" alt="پنل DPI: عبور برای سایت‌ها روشن است، انتخاب سایت‌ها و استراتژی" width="360">](screenshots/dpi-panel.png)

**AUTO از سروری که دیگر پاسخ نمی‌دهد جدا می‌شود (تصویر نمایشی)**

<img src="screenshots/auto-switch.gif" alt="تصویر نمایشی: AUTO متوجه می‌شود سرور پاسخ نمی‌دهد و به گزینهٔ بعدی می‌رود" width="456">

**تنظیمات: بخش Tunnel و توضیح kill-switch**

[<img src="screenshots/settings.png" alt="تنظیمات، بخش Tunnel، با توضیح باز kill-switch" width="720">](screenshots/settings.png)

**پنل Connections: کدام برنامه‌ها از طریق Vair به کجا وصل می‌شوند**

[<img src="screenshots/connections.png" alt="پنل Connections: برنامه‌ها، مقصدها و ترافیک از طریق تونل" width="900">](screenshots/connections.png)

**تاریخچهٔ اندازه‌گیری‌های یک پیکربندی**

[<img src="screenshots/history.png" alt="تاریخچهٔ اندازه‌گیری: تأخیر، سرعت و آخرین بررسی‌ها" width="520">](screenshots/history.png)

</details>

## بازخورد

- **اشکالات و پیشنهادها** — در [**Issues**](https://github.com/lm705/vair/issues)، به هر زبانی. گزارش عیب‌یابی را پیوست کنید: **Settings → System → Save diagnostics…**.
- **اخبار، نسخه‌ها و نسخه‌های آزمایشی** — کانال تلگرام [**t.me/vair705**](https://t.me/vair705) *(به زبان روسی)*.
- **تماس مستقیم** — [**t.me/mial705**](https://t.me/mial705).

## دانلود

همهٔ فایل‌ها در صفحهٔ [**Releases**](https://github.com/lm705/vair/releases/latest) هستند. اگر GitHub باز نمی‌شود، آخرین نسخه در سایت آینه هم هست: [**Codeberg**](https://codeberg.org/lm705/vair/releases/latest).

| فایل | سیستم | توضیح |
|---|---|---|
| `Vair_<version>_setup.exe` | ویندوز ۱۰ و ۱۱، ۶۴ بیتی | نصب‌کننده. برنامه را برای همهٔ کاربران همراه با سرویس کمکی نصب می‌کند: پس از آن TUN، kill-switch و عبور از DPI بدون دسترسی مدیر کار می‌کنند. |
| `Vair.exe` | ویندوز ۱۰ و ۱۱، ۶۴ بیتی | نسخهٔ قابل حمل: بدون نصب، موتورها داخل آن هستند. اگر سرویس نصب نشده باشد، TUN و عبور از DPI به دسترسی مدیر نیاز دارند. |
| `vair_<version>-1_amd64.deb` | Debian 13+، Ubuntu 24.04+، Kali | بسته همراه با سرویس کمکی و موتورها. |
| `vair-<version>-1.x86_64.rpm` | نسخه‌های جدید Fedora | همان. |
| `vair-<version>-1-x86_64.pkg.tar.zst` | Arch | همان. |

```bash
sudo apt install ./vair_*_amd64.deb             # Debian, Ubuntu, Kali
sudo dnf install ./vair-*.x86_64.rpm            # Fedora
sudo pacman -U ./vair-*-x86_64.pkg.tar.zst      # Arch
```

**پیش‌نیازها.** ویندوز — WebView2 Runtime: در ویندوز ۱۱ از پیش وجود دارد و اگر نباشد، نصب‌کننده آن را نصب می‌کند. لینوکس — x86_64، GTK 4.10+ و WebKitGTK 6.0 (Ubuntu 22.04 مناسب نیست)؛ عبور از DPI به `nftables` نیاز دارد که بسته نصب آن را توصیه می‌کند. موتورهای xray، sing-box و عبور از DPI (winws2 همراه WinDivert در Windows، و nfqws2 در Linux) همراه برنامه ارائه می‌شوند.

**بررسی فایل‌ها.** فایل‌های ویندوز با گواهی امضا نشده‌اند، به همین دلیل ممکن است ویندوز در اولین اجرا پیام «Windows protected your PC» را نشان دهد: روی «More info» و سپس «Run anyway» کلیک کنید. SHA-256 هر فایل در صفحهٔ انتشار در GitHub نمایش داده می‌شود. به‌روزرسانی از داخل برنامه فایل را فقط وقتی دانلود می‌کند که امضای فهرست به‌روزرسانی معتبر باشد، و فقط وقتی نصب می‌کند که SHA-256 آن مطابقت داشته باشد.

اطلاعات بیشتر در [نصب و اجرا](https://github.com/lm705/vair/wiki/Установка-и-запуск) *(به زبان روسی)*.

## شروع سریع

1. Vair را نصب و اجرا کنید.
2. تب **SOURCES** را باز کنید و **RELOAD** را بزنید — فهرست تازهٔ پیکربندی‌ها دریافت می‌شود.
3. **PING ALL** یا **SPEED ALL** را بزنید و به هر پیکربندی سالمی وصل شوید — یا **AUTO** را روشن کنید تا برنامه خودش این کار را انجام دهد.

پیکربندی‌های خودتان: لینک‌ها را کپی کنید و در پنجرهٔ برنامه **Ctrl+V** را بزنید؛ برای اشتراک، با دکمهٔ **+** کنار تب‌ها یک تب بسازید و آدرس اشتراک را در تنظیمات تب وارد کنید. اطلاعات بیشتر در [شروع کار](https://github.com/lm705/vair/wiki/Начало-работы) *(به زبان روسی)*.

## امکانات

- **قالب‌ها.** TLS و REALITY، پارامترهای لینک Xray 26، اشتراک‌های Clash و mihomo، پیکربندی‌های JSON برای Xray و sing-box.
- **حالت‌ها.** پروکسی سیستم (HTTP/SOCKS) یا TUN — همهٔ ترافیک سیستم از طریق تونل.
- [**عبور از DPI**](https://github.com/lm705/vair/wiki/Обход-DPI) (آزمایشی). سایت‌های انتخابی — Discord، YouTube، مجموعه‌های دیگر یا سایت‌های خودتان — مستقیم و بدون VPN باز می‌شوند. برای اتصال به سرور VPN که ارائه‌دهندهٔ اینترنت آن را مسدود می‌کند، موتور آغاز اتصال را تغییر می‌دهد: دست‌دهی TLS و REALITY، نخستین بستهٔ QUIC (Hysteria، Hysteria2، TUIC) و دست‌دهی WireGuard. استراتژی‌های Flowseal، Zapret GUI و Igareck AntiDPI و انتخاب استراتژی با آزمایش سایت‌ها یا پینگ سرورها.
- [**AUTO**](https://github.com/lm705/vair/wiki/Авто-подключение). گزینه‌ها را آزمایش می‌کند، به سریع‌ترین گزینهٔ سالم وصل می‌شود و از سروری که دیگر پاسخ نمی‌دهد جدا می‌شود.
- [**آزمایش**](https://github.com/lm705/vair/wiki/Тестирование). تأخیر، سرعت، IP خروجی و در دسترس بودن سرویس‌ها از طریق هر سرور — برای یک پیکربندی یا کل تب. نتایج بین اجراها حفظ می‌شوند و هر پیکربندی تاریخچهٔ اندازه‌گیری دارد.
- **مسیریابی.** همهٔ ترافیک از طریق VPN؛ همه چیز به جز سایت‌های کشورهای انتخابی (🇷🇺 🇨🇳 🇮🇷 🇰🇿)؛ فقط منابع مسدودشده در روسیه یا چین؛ فقط سایت‌های انتخابی. قوانین سفارشی برای دامنه‌ها، آدرس‌های IP، پورت‌ها، پروتکل‌ها و برنامه‌ها، ترتیب آن‌ها و قوانین JSON به سبک Xray.
- [**زنجیره‌ها**](https://github.com/lm705/vair/wiki/Цепочки). اتصال از طریق چند سرور پشت سر هم، از جمله سرورهایی با موتورهای مختلف. اثر انگشت TLS مرورگر (uTLS) و Mux.
- [**اتصال‌ها**](https://github.com/lm705/vair/wiki/Соединения). کدام برنامه به کجا، با کدام قانون و با چه حجم ترافیکی وصل می‌شود؛ اتصال‌هایی که بدون VPN می‌روند در جدول جداگانه نمایش داده می‌شوند.
- [**تب‌ها و منابع**](https://github.com/lm705/vair/wiki/Вкладки-и-источники). لینک‌های اشتراک، فایل‌ها و مخازن خصوصی GitHub، به‌روزرسانی زمان‌بندی‌شده، فیلترها و مجموعه ستون‌های جداگانه برای هر تب. فهرست‌هایی تا حدود ۲۵۰٬۰۰۰ پیکربندی بدون تأخیر محسوس کار می‌کنند.
- **دسترسی از گوشی.** پروکسی برای دستگاه‌های شبکهٔ محلی و [کنترل برنامه از گوشی](https://github.com/lm705/pc-vpn-to-phone).
- **گزارش عیب‌یابی.** یک فایل zip با آنچه برای بررسی مشکل لازم است؛ آدرس سرورها و سایت‌ها در آن با برچسب جایگزین می‌شوند و رمزها و کلیدها در آن قرار نمی‌گیرند.
- **سایر.** کدهای QR، ساخت دستی پیکربندی، اجرای خودکار، پوسته‌های تیره و روشن با رنگ‌های دلخواه و تصویر پس‌زمینه، رابط کاربری به روسی و انگلیسی.

### Windows و Linux

|  | Windows | Linux |
|---|:---:|:---:|
| PROXY و TUN | ✓ | ✓ |
| TUN Kill-switch و محافظت در برابر نشت DNS | ✓ | ✓ |
| بررسی نشت پس از اتصال | ✓ | ✓ |
| PROXY Kill-switch | ✓ | |
| kill-switch دائمی (مسدودسازی پس از بستن برنامه و راه‌اندازی مجدد باقی می‌ماند) | ✓ | |
| عبور از DPI برای سایت‌ها | ✓ | ✓ |
| عبور از DPI برای سرورهای VPN: TLS و REALITY، QUIC، WireGuard | ✓ | ✓ |
| کار بدون دسترسی مدیر (از طریق سرویس کمکی) | ✓ | ✓ |
| نسخهٔ قابل حمل | ✓ | |
| گزارش عیب‌یابی | ✓ | ✓ |

## مستندات

[**ویکی**](https://github.com/lm705/vair/wiki) راهنمای کامل است *(به زبان روسی)*. صفحه‌هایی که بیشتر به کار می‌آیند:

- [شروع کار](https://github.com/lm705/vair/wiki/Начало-работы)
- [حالت‌های اتصال](https://github.com/lm705/vair/wiki/Режимы-подключения)
- [تنظیمات](https://github.com/lm705/vair/wiki/Настройки)
- [عبور از DPI](https://github.com/lm705/vair/wiki/Обход-DPI)
- [مشکلات شناخته‌شده](https://github.com/lm705/vair/wiki/Известные-проблемы) و [پرسش‌های متداول](https://github.com/lm705/vair/wiki/FAQ)
- 📱 [نحوه استفاده از VPN این کامپیوتر روی گوشی](https://github.com/lm705/pc-vpn-to-phone) — اشتراک‌گذاری از طریق Wi-Fi و دسترسی از هر جا با Tailscale

## vless_alive.txt و all_alive.txt

فهرستی از پیکربندی‌های رایگان VLESS که در روسیه کار می‌کنند.

فایل‌های به‌روز: [vless_alive.txt](https://raw.githubusercontent.com/lm705/vair/main/vless_alive.txt)، [all_alive.txt](https://raw.githubusercontent.com/lm705/vair/main/all_alive.txt).

این فهرست از پیش در تب **SOURCES** برنامه بارگذاری شده است. دکمه **RELOAD** آخرین نسخه فایل را دریافت می‌کند.

تفاوت `all_alive.txt` در این است که پیکربندی‌های همهٔ پروتکل‌ها را در خود دارد: VLESS، VMess، Trojan، Shadowsocks، Hysteria2 و TUIC.

پیکربندی‌ها هر ساعت به‌روزرسانی می‌شوند و به‌صورت خودکار از نظر دسترس‌پذیری و سرعت روی سروری در یکی از محدودترین مناطق روسیه بررسی می‌شوند. پیکربندی‌های کند یا غیرقابل دسترس حذف می‌شوند. اکثر پیکربندی‌ها در زمان به‌روزرسانی فعال هستند.

> ⚠️ **از ۱۹ اکتبر ۲۰۲۶ این فهرست دیگر هر ساعت به‌روزرسانی نمی‌شود.** محل زندگی من تغییر کرده است (و به شما هم توصیه می‌کنم — زمان کمتر از آن است که به نظر می‌رسد)، به همین دلیل دیگر نمی‌توانم به‌روزرسانی منظم را ادامه دهم. فرد دیگری در وقت آزاد خود و بدون برنامهٔ زمانی مشخص آن را به‌روزرسانی خواهد کرد. بررسی دسترس‌پذیری و سرعت باقی می‌ماند، اما ممکن است پیکربندی‌ها به تازگی گذشته نباشند — بهتر است منابع خودتان را هم اضافه کنید.

پیکربندی‌ها از منابع عمومی و آزاد جمع‌آوری می‌شوند. جمع‌آوری و بررسی خودکار توسط اسکریپت [vair-collector](https://github.com/lm705/vair-collector) انجام می‌شود.

کشور ذکرشده در نام ممکن است با IP خروجی واقعی متفاوت باشد.

## قدردانی

**موتورها**

* [Xray-core](https://github.com/XTLS/Xray-core) — موتور پروکسی.
* [sing-box](https://github.com/SagerNet/sing-box) — تونل TUN و پروتکل‌هایی که Xray ندارد.
* [zapret2](https://github.com/bol-van/zapret2) (bol-van) — موتور عبور از DPI: winws2 در Windows و nfqws2 در Linux.
* [WinDivert](https://github.com/basil00/WinDivert) — دریافت بسته‌ها برای winws2؛ [Cygwin](https://cygwin.com/) — محیطی که winws2 روی آن ساخته شده است.

**عبور از DPI: استراتژی‌ها، فهرست‌ها و ایده‌ها**

* [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) (Flowseal) — استراتژی‌ها برای سایت‌ها و برای سرورهای QUIC و WireGuard.
* [Zapret GUI](https://git.zapret.moe/zapretdiscordyoutube/zapretgui) (loop-uh، censorliber) — استراتژی‌ها و فهرست سایت‌ها.
* [Igareck AntiDPI](https://github.com/igareck/anti-dpi-for-russia) (Igor Krauch) — ایدهٔ عبور از DPI برای اتصال به سرور VPN و استراتژی‌های آن.

**داده‌های مسیریابی**

* [v2fly/geoip](https://github.com/v2fly/geoip) و [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) — `geoip.dat` و `geosite.dat`.
* [SagerNet/sing-geoip](https://github.com/SagerNet/sing-geoip) و [SagerNet/sing-geosite](https://github.com/SagerNet/sing-geosite) — مجموعه‌قوانین بر اساس کشور.
* [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat)، [russia-blocked-geosite](https://github.com/runetfreedom/russia-blocked-geosite) و [russia-blocked-geoip](https://github.com/runetfreedom/russia-blocked-geoip) — فهرست منابع مسدود در روسیه.
* [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) — فهرست منابع مسدود در چین.

**رابط کاربری و کتابخانه‌ها**

* [Wails](https://github.com/wailsapp/wails) — پنجرهٔ برنامه با Go و WebView.
* [React](https://react.dev/)، [Vite](https://vite.dev/) و [TanStack Virtual](https://github.com/TanStack/virtual) — رابط کاربری و جدولی با صدها هزار ردیف.
* [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) — SQLite با Go خالص.
* [gozxing](https://github.com/makiuchi-d/gozxing) و [go-qrcode](https://github.com/skip2/go-qrcode) — خواندن و ساختن کد QR.
* [go-yaml](https://github.com/go-yaml/yaml) — اشتراک‌های Clash و mihomo.
* [go-winio](https://github.com/microsoft/go-winio)، [go-ole](https://github.com/go-ole/go-ole) و [godbus](https://github.com/godbus/dbus) — ارتباط با سرویس Windows، فایروال Windows، آیکون سینی و اعلان‌ها در Linux.
* [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) — فونت؛ پرچم کشورها — [Twemoji](https://github.com/jdecked/twemoji) از طریق [country-flag-emoji-polyfill](https://github.com/talkjs/country-flag-emoji-polyfill).
* [Inno Setup](https://jrsoftware.org/isinfo.php) — نصب‌کنندهٔ Windows؛ [nFPM](https://github.com/goreleaser/nfpm) — بسته‌های Linux.

**ایده‌ها**

* [Mullvad VPN](https://github.com/mullvad/mullvadvpn-app) — بررسی نشت پس از اتصال، و نصب فیلترهای Windows Filtering Platform در یک تراکنش (همان‌طور که [WireGuard برای Windows](https://git.zx2c4.com/wireguard-windows/) و [Tailscale](https://github.com/tailscale/tailscale) هم انجام می‌دهند).

## حمایت مالی

- [**Tribute**](https://t.me/tribute/app?startapp=dXb6) — در تلگرام
- [**DALINK**](https://dalink.to/lm705) (برای نمایش قیمت به روبل، بدون VPN باز کنید)

| شبکه | آدرس |
|---|---|
| ERC20 (USDT, ETH) | `0x37072eb42019a258a801df002e5c8d5542709165` |
| TRC20 (USDT) | `TGz3wkGFL7PNjSoxpDnM5WgXEvod3qfz3k` |
| SOL (USDT) | `F7pVS8N74ARDJYmiTqFeViRVHZhXJ8toJsxyrmWstfmi` |
| TON (USDT, TON) | `UQBxGaG0hBVKarg6TJVaqvCN0hOFAodQjnCZ9rdnUaWxcbDV` |
| BTC | `18X54xGMxqNW7zfJikLm7yQMpKpP94uVJ2` |

اطلاعات آدرس‌های «پرداخت» صرفاً جهت اطلاع‌رسانی ارائه شده است.

## مجوز و سلب مسئولیت

Vair تحت مجوز [GPL-3.0](LICENSE) منتشر می‌شود.

این نرم‌افزار «همان‌طور که هست» (*as is*) ارائه می‌شود، بدون هیچ‌گونه ضمانت صریح یا ضمنی.

این برنامه یک ابزار فنی برای کار با پروتکل‌های شبکه است. **این تبلیغ، ترویج یا ارائه خدمات VPN نیست.** برنامه یک ارائه‌دهنده VPN نیست، سرور اختصاصی ندارد و خدماتی برای دسترسی به منابع مسدودشده ارائه نمی‌دهد.

فایل‌های `vless_alive.txt` و `all_alive.txt` شامل پیکربندی‌هایی هستند که از منابع عمومی اینترنت جمع‌آوری شده‌اند. نویسنده مالک، اپراتور یا کنترل‌کننده سرورهای فهرست‌شده در پیکربندی‌ها نیست. دسترس‌پذیری، امنیت و حریم خصوصی هنگام استفاده از این سرورها تضمین نمی‌شود.

کاربر مسئولیت کامل رعایت قوانین حوزه قضایی خود را در هنگام استفاده از این نرم‌افزار بر عهده دارد.

## آمار مخزن

<a href="https://www.star-history.com/?repos=lm705%2Fvair&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=lm705/vair&type=date&theme=dark&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=lm705/vair&type=date&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=lm705/vair&type=date&legend=top-left&sealed_token=s9Mau_7UPLeko_Ss-eqOe8ikw84z-4uCrMQHEW5p80tUkU11etLD94YMXL309vnuSuOVC--xSK3PZffYkDHUv5Wvfv8irHsn2W6D8NgbQJasCtptbCqpnMyCNbceKc9tV5DGkzozcTxHlkooUzf9pJ-2rKVQ5KFeKz-T79cI3bkcUnYlKKyejM5yuXT1" />
 </picture>
</a>
