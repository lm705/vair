# Устройство Vair

VPN-клиент для Windows и Linux на **Wails v3** (Go) и **React 19 + TypeScript** (Vite).
Движки: **xray-core**, **sing-box** и **zapret2** (`winws2` на Windows, `nfqws2` на Linux).
Пути ниже даны относительно папки `vair/`.

## Слои

```
┌──────────────────────────────────────────────────────────────┐
│ frontend/   React 19 + TS                                    │
│   вызовы ──► frontend/bindings/ (генерирует wails3)          │
│   события ◄── Wails events                                   │
├──────────────────────────────────────────────────────────────┤
│ internal/services/   сервисы-биндинги: тонкие обёртки над core│
│ internal/shell/      окно, трей, автозапуск, vair://, QR,    │
│                      правила брандмауэра, список процессов   │
│ internal/engines/    где лежат движки и куда их распаковать  │
│ internal/remote/     веб-интерфейс (HTTP, SSE, ключ доступа) │
│ internal/link/       ссылки и форматы конфигураций           │
│ internal/enginecfg/  конфигурации xray и sing-box            │
│                      оба без состояния; их импортирует core  │
│ internal/history/    история измерений серверов              │
│ internal/dpi/        обход DPI: пакет стратегий, их подбор,  │
│                      запасной путь; работает через службу    │
├──────────────────────────────────────────────────────────────┤
│ core/   предметная область: конфигурации, подключение, TUN,  │
│         маршрутизация, тесты, АВТО, источники,               │
│         хранилище, диагностика, обновления. О Wails не знает │
├──────────────────────────────────────────────────────────────┤
│ helper/ служба vair-helper: работает от root / SYSTEM,       │
│         поднимает TUN, держит kill-switch и запускает        │
│         движок обхода DPI. core не импортирует               │
└──────────────────────────────────────────────────────────────┘
```

Зависимости идут в одну сторону: `main → services → shell → core`. `core` не знает
об оболочке, платформенный код лежит в файлах `*_windows.go` / `*_linux.go` внутри
своего пакета. `helper/` не зависит ни от чего из перечисленного: всё, что она
линкует, работает с полными правами. С программой она говорит только через
протокол из `helper/api`.

## Где что хранится

| Что | Windows | Linux |
|---|---|---|
| Данные пользователя: `data/configs.db` (SQLite), `tabs.json`, `settings.json` | `%LOCALAPPDATA%\vair\` | `$XDG_DATA_HOME/vair/` (обычно `~/.local/share/vair/`) |
| Движки | `C:\Program Files\Vair\bin\` (ставит установщик) или распакованные из портативного exe | `/usr/lib/vair/bin/` (ставит пакет) |
| Служба | `VairHelper`, LocalSystem; её файлы — в `C:\ProgramData\Vair\` (доступ только SYSTEM и администраторам) | `vair-helper.service` под systemd; сокет доступен личной группе пользователя, который ставил службу, но не группам администраторов |

Копия, поставленная установщиком, никогда не повышает права: всё, что их требует,
делает служба. Портативная копия на компьютере без службы для TUN запускается от
имени администратора. Подробно — [WINDOWS-SERVICE.md](WINDOWS-SERVICE.md).

## Корень `vair/`

| Файл | Назначение |
|---|---|
| `main.go` | Вход: `core.Init`, движки, фоновые циклы, приложение Wails (окно, трей, один экземпляр, `vair://`) |
| `emitter.go` | Передаёт события `core.Events` в окно, веб-интерфейс и меню трея |
| `embed_*.go` | `//go:embed` движков (`bin/`) и пакета стратегий обхода DPI (`bundle/embed/`). Лежат в корне: `//go:embed` не выходит за пределы своей папки |
| `icon_*.go` | То же для иконки |
| `Taskfile.yml`, `build/` | Сборка через `wails3 task …`: установщик Inno Setup (`build/windows/installer/vair.iss`), портативный exe, пакеты deb / rpm / pkg.tar.zst, юниты systemd, профиль AppArmor, правило polkit |

## internal/ — оболочка

| Пакет | Назначение |
|---|---|
| `shell/` | Окно и его рамка, трей, автозапуск, ссылки `vair://`, чтение QR с экрана, правила брандмауэра для веб-интерфейса и раздачи прокси, список процессов, тема окна. Хендлы `App()` / `MainWindow()` живут здесь: они нужны и сервисам, и трею |
| `services/` | По сервису на область: конфигурации, вкладки, подключение, список соединений, тесты, АВТО, обход DPI, проверка доступа к сайтам, настройки, логи, QR, буфер обмена, обновления |
| `engines/` | На Windows распаковывает встроенные движки, на Linux только находит их: их ставит пакет |
| `remote/` | Веб-интерфейс: HTTP-сервер, SSE, вход по ключу |
| `link/` | Конфигурация как её передают друг другу: ссылки всех протоколов (`node.go` и по файлу на протокол), форма правки ↔ ссылка (`serialize.go`), импорт Clash YAML (`clash.go`), свои JSON-конфигурации (`jsonconfig.go`), сравнение серверов (`dedup.go`), проверка сертификата (`certpin.go`), QR (`qr_*.go`). Настроек и состояния программы не знает |
| `subscription/` | Подписки и списки серверов по ссылке: загрузка (`read.go`), содержимое в любом виде — ссылки, base64, JSON, Clash (`subscription.go`), сведения из заголовков и комментариев: название, трафик, срок (`meta.go`). Каким путём идёт запрос, решает вызывающий: он даёт HTTP-клиент |
| `enginecfg/` | Конфигурации, с которыми запускаются xray и sing-box. Функция от серверов и снимка настроек (`options.go`: `Options`, `Session`), который снимает `core`; сама ни настроек, ни состояния не читает. Выбор движка (`engines.go`, `plaintext.go`), сервер (`xray.go`, `singbox_outbounds.go`, `mux.go`), сессия и туннель (`singbox.go`, `tunaddr.go`), маршрутизация (`xrayroute.go`, `singboxroute.go`, `lists.go`, `probe.go`), DNS (`singboxdns.go`, `xraydns.go`), цепочки на двух движках (`chains.go`), свои правила (`routing_rules.go`, `rule_order.go`, `rules_json.go` — правила в формате xray, `rules_convert.go`) |
| `history/` | История измерений каждого сервера: средняя задержка и скорость, разброс, доля неудач, последние значения. По ней ранжирует АВТО, её показывают таблица и окно истории. Хранится в `configs.db` в таблице `node_stats` |
| `configdb/` | База `configs.db` (SQLite без cgo): строки вкладок, результаты тестов, журнал подключений; переход со старых версий базы (`migrate.go`), восстановление повреждённой (`recover.go`). Читается один раз при запуске, дальше программа работает с тем, что в памяти |
| `osutil/` | Что программа спрашивает у системы, одним вызовом на Windows и Linux: папки с данными (`paths*.go`), замена файла без риска потерять старый (`durable.go`), запуск и остановка дочерних процессов, кто держит порт, список TCP-соединений, права администратора, выключен ли IPv6, уведомления |
| `tunclient/` | Клиент службы Vair: соединение (канал Windows, сокет Linux), передача конфигурации, туннель, блокировки, обход DPI |
| `killswitch/` | Блокировки kill-switch: постоянная и на время сеанса. Windows — фильтры WFP (через службу или с правами администратора), Linux — таблица nftables службы |
| `leakcheck/` | Проверка утечек: пробные пакеты и DNS-запросы с физического адаптера в обход туннеля |
| `netprobe/` | Один вопрос к сети и что с ним стало: HTTP-запрос по шагам (имя, соединение, TLS, ответ) и DNS-запрос адреса. По какому пути его отправить, решает вызывающий |
| `selfupdate/` | Обновление программы: подписанный `version.json`, загрузка с проверкой SHA-256, замена exe портативной копии. Копию от установщика обновляет новый установщик |
| `report/` | Отчёт для диагностики: собирает сведения о системе, сети и движках в zip, а о самой программе узнаёт из снимка (`Snapshot`), который снимает `core`. Адреса, имена серверов и сайтов заменяются метками (`mask.go`), ключи и пароли скрываются (`configs.go`) |
| `sysproxy/` | Системный прокси: записать адрес программы и вернуть то, что было раньше, в том числе после сбоя (`proxy.active`). Windows — WinINET, Linux — GSettings и KDE |
| `logbuf/` | Журнал: последние строки в памяти, отдельно — важные (ошибки, предупреждения, сообщения самой программы), запись в файл с ограничением размера, уровень строки по выводу xray и sing-box |

> Wails вычисляет идентификаторы биндингов из **пути пакета** и имени метода.
> Перенос сервиса в другой пакет меняет их все: привязки нужно сгенерировать
> заново (`wails3 task common:generate:bindings`) и поправить импорт во фронтенде.

## core/ — предметная область

Один пакет, около 24 500 строк в 125 файлах (и 19 500 строк тестов).

| Область | Файлы |
|---|---|
| Конфигурации движков | `engineconfig.go` (снимок настроек, из которого собирается конфигурация), `preresolve.go` (адрес сервера до запуска движка), `certcheck.go`. Сама сборка — в `internal/enginecfg`, разбор ссылок — в `internal/link` |
| Подключение | `connect.go` (с чего начинается любое подключение), `engineproc.go` (движок подключения: запуск, последние строки, остановка), `connect_proxy.go`, `connect_tun.go`, `tunstart_helper.go` (режимы; TUN у службы), `disconnect.go`, `sessionwatch.go` (жив ли сеанс), `trafficcheck.go` (идёт ли через него трафик), `testengine.go` (движок для одной проверки), `engine.go` (проверка живого подключения, порты), `engineversion.go`, `enginejob_*`, `enginefw_*`, `chainsplit_run.go` (запуск цепочки на двух движках), `proxysession.go` и `proxyguard.go` (когда включать системный прокси и как удерживать его; запись — в `internal/sysproxy`), `watchdog.go`, `restore.go` (подключение после перезапуска), `sessionup.go` (собственные загрузки программы и когда они идут), `stats.go`, `socksudp.go`, `relayspy.go`, `connlist.go` (живой список соединений) |
| TUN и служба | `servicehooks.go` (что клиент службы сообщает программе; сам клиент — в `internal/tunclient`), `tunstart_*`, `tunconfig_*`, `tunroute*`, `tunremote.go`, `killswitch.go` (когда ставить и снимать блокировку; сами блокировки — в `internal/killswitch`), `leakcheck.go` (когда проверять утечки и что показать; сами пробы — в `internal/leakcheck`), `bypasslist.go` (соединения мимо VPN), `caps*.go` (что доступно на этой машине), `privilege_*`, `ipv6reach.go` |
| Маршрутизация и DNS | `ruleset.go` (обновление списков), `rulestats.go`, `bootstrapdoh.go`, `sysdns_*` |
| Обход DPI | `dpihooks.go` (что обход получает от программы: настройки, состояние подключения, серверы открытой вкладки). Сам обход — в `internal/dpi`: `dpi.go` (пакет стратегий, выбор сайтов, запуск через службу), `vpn.go` (обход для самих VPN-серверов), `pick*.go` (подбор стратегии), `fallback*.go` (запасной путь через VPN), `local_windows.go` (портативная версия без службы) |
| Хранилище и таблица | `configstore.go` (что и когда записывается в базу; сама база — в `internal/configdb`), `memstore.go` (сортировка, фильтр, окно выдачи), `entry_move.go`, `entry_undo.go`, `tab_undo.go`, `excludefilter.go`, `tablecols.go`, `types.go`, `rows.go` (строки вкладки и их номера), `tab_api.go`, `tab_settings.go`, `tabsfile.go`, `importfiles.go`, `export_api.go` |
| Настройки | `settings.go` (поля, чтение и запись), `settings_api.go` (изменение из окна), `settings_network.go`, `settings_proxy.go`, `settings_testing.go`, `settings_auto.go` (значения по темам), `statefile.go` (файл, который не удалось прочитать, не перезаписывается) |
| Источники | `tabfetch.go` (загрузка источников вкладки), `fetch.go` (встроенный список SOURCES, импорт из GitHub, строки из текста и файлов; сами подписки читает `internal/subscription`), `srcfetch.go`, `revname.go` |
| Тесты и АВТО | `testing.go` (пинг и скорость), `autoconnect.go` (выбор и переключение сервера), `history_api.go` (история измерений для окна; сама история — в `internal/history`), `unlock.go` (открывает ли сервер нужный сайт) |
| Диагностика и журналы | `diagnostics.go` (что программа сообщает о себе в отчёт для диагностики; сам отчёт — в `internal/report`), `logging.go` (сообщения программы и вывод движков; хранение — в `internal/logbuf`), `sessionlog.go` |
| Обновления | `update.go`: когда искать обновление и что показать в окне; манифест, загрузка и замена exe — в `internal/selfupdate` |
| Прочее | `bridge.go` (версия, пути к движкам), `emit.go` (`core.Events`), `tunreap.go`, `notify.go` (тексты уведомлений), `theme.go`, `background.go`, `uninstall_*` |
| Фасады для сервисов | `*_api.go` |

## helper/ — служба

| Пакет | Назначение |
|---|---|
| `api/` | Протокол версии 9 (служба принимает клиентов начиная с версии 5): строки JSON поверх unix-сокета (Linux) или именованного канала `\\.\pipe\vair-helper` (Windows). Операции: туннель (`start_tun`, `stop`, `status`, `put_ruleset`), kill-switch и блокировки (`kill_switch`, `persistent_block`, `session_block`, `firewall`, `block_status`), обход DPI (`put_dpi_bundle`, `dpi_start`, `dpi_stop`, `dpi_status`, `dpi_manifest`, `dpi_lists`, `dpi_vpn_targets`), `diagnostics` |
| `validate/` | Проверка конфигурации, присланной программой, по белому списку. На Windows — пути только в папках службы, без `\\?\`, UNC, потоков NTFS и коротких имён 8.3 |
| `wfp/` | Windows Filtering Platform: постоянная и сеансовая блокировка, запрет IPv6 мимо туннеля («IPv6: Заблокирован») |
| `winsys/` | Профили и правила брандмауэра Windows, уборка адаптеров, объект задания для движков |
| `zapret/` | Пакет стратегий обхода DPI: проверка подписи манифеста и SHA-256 файлов, распаковка, проверка пресетов, сборка команды `winws2` / `nfqws2` |
| `dpirun/` | Запуск и остановка движка обхода DPI; на Linux — ещё правила nftables для очереди NFQUEUE |
| `cmd/vair-helper` | Сама служба: один туннель и его блокировки, всё снимается при пропаже программы. Ключи `-install-service`, `-repair`, `-stop-service`, `-uninstall-service` — для установщика |
| `cmd/vair-helper-install` | Linux: установка юнита systemd, группы и прав на сокет через `pkexec` |

## bundle/ — пакет стратегий обхода DPI

| Папка | Что в ней |
|---|---|
| `src/` | Исходники пакета: пресеты стратегий, списки сайтов и адресов, скрипты Lua, стратегии для VPN-серверов, лицензии |
| `embed/` | Собранный пакет, встроенный в программу: `bundle.tar.gz`, `zapret.json` и его подпись. Более новый пакет программа скачивает из корня репозитория (`zapret.json`, `zapret.tar.gz`) и передаёт службе, а служба проверяет подпись и контрольные суммы |

Пакет собирает `scripts/build-bundle`, подписывает `scripts/sign-manifest` отдельным ключом.

## scripts/

| Папка | Назначение |
|---|---|
| `sign-manifest/` | Ключи и подписи Ed25519 для `version.json` и `zapret.json`; ключ хранится запечатанным паролем |
| `build-bundle/`, `internal/bundlespec/` | Сборка пакета стратегий |
| `port-flowseal/`, `port-zapretgui/`, `port-igareck/` | Перенос стратегий и списков из сторонних сборок zapret |
| `helper-probe/` | Ручная проверка службы: шаги протокола из командной строки |
| `i18n/check.py` | Каждая видимая строка интерфейса есть в словаре `frontend/src/i18n.ts` |
| `download-engines.ps1`, `download-engines.sh` | Движки и списки маршрутизации в `bin/` (Windows и Linux) с проверкой SHA-256 |

## frontend/ — интерфейс

| Файл | Назначение |
|---|---|
| `src/App.tsx` | Главное окно: общее для его частей состояние, события программы и действия над строками. Сами части — в `src/app/` |
| `src/app/ConfigTable.tsx`, `ConfigRow.tsx`, `TableHead.tsx`, `TableMessage.tsx` | Таблица конфигураций, её строка, заголовок и сообщение вместо пустой таблицы. Таблица и строка за `memo`: событие рисует заново только то, что изменило |
| `src/app/rowstore.ts` | Строки таблицы вне React: какие загружены, для какого вида, что ещё запросить. Тесты — `test/rowstore.test.ts` |
| `src/app/columnfit.ts`, `useColumns.ts` | Ширина колонок: расчёт по содержимому и окну; порядок, скрытие и ширина, заданные рукой |
| `src/app/Titlebar.tsx`, `Header.tsx`, `Toolbar.tsx`, `SubBar.tsx`, `ConnBar.tsx`, `Dock.tsx`, `LogPanel.tsx` | Заголовок окна, шапка, вкладки с фильтром, сведения о подписке, строка подключения, нижняя панель с логами и соединениями |
| `src/app/ContextMenu.tsx`, `ToolbarMenus.tsx`, `Toast.tsx`, `UpdateBanner.tsx`, `QRModal.tsx` | Меню, всплывающие сообщения, сообщение о новой версии, QR-код |
| `src/app/use*.ts` | По хуку на часть состояния: настройки, вкладки, вид таблицы, выделение, подключение, обход DPI, AUTO, проверки, вставка, логи, клавиши. `useEvent.ts` — функция, которая не меняется между отрисовками и видит текущее состояние |
| `src/paste.ts`, `routing.ts`, `tablefilter.ts`, `format.ts`, `logline.ts`, `pointer.ts`, `webkit.ts` | Функции главного окна без состояния: разбор вставки, режимы маршрутизации, подсказка фильтра, запись чисел и времени |
| `src/FloatingMenu.tsx`, `BlockedChip.tsx` | Всплывающее меню у курсора и красная кнопка снятия блокировки |
| `src/DataTable.tsx`, `tablecols.ts`, `ColumnsMenu.tsx` | Виртуальная таблица (TanStack Virtual) и её колонки |
| `src/SettingsModal.tsx` | Настройки (применяются сразу) |
| `src/DpiPanel.tsx` | Панель обхода DPI |
| `src/AutoModal.tsx` | Панель АВТО |
| `src/TabModal.tsx`, `SourcesModal.tsx`, `tabshared.tsx` | Настройки вкладок и источников |
| `src/ConfigModal.tsx` | Добавление и правка конфигурации вручную |
| `src/ConnectionsPanel.tsx`, `Inspector.tsx`, `SessionModal.tsx` | Живые соединения и состав сеанса |
| `src/HistoryModal.tsx`, `FavoritesModal.tsx`, `UnlockModal.tsx`, `ReportModal.tsx` | История измерений, избранное, проверка доступа к сайтам, отчёт для диагностики |
| `src/i18n.ts` | Словарь английский → русский. Главное окно не переводится |
| `public/style.css` | Стили |
| `bindings/` | Генерирует `wails3` из сервисов при сборке; в git не входят |

## События Go → интерфейс

Рассылаются через `core.Events` и одновременно уходят в веб-интерфейс по SSE:
`conn_update`, `entry_update`, `tabs_update`, `active_tab`, `loading`, `loaded`,
`reload_delta`, `dropped`, `source_error`, `stats_update`, `settings_update`, `log`,
`bulk_ping_*`, `bulk_speed_*`, `bulk_exit_*`, `auto_update`, `auto_sweep`,
`dpi_update`, `dpi_pick`, `dpi_vpn_pick`, `backup_progress`, `update_available`,
`update_status`. Оболочка добавляет `deeplink` и `main_vis`.

## Сборка и проверки

Сборка описана в Wiki: [Сборка из исходников](https://github.com/lm705/vair/wiki/Сборка-из-исходников).
Проверки перед коммитом — в [CONTRIBUTING.md](../CONTRIBUTING.md); их же запускает
GitHub Actions (`.github/workflows/checks.yml`) для каждого коммита в `dev`.
Файлы выпуска собирает `.github/workflows/release.yml` по тегу версии; выпуск
версии и подпись — [RELEASING.md](RELEASING.md).
