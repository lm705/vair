# Changelog

**Русский.** Изменения в каждой версии Vair. Раздел **Unreleased** — то, что уже есть в ветке `dev` и войдёт в следующую версию. Описание релиза на GitHub берётся из раздела версии. Версии до 3.1.0 описаны на странице [Releases](https://github.com/lm705/vair/releases).

**English.** The changes in each Vair version. **Unreleased** lists what is already on the `dev` branch and goes into the next version. A release's notes on GitHub are its section here. Versions before 3.1.0 are described on the [Releases](https://github.com/lm705/vair/releases) page.

## [Unreleased]

### Добавлено
- **Settings → Connection → Keep open connections when changing servers / Настройки → Соединение → Не обрывать открытые соединения при смене сервера**: когда вы выбираете другой сервер, открытые соединения завершаются на прежнем, а новые идут через новый. Открытые соединения остаются не больше чем на двух прежних серверах. Если новый сервер не отвечает, остаётся текущее подключение. В режиме TUN соединения обрываются, если адрес нового сервера IPv6 или из локальной сети. По умолчанию выключено.
- **Make it the permanent exit / Сделать постоянным выходом** в меню строки: последний сервер каждого подключения, ваше или AUTO. Подключение идёт через сервер, который выбрали вы или AUTO, а затем через постоянный выход, и сайты видят его адрес. Когда сервер перед выходом меняется, открытые соединения не обрываются: они продолжаются через новый. Выходом может быть сервер WireGuard, Hysteria, Hysteria2 или TUIC, а серверы перед ним должны передавать UDP. Vair обращается к выходу только через них, прямо — лишь по кнопкам в строке самого выхода. Убрать его можно в том же меню и в **Settings → Connection → Permanent exit / Настройки → Соединение → Постоянный выход**. По умолчанию не задан.
- **AUTO → Keep open connections when leaving a slow server / AUTO → Не обрывать открытые соединения при уходе с медленного сервера**: открытые соединения завершаются на медленном сервере, а новые идут через новый. Долгая загрузка или открытый сайт остаются на медленном сервере, пока не закончатся. По умолчанию выключено.
- Режим TUN: трафик считается для всех серверов, в том числе Hysteria2, TUIC, WireGuard, AnyTLS, ShadowTLS и SSH.
- Режим TUN: работают цепочки из серверов на разных движках, например VLESS → WireGuard.
- Метка **reconnect to apply** в строке подключения появляется после любого изменения настроек, которое вступит в силу только с новым подключением, и пропадает, если вернуть всё как было. Нажатие на неё переподключает к тому же серверу или цепочке, Kill-switch при этом не выключается. То же делает кнопка **Reconnect / Переподключить** в окне настроек и двойной щелчок по подключённой конфигурации.

### Изменено
- Когда вы выбираете другой сервер или AUTO уходит с медленного, новый сервер проверяется, пока работает текущий, и меняется только сервер: туннель, системный прокси и Kill-switch не выключаются. Соединения прерываются на доли секунды, а не на несколько секунд, и в режиме TUN трафик во время смены не уходит мимо VPN и при выключенном Kill-switch. Если новый сервер не отвечает, AUTO и кнопка **Switch now / Переключить сейчас** пробуют следующий, а если не ответил ни один, остаётся текущее подключение. В режиме TUN подключение создаётся заново, если адрес нового сервера IPv6 или из локальной сети.
- Когда вы выбираете другой сервер, новые соединения идут через него сразу, не дожидаясь его проверки. Движок запускается, когда указатель задержался на кнопке подключения: до щелчка серверу ничего не отправляется. К сайтам, которые были в работе в последние 30 секунд, соединения через новый сервер открываются заранее, поэтому прерванные восстанавливаются быстрее. Если сервер не ответил за секунду, новые соединения спрашивают и прежний: HTTPS-сайт при этом может увидеть начало соединения с адресов обоих серверов.
- AUTO: с сервера, который перестал отвечать, переход идёт в том же подключении: туннель, системный прокси и Kill-switch не выключаются, меняется только сервер. Другой сервер AUTO ищет, как только текущий задержал ответ. Новые соединения не ждут перехода: HTTPS спрашивает оба сервера и открывается через тот, который ответил первым, остальные идут через найденный. Сайт HTTPS при этом может увидеть начало соединения с адресов обоих серверов. Открытые соединения переходят, когда текущий сервер молчит всю проверку, около 4 секунд, а другой ответил: те, что прежний сервер ещё обслуживает, продолжаются на нём, остальные закрываются, а потоки UDP переходят на новый сервер. В режиме TUN подключение создаётся заново, если адрес нового сервера IPv6 или из локальной сети.
- AUTO: если перестал отвечать текущий сервер, а другие тоже не отвечают, подключение остаётся открытым вместе с туннелем и Kill-switch. Строка подключения показывает «сервер не отвечает», а AUTO продолжает искать сервер.
- Цепочки, где последний сервер — WireGuard, Hysteria, Hysteria2 или TUIC: если подключиться другой цепочкой с тем же последним сервером, открытые соединения не обрываются. Адрес такого сервера, заданного именем, Vair узнаёт через серверы перед ним, а не со своего адреса.
- Если подключиться к выбранному вами серверу не удалось, а окно Vair свёрнуто или закрыто другим, приходит системное уведомление: осталось ли прежнее подключение, отключён ли VPN, заблокирован ли трафик. То же, когда **Switch now / Переключить сейчас** не нашла другого сервера. В окне сообщение о том, что осталось прежнее подключение, не пропадает само.
- Если блокировку Kill-switch, постоянного kill-switch или IPv6 поставить не удалось, подключение остаётся, а в строке подключения появляется красная метка, например **kill-switch не работает**. Причина видна при наведении, нажатие переподключает и пробует снова. Приходит и системное уведомление. Раньше об этом говорила только запись в журнале. В Linux подключение без блокировки TUN Kill-switch не создаётся, как и раньше.
- Кнопка **check IP** на строке подключения называется **IP**.
- Режим TUN: соединение с серверами Hysteria2, TUIC, WireGuard, AnyTLS, ShadowTLS и SSH держит отдельный процесс sing-box. Он работает с правами пользователя, а не службы.
- Режим TUN, серверы WireGuard: на команду `ping` до адреса, который идёт через VPN, отвечает сам туннель, как и с остальными серверами.
- Движок sing-box обновлён до 1.14.12.

### Исправлено
- Конфигурации, от которых аварийно завершался xray, не запускаются, а строка показывает причину: слишком длинная HTTP-маскировка, **sendThrough** не с IP-адресом, **downloadSettings** без адреса сервера или с другим транспортом, не xhttp, отрицательные числа в **Finalmask**, подключение через другой outbound.
- Режим TUN, серверы без UDP (HTTP-прокси, SOCKS4, SSH, Shadowsocks с ShadowTLS): программа, которая обращается через VPN по UDP, сразу получает отказ и переходит на TCP. **TUN Remote DNS** с такими серверами опрашивается по TCP.
- Режим TUN, серверы VLESS с Vision: HTTP/3 отклоняется для всех сайтов, которые идут через VPN, в том числе из своего списка, и работает для сайтов, которые идут мимо VPN.
- Цепочки: через сервер VLESS с Vision работает следующий сервер Hysteria2, TUIC или WireGuard на порту 443.
- Панель **session** показывает тот отпечаток TLS, который получает сервер. Для WireGuard, SSH, серверов поверх QUIC и серверов без TLS строки с отпечатком нет.
- Панель **DPI**: названия стратегий в узкой панели переносятся по словам. Если длинный результат проверки не помещается рядом с названием, он показан строкой ниже.
- Срок подписки, который сервер подписки передаёт в миллисекундах, показывается верно.
- При включённом **Count rule matches / Считать срабатывания правил** в журнал не попадают отладочные строки sing-box: для них есть **Verbose logs / Подробные логи**.
- Windows, режим TUN с **TUN Kill-switch / TUN: Kill-switch**, Vair со службой: сайт, который программа запросила во время переподключения или смены сервера, открывается, как только туннель поднялся.
- AUTO замечает, что сервер не открывает новые соединения, и тогда, когда открытые раньше ещё работают или идёт трафик сайтов без VPN. Раньше на это уходило до двух минут. То же с пометкой «сервер не отвечает» и настройкой **Disconnect when the server stops answering / Отключаться, если сервер не отвечает**.
- Если движок остановился во время проверки нового подключения, строка подключения сообщает об этом сразу.
- Windows, режим TUN: если блокировка Kill-switch не поставилась на готовый туннель, прежняя блокировка не мешает программам выходить через него.
- Windows, режим TUN, портативная копия без службы: блокировка Kill-switch ставится и тогда, когда Windows создаёт сетевой адаптер туннеля дольше трёх секунд.
- Windows, режим TUN: при высокой скорости данные не искажаются, а туннель не зависает.
- Linux: вкладка обновляется по расписанию вовремя и после сна компьютера. Раньше время сна не учитывалось, и обновление опаздывало на него.

---

### Added
- **Settings → Connection → Keep open connections when changing servers**: when you choose another server, the open connections finish on the one before, and new ones go through the new one. They stay on no more than two earlier servers. If the new server does not answer, the current connection stays. In TUN mode the connections are broken when the new server has an IPv6 address or one in the local network. Off by default.
- **Make it the permanent exit** in the menu of a row: the last server of every connection, yours or AUTO's. A connection goes through the server that you or AUTO choose and then through the permanent exit, and sites see its address. When the server before the exit is changed, the open connections are not broken: they go on through the new one. The exit can be a WireGuard, Hysteria, Hysteria2 or TUIC server, and the servers before it have to carry UDP. Vair reaches the exit only through them, and straight only by the buttons in the row of the exit itself. It is removed in the same menu and in **Settings → Connection → Permanent exit**. Not set by default.
- **AUTO → Keep open connections when leaving a slow server**: the open connections finish on the slow server, and new ones go through the new one. A long download or an open site stays on the slow server until it is over. Off by default.
- TUN mode: traffic is counted for every server, Hysteria2, TUIC, WireGuard, AnyTLS, ShadowTLS and SSH included.
- TUN mode: chains of servers on different engines work, VLESS → WireGuard for example.
- The **reconnect to apply** mark in the connection bar appears after any change of the settings that takes effect only with a new connection, and goes away when the change is taken back. A click on it reconnects to the same server or chain, with the kill-switch staying on. The **Reconnect** button in the settings window and a double click on the connected configuration do the same.

### Changed
- When you choose another server, or AUTO leaves a slow one, the new server is checked while the current one is still in use, and only the server changes: the tunnel, the system proxy and the kill-switch stay on. The interruption is a fraction of a second, not several seconds, and in TUN mode traffic does not go around the VPN during the change even with the kill-switch off. If the new server does not answer, AUTO and the **Switch now** button try the next one, and when none has answered, the current connection stays. In TUN mode the connection is made anew when the new server has an IPv6 address or one in the local network.
- When you choose another server, new connections go through it at once, without waiting for its check. Its engine is started when the pointer rests on the connect button: nothing is sent to the server before the click. Connections to the sites that were in use in the last 30 seconds are opened through the new server ahead of time, so the broken ones come back sooner. If the server has not answered within a second, new connections ask the one before as well: an HTTPS site may then see the start of a connection from the addresses of both servers.
- AUTO: a server that has stopped answering is left within the same connection: the tunnel, the system proxy and the kill-switch stay on, and only the server changes. AUTO looks for another server as soon as the present one is late with an answer. New connections do not wait for the change: HTTPS asks both servers and opens through the one that answers first, and the rest go through the one found. An HTTPS site may then see the start of a connection from the addresses of both servers. Open connections change over when the present server is silent for a whole check, about 4 seconds, while another has answered: those that the server before still serves go on there, the others are closed, and UDP flows go over to the new server. In TUN mode the connection is made anew when the new server has an IPv6 address or one in the local network.
- AUTO: when the present server has stopped answering and the others do not answer either, the connection stays open, with the tunnel and the kill-switch. The connection bar shows "server not answering", and AUTO goes on looking for a server.
- Chains whose last server is WireGuard, Hysteria, Hysteria2 or TUIC: when you connect to another chain with the same last server, the open connections are not broken. When such a server is given by name, Vair looks the name up over the servers before it, not from your own address.
- When the server you have chosen could not be connected and the Vair window is minimised or behind another one, a system notification says so, and whether the connection before has stayed, the VPN is off or traffic is blocked. The same when **Switch now** has found no other server. In the window, the message that the connection before has stayed does not go away by itself.
- When the block of the kill-switch, the persistent kill-switch or IPv6 could not be put up, the connection stays, and a red mark appears in the connection bar, **kill-switch not working** for example. Hovering shows the reason, and a click reconnects and tries again. A system notification comes as well. Before, only a line in the log said so. On Linux a connection is still not made without the block of the TUN kill-switch.
- The **check IP** button on the connection bar is called **IP**.
- TUN mode: a sing-box process of its own holds the connection to Hysteria2, TUIC, WireGuard, AnyTLS, ShadowTLS and SSH servers. It runs with the rights of the user, not of the service.
- TUN mode, WireGuard servers: the tunnel itself answers the `ping` command for an address that goes through the VPN, as with the other servers.
- The sing-box engine is updated to 1.14.12.

### Fixed
- Configurations that made xray crash are not started, and the row says why: an HTTP disguise that is too long, a **sendThrough** that is not an IP address, **downloadSettings** without a server address or with a transport other than xhttp, negative numbers in **Finalmask**, a connection through another outbound.
- TUN mode, servers without UDP (an HTTP proxy, SOCKS4, SSH, Shadowsocks with ShadowTLS): a program that uses UDP through the VPN is refused at once and goes on over TCP. With such servers **TUN Remote DNS** is asked over TCP.
- TUN mode, VLESS servers with Vision: HTTP/3 is refused for every site that goes through the VPN, your own list included, and works for the sites that go around it.
- Chains: a Hysteria2, TUIC or WireGuard server on port 443 works behind a VLESS server with Vision.
- The **session** panel shows the TLS fingerprint that the server gets. For WireGuard, SSH, servers over QUIC and servers without TLS there is no such row.
- The **DPI** panel: in a narrow panel the names of the strategies wrap by words. A long check result that does not fit beside the name is shown on the line below.
- The expiry date of a subscription is shown correctly when the subscription's server gives it in milliseconds.
- With **Count rule matches** on, sing-box's debug lines stay out of the log: **Verbose logs** is the setting for them.
- Windows, TUN mode with the **TUN Kill-switch**, Vair with its service: a site that a program asks for during a reconnect or a change of server opens as soon as the tunnel is up.
- AUTO notices that a server opens no new connections while the ones opened before still work, or while traffic of sites without the VPN goes on. It used to take up to two minutes. The same goes for the "server not answering" mark and for **Disconnect when the server stops answering**.
- When the engine stops while a new connection is being checked, the connection bar says so at once.
- Windows, TUN mode: when the kill-switch's block could not be put up for a tunnel that is ready, the block before it does not stop programs from using the tunnel.
- Windows, TUN mode, a portable copy without the service: the kill-switch's block goes up also when Windows takes more than three seconds to make the tunnel's network adapter.
- Windows, TUN mode: at high speed the data is not corrupted and the tunnel does not hang.
- Linux: a tab is refreshed on schedule after the computer has slept, too. Before, the time asleep was not counted, and the refresh was late by it.
### Безопасность
- Ссылка на сервер и готовая конфигурация JSON больше не могут заставить движок записать файл на компьютере (`masterKeyLog`, `xdrive`) или открыть файл с другого компьютера (путь вида `\\сервер\папка`), что в Windows передавало бы ему имя пользователя и хеш пароля. Такая конфигурация не запускается, строка показывает причину.

---

### Security
- A server's link and a raw JSON configuration can no longer have the engine write a file on the computer (`masterKeyLog`, `xdrive`) or open one from another computer (a path like `\\server\folder`), which on Windows would give it the user's name and the hash of their password. Such a configuration is not started, and its row shows the reason.

## [3.1.4] - 2026-12-26

### Изменено
- Если у своего сервера DNS адрес IPv6, а для IPv6 выбрано **Blocked / Заблокирован**, поле сообщает, что такой сервер не опрашивается.

### Исправлено
- На запросы имён отвечает тот **TUN Remote DNS**, который вы выбрали, — и с включённым **FakeIP**, и с серверами на движке xray. Если он блокирует имя, соединение не устанавливается.
- **TUN Remote DNS**, заданный именем, работает и с серверами WireGuard.
#### Windows
- В режиме TUN тесты серверов идут мимо VPN и тогда, когда папка с движками открыта через ссылку (junction) или диск, созданный командой `subst`.
- Удаление закрывает запущенный Vair и тогда, когда его папка открыта через такую ссылку.
#### Linux
- В режиме TUN с включённым kill-switch программы работают и по UDP. Серверы Hysteria2 проходят тесты при подключённом VPN.

### Безопасность
- **IPv6: Blocked / IPv6: Заблокирован** действует на всё, что идёт мимо VPN: сайты, страны и приложения без VPN, сайты обхода DPI, программы, привязанные к сетевому адаптеру, проверку сети Windows и серверы DNS с адресом IPv6. В режиме TUN — с kill-switch и без него.
- Режим PROXY на движке xray: с IPv6 **Blocked / Заблокирован** сайты без VPN не открываются по IPv6.
- UDP: маршрут выбирается для каждого адреса отдельно. Если программа с одного порта обращается к адресу без VPN и к другим адресам, мимо VPN уходит только то, что предназначено первому.
- Режим TUN с включённым **TUN FakeIP**: после смены сервера или нового подключения адреса, полученные программами до этого, не ведут на другой сайт и не выходят мимо VPN.
#### Windows
- Kill-switch в режиме TUN и постоянная блокировка не выпускают через сетевой адаптер пакеты с адресом туннеля, в том числе во время смены сервера.
#### Linux
- С IPv6 **Direct / Напрямую** и включённой защитой от утечек DNS запросы имён не уходят провайдеру по IPv6.

---

### Changed
- When your own DNS server has an IPv6 address and IPv6 is set to **Blocked**, the field says that such a server is not asked.

### Fixed
- Names are answered by the **TUN Remote DNS** you picked, with **FakeIP** on and with servers on the xray engine too. When it blocks a name, the connection is not made.
- A **TUN Remote DNS** set by its name also works with WireGuard servers.
#### Windows
- In TUN mode the server tests go around the VPN also when the folder with the engines is opened through a link (a junction) or a drive made with `subst`.
- Uninstalling closes a running Vair also when its folder is opened through such a link.
#### Linux
- In TUN mode with the kill-switch on, programs work over UDP too. Hysteria2 servers pass the tests while the VPN is connected.

### Security
- **IPv6: Blocked** covers everything that goes around the VPN: sites, countries and programs without VPN, the DPI bypass sites, programs bound to the network adapter, the network check of Windows and DNS servers at IPv6 addresses. In TUN mode, with the kill-switch and without it.
- PROXY mode on the xray engine: with IPv6 set to **Blocked**, sites without VPN are not opened over IPv6.
- UDP: the route is chosen for each address separately. When a program uses one port for an address without VPN and for others, only what is meant for the first one goes around the VPN.
- TUN mode with **TUN FakeIP** on: after a change of server or a new connection, the addresses that programs got before it do not lead to another site and do not go around the VPN.
#### Windows
- The kill-switch in TUN mode and the persistent block let no packets with the tunnel's address out by the network adapter, also while the server is being changed.
#### Linux
- With IPv6 set to **Direct** and DNS leak protection on, name queries do not go to the provider over IPv6.

## [3.1.3] - 2026-12-25

### Изменено
- Большие списки конфигураций сохраняются в базу в несколько раз быстрее.
- Обход DPI включается меньше чем за секунду, а не за четыре. Настолько же быстрее подключения с ним и подбор стратегии.
- Журнал подключений называет причину и тогда, когда подключение заменили другим или Vair закрыли.
- В панели AUTO описание автообновления вкладок-кандидатов открывается у самой настройки, а не у последней вкладки.
- Точка состояния подключения мигает несколько секунд, а не всё время: открытое окно при подключённом VPN почти не нагружает процессор.

### Исправлено
- База конфигураций, повреждённая в середине файла, восстанавливается при запуске: сохраняется всё, кроме записей на повреждённом месте.
- Если базу конфигураций не удалось прочитать при запуске, Vair сообщает об этом и не изменяет её файл.
- Результаты тестов, которые не удалось записать в базу, записываются со следующими.
- В узкой панели AUTO и при крупном тексте списки и поля не выходят за край и не закрывают значок **i**.
- Вкладки **AUTO** и **DPI** боковой панели открываются с начала, а не там, где была прокручена предыдущая.
#### Windows
- Обновление и перезапуск с правами администратора работают и тогда, когда Vair запущен Планировщиком заданий.
#### Linux
- В **Settings → Local proxy / Настройки → Локальный прокси** нет пустого раздела «Защита» и лишнего значка **i**. Если рабочий стол не имеет настройки системного прокси, это сказано под переключателем, вместе с командой для терминала.
- Пакет для Arch устанавливает `nftables`: на нём работают kill-switch и обход DPI.
- TUN и обход DPI работают в Fedora и других системах с SELinux.
- В KDE, Xfce и других средах пакеты не устанавливают вместе с Vair рабочий стол GNOME.
- При удалении пакета удаляются и данные службы, а в Fedora — и пустые папки. В Debian и Ubuntu данные службы удаляет `apt purge`.

---

### Changed
- Large lists of configurations are saved to the database several times faster.
- The DPI bypass comes up in less than a second instead of four. Connections with it and the search for a strategy are faster by as much.
- The connection log also names the reason when a connection was replaced by another one or Vair was closed.
- In the AUTO panel, the description of the candidate tabs' auto-refresh opens at the setting itself, not at the last tab.
- The connection's status dot pulses for a few seconds, not all the time: with the VPN connected, an open window takes almost no processor time.

### Fixed
- A configuration database damaged in the middle of the file is recovered at the start: everything is kept but the entries on the damaged spot.
- When the configuration database cannot be read at the start, Vair says so and leaves its file unchanged.
- Test results that could not be written to the database are written with the next ones.
- In a narrow AUTO panel and with large text, lists and fields stay inside the panel and do not cover the **i** mark.
- The **AUTO** and **DPI** tabs of the side panel open at their top, not where the previous tab was scrolled to.
#### Windows
- The update and the restart as administrator also work when Vair was started by the Task Scheduler.
#### Linux
- **Settings → Local proxy** has no empty "Protection" section and no stray **i** mark. On a desktop without a system proxy setting this is said under the switch, with the command for a terminal.
- The Arch package installs `nftables`, which the kill-switch and the DPI bypass work on.
- TUN and the DPI bypass work on Fedora and other systems with SELinux.
- On KDE, Xfce and other desktops the packages do not install GNOME along with Vair.
- Removing the package also removes the service's data and, on Fedora, the empty folders. On Debian and Ubuntu, `apt purge` removes the service's data.

## [3.1.2] - 2026-12-24

### Изменено
- Перед добавлением по ссылке `vair://` окно показывает то, что будет добавлено: адреса подписок или число конфигураций и первые названия, в том числе для списков в base64.
- **Own address… / Свой адрес…** в настройках DNS и адресов тестов: очищенное поле возвращает к выбору из списка, а неподходящий адрес остаётся в поле с объяснением.
- **Your own sites / Свои сайты** в обходе DPI: из вставленной ссылки берётся имя сайта, а записи, которые не являются именем сайта, отмечаются.
- Списки и заголовки разделов в панелях AUTO и обхода DPI открываются с клавиатуры.
- Если автозапуск Vair выключен в самой системе — в списке автозагрузки, — Vair при следующем запуске выключает и свой переключатель, а не включает автозапуск снова.
- Заголовки окон выбора файла — на языке программы.
- Кнопки **copy** и **check IP** на строке подключения — на английском, как и остальное главное окно.
- В панели AUTO строка вкладки с выключенным автообновлением показана серым.
#### Windows
- Vair с правами администратора открывает ссылки и папки с правами Проводника, а не со своими.

### Исправлено
- Закрытие окна клавишей Esc сохраняет то, что введено в поле, а значение, введённое в список правил без Enter, добавляется в него.
- Выделение текста, начатое в окне и законченное за его краем, не закрывает окно.
- Закрытие настроек вкладки без правок не отменяет изменений, сделанных тем временем в другом окне.
- Установленная программа после обновления использует новые базы `geoip.dat` и `geosite.dat`.
- Названия серверов с символами `&` и `_` в меню значка в трее показываются без искажений.
#### Windows
- Перезапуск Проводника и ещё не готовая панель задач при входе в систему не завершают Vair: значок появляется, как только панель задач готова, и показывает текущее состояние.
#### Linux
- Автозапуск и ссылки `vair://` работают и тогда, когда в пути к программе есть пробел.
- Режим TUN с включёнными kill-switch и блокировкой локальной сети работает и с VPN-сервером, который сам находится в локальной сети.

---

### Changed
- Before anything is added from a `vair://` link, the window shows what will be added: the subscription addresses, or how many configurations and the first names, for lists in base64 too.
- **Own address…** in the DNS and test address settings: an emptied field goes back to the choice from the list, and an address that cannot be used stays in the field with the reason.
- **Your own sites** in the DPI bypass: a pasted link comes down to the site's name, and entries that are not a site's name are marked.
- Lists and section headings in the AUTO and DPI bypass panels can be opened from the keyboard.
- When autostart is switched off for Vair in the system itself, in its list of startup programs, Vair switches its own setting off at the next start instead of switching autostart on again.
- The titles of the file selection windows are in the program's language.
- The **copy** and **check IP** buttons on the connection bar are in English, like the rest of the main window.
- In the AUTO panel, the row of a tab whose auto-refresh is off is dimmed.
#### Windows
- Vair running as administrator opens links and folders with Explorer's rights, not its own.

### Fixed
- Closing a window with Esc saves what was typed into a field, and a value typed into a rule list without Enter is added to it.
- Selecting text that starts in a window and ends past its edge does not close the window.
- Closing a tab's settings without an edit does not undo changes made meanwhile in another window.
- An installed copy uses the new `geoip.dat` and `geosite.dat` databases after an update.
- Server names with `&` and `_` are shown as they are in the tray menu.
#### Windows
- Explorer restarting, or a taskbar not ready yet at sign-in, does not end Vair: the icon appears as soon as the taskbar is ready and shows the current state.
#### Linux
- Autostart and `vair://` links also work when the path to the program has a space in it.
- TUN mode with the kill-switch and the local network blocked also works with a VPN server that is itself in the local network.

## [3.1.1] - 2026-12-24

### Добавлено
- Файлы релиза собираются на GitHub из кода этой версии, у каждого есть аттестация происхождения. Проверка: `gh attestation verify <файл> -R lm705/vair`.
#### Windows
- Если Windows считает текущую сеть общедоступной, настройки предупреждают, что другие устройства могут не подключиться к веб-интерфейсу и локальному прокси.

### Изменено
- Движки обновлены: xray 26.12.22, sing-box 1.14.11.
- **PING ALL**, **SPEED ALL** и **IP ALL** проверяют строки в том порядке, в котором они стоят на экране, и не проверяют скрытые. Остановка теста оставляет в строках прежние результаты.
- Без подключения к сети тесты не запускаются, а AUTO ждёт сеть и показывает это.
- После выключения **Save logs to a file / Сохранять логи в файл** файл журнала удаляется.
- Строка **Server certificate / Проверка сертификата** на вкладке **session** называет способ проверки: **включена**, **выключена (allowInsecure)**, **по закреплённому SHA-256**, **по имени из ссылки**, **по ключу REALITY**.
- Если сертификат сервера не совпадает с закреплённым в ссылке, пинг и подключение называют эту причину.
- Прокси из файла Clash с `dialer-proxy` не импортируются.

### Исправлено
- Выбор другого сервера и **disconnect** сразу прекращают начатую попытку подключения. Конфигурация, которую нельзя подключить, не обрывает текущее подключение.
- Если движок подключения или служба Vair аварийно остановились, программа сообщает об этом и называет причину.
- Ошибка в одном правиле маршрутизации не мешает подключению: такое правило пропускается с записью в журнале.
- После неудачной смены сервера в режиме PROXY системный прокси возвращается к прежней настройке.
- Цепочки работают с авторизацией на локальном прокси, с Hysteria2 и TUIC после сервера xray, с сервером в домашней сети после первого и восстанавливаются при запуске целиком.
- Конфигурации с ws, httpupgrade и xhttp без TLS и без `host=` подключаются через CDN. Серверы, у имени которых есть только адрес IPv6, тоже подключаются.
- В режиме TUN HTTP/3 (QUIC) работает через VLESS с `flow=xtls-rprx-vision-udp443`.
- Скорость отдачи и загрузки Hysteria2, `keepalive` WireGuard и число соединений **Mux** действуют так, как заданы.
- **TUN Direct DNS** и **TUN Remote DNS** принимают адреса с портом, адреса IPv6 и `tls://`. Поля своего адреса DNS сообщают, если адрес не подходит.
- Ссылки Shadowsocks, Hysteria2, TUIC, Trojan, vmess и WireGuard с символами `+`, `%`, `?`, `#` в пароле, ключе или имени импортируются и сохраняются без искажений.
- Список HTTP-прокси вида `http://user:pass@host:port` из буфера обмена добавляется как конфигурации.
- Конфигурации, которые отличаются только портами Hysteria, `headerType`, режимом gRPC/xhttp или seed mKCP, не считаются дубликатами.
- Если один из источников вкладки не загрузился, его конфигурации остаются на месте. Длинные подписки загружаются и на медленном подключении, файлы с GitHub — и больше 1 МБ, файлы-источники — и в base64.
- Результаты тестов, имена и действия в строке относятся к той конфигурации, для которой они сделаны, даже если список в это время обновился.
- Если список вкладок или настройки не читаются, Vair берёт копию, сделанную при прошлом запуске, и показывает уведомление.
- Настройки, изменённые одновременно в нескольких окнах или в веб-интерфейсе, сохраняются все.
- Список сайтов, который не загрузился напрямую, загружается через туннель сразу после подключения. Веб-страница вместо списка не сохраняется.
- AUTO проверяет серверы вкладки сразу после того, как её добавили в кандидаты, а если никто не ответил, повторяет проверку.
- Если единственный кандидат AUTO перестал отвечать, строка подключения и уведомление говорят об этом. Подключение восстанавливается, как только сервер снова отвечает.
- **Switch now / Переключить сейчас** сообщает, если переключаться не на что.
- **Service check / Проверка доступа** верно определяет, открыты ли ChatGPT, Claude, Gemini и Netflix, а ошибку сервиса или проверку на робота показывает как «нет ответа».
- Обход DPI для VPN-серверов действует также на SOCKS поверх TLS, Shadowsocks с ShadowTLS или v2ray-plugin поверх TLS, XHTTP через HTTP/3, отдельный адрес загрузки XHTTP (`downloadSettings`) и на серверы QUIC и WireGuard, заданные через JSON.
- Подключение к новому серверу ждёт, пока обход DPI начнёт на него действовать. Если обход включается вместе с программой, его ждут AUTO и восстановление подключения.
- Запасной путь через VPN для сайтов обхода DPI действует во всех режимах маршрутизации, срабатывает и тогда, когда обход остановился сам, и не переподключает VPN каждые несколько минут.
- Подбор стратегии для сайтов не отключает обход для VPN-серверов, а при включении TUN или kill-switch останавливается и называет причину.
- Пакет стратегий обхода DPI скачивается до остановки обхода. Если GitHub недоступен, Vair берёт пакет с зеркала.
- Веб-интерфейс после обрыва связи переподключается и показывает текущее состояние. Если связь с Vair пропала или ключ доступа изменён, он сообщает об этом.
- Фильтр журнала **warn+** показывает все предупреждения Vair. Ошибка sing-box `read http request: EOF` в журнале работающего подключения не появляется.
#### Windows
- Системный прокси включается и для подключений PPPoE, модемных и VPN, созданных в самой Windows.
- Режим TUN работает, пока компьютер раздаёт интернет: включён мобильный хот-спот или общий доступ к подключению. Через VPN тогда идёт весь трафик, в том числе сайты и приложения «без VPN».
- Обновление портативной версии проходит до конца и на медленном подключении.
- Если отказать в правах администратора при перезапуске Vair, программа открывается снова без них.
#### Linux
- С установленной службой Vair компьютер не остаётся без сети после загрузки системы.
- Остановка службы или удаление пакета во время подключения с включённым kill-switch не оставляет компьютер без сети.
- После аварийного завершения движка служба убирает его маршруты и настройки DNS.
- Arch Linux: после обновления пакета служба Vair сразу работает в новой версии.

### Безопасность
- Адреса серверов WireGuard, SOCKS и HTTP-прокси, отдельный адрес загрузки XHTTP (`downloadSettings`) и ключи ECH программа узнаёт через **Bootstrap DNS**, как и адреса остальных серверов. Серверы Bootstrap DNS из списка спрашиваются только по DNS over HTTPS.
- WireGuard в режиме PROXY: адреса сайтов определяются через VPN, на сервере **TUN Remote DNS**.
- Режим PROXY на движке sing-box: запросы DNS, которые программы отправляют через прокси, идут через VPN. С включённым **PROXY Kill-switch / PROXY: Kill-switch** адреса сайтов мимо прокси определяются на сервере **TUN Direct DNS**.
- Режим TUN: имена сайтов с окончанием локальной сети, например `example.com.lan`, не отправляются роутеру. Устройство с похожим именем (`git.dev.lan`) добавьте в **Static hosts / Статические хосты**.
- Режим PROXY: имена устройств локальной сети, например `printer.lan`, не отправляются VPN-серверу.
- Адрес сайта, который есть и в обходе DPI, и в списке «без VPN», определяется через сервер из **DNS for these sites / DNS для этих сайтов**. Подбор стратегии при подключённом VPN определяет адреса сайтов там же.
- Kill-switch и постоянная блокировка держат и трафик, который компьютер пересылает за другие устройства: контейнеры, виртуальные машины за NAT, раздачу интернета.
- Kill-switch держит блокировку и при сбое службы Vair во время подключения: в режиме TUN — пока служба не запустится снова, и ещё 20 секунд, в режиме PROXY — до конца подключения. Если снять блокировку не удалось, программа сообщает об этом.
- Цепочка: загрузка XHTTP с отдельным адресом (`downloadSettings`) идёт через предыдущий сервер. Порт, который соединяет два движка, закрыт логином.
- Пинг и тест скорости серверов WireGuard идут через сам сервер.
- Отпечаток сертификата (`pinSHA256`) и ECH в ссылках Hysteria2 действуют. Снятая галочка **Allow insecure / Разрешить небезопасное** включает проверку сертификата при любой записи этого параметра в ссылке.
- Веб-интерфейс управляет только Vair: буфер обмена, экран и файлы компьютера с другого устройства недоступны. Он отвечает только устройствам из локальных сетей компьютера и не принимает запросы от других страниц в браузере.
- Подписки и списки загружаются только по https, если их адрес начинается с https, в том числе при перенаправлении. Следующий сервер не получает адрес подписки.
- Копии конфигураций движков и журнал sing-box не остаются на диске. Отчёт для диагностики скрывает всё, что обещает его окно, при любой записи имён и адресов.
- Удалённый доступ не попадает в файл экспорта и не берётся из файла при импорте. Настройки, которых нет в файле, импорт не меняет.
- Служба Vair запускает sing-box только с той конфигурацией, которую может создать программа.
#### Windows
- Служба и программа запускают системные программы (PowerShell, netsh) по полному пути.
- Правила брандмауэра для общего прокси в локальной сети открывают порты только для Vair и sing-box.
- Файлы-источники на других компьютерах сети импортируются выключенными.
#### Linux
- Kill-switch держит блокировку 20 секунд после сбоя программы и после неудачной смены сервера.
- Пока kill-switch держит блокировку без туннеля, запросы DNS не уходят и к роутеру.
- Служба Vair выполняет команды только той учётной записи, для которой её установили, и root.

---

### Added
- Release files are built on GitHub from this version's code, and each has a provenance attestation. To check one: `gh attestation verify <file> -R lm705/vair`.
#### Windows
- When Windows treats the current network as public, the settings warn that other devices may not be able to reach the web interface and the local proxy.

### Changed
- Engines updated: xray 26.12.22, sing-box 1.14.11.
- **PING ALL**, **SPEED ALL** and **IP ALL** check the rows in the order they have on the screen and leave out the hidden ones. Stopping a test leaves the earlier results in the rows.
- Without a network the tests do not start, and AUTO waits for the network and says so.
- Turning **Save logs to a file** off deletes the log file.
- In Russian, the **Server certificate** row on the **session** tab names how the certificate is checked.
- When the server's certificate does not match the one pinned in the link, the ping and the connection name that as the reason.
- Proxies with a `dialer-proxy` in a Clash file are not imported.

### Fixed
- Choosing another server and **disconnect** stop a connection attempt at once. A configuration that cannot be connected does not end the current connection.
- When an engine of the connection or the Vair service stops by a fault, the program says so and names the reason.
- A mistake in one routing rule does not keep the connection from starting: the rule is left out, with a line in the log.
- After a failed change of server in PROXY mode the system proxy goes back to what it was.
- Chains work with a login on the local proxy, with Hysteria2 and TUIC after an xray server and with a server on the home network after the first one, and are restored whole at start.
- Configurations with ws, httpupgrade and xhttp without TLS and without `host=` connect through a CDN. Servers whose name has only an IPv6 address connect too.
- In TUN mode HTTP/3 (QUIC) works through VLESS with `flow=xtls-rprx-vision-udp443`.
- The upload and download speed of Hysteria2, the `keepalive` of WireGuard and the number of **Mux** connections act as they are set.
- **TUN Direct DNS** and **TUN Remote DNS** take addresses with a port, IPv6 addresses and `tls://`. The own-address DNS fields say when an address cannot be used.
- Shadowsocks, Hysteria2, TUIC, Trojan, vmess and WireGuard links with `+`, `%`, `?`, `#` in the password, the key or the name are imported and saved as they are.
- A list of HTTP proxies such as `http://user:pass@host:port` from the clipboard is added as configurations.
- Configurations that differ only in Hysteria ports, `headerType`, the gRPC/xhttp mode or the mKCP seed do not count as duplicates.
- When one of a tab's sources fails to load, its configurations stay in place. Long subscriptions load on a slow connection too, files from GitHub over 1 MB too, and source files in base64 too.
- Test results, names and the actions in a row belong to the configuration they were made for, even when the list was refreshed meanwhile.
- When the list of tabs or the settings cannot be read, Vair takes the copy made at the last start and shows a notification.
- Settings changed at the same time in several windows or in the web interface are all saved.
- A list of sites that did not load directly is loaded through the tunnel right after connecting. A web page in place of a list is not saved.
- AUTO checks the servers of a tab as soon as it is added to the candidates, and checks again when none has answered.
- When AUTO's only candidate stops answering, the connection bar and a notification say so. The connection recovers as soon as the server answers again.
- **Switch now** says when there is nothing to switch to.
- **Service check** tells correctly whether ChatGPT, Claude, Gemini and Netflix are open, and shows a service's own fault or a check for robots as "no answer".
- The DPI bypass for VPN servers also acts on SOCKS over TLS, Shadowsocks with ShadowTLS or v2ray-plugin over TLS, XHTTP over HTTP/3, a separate XHTTP download address (`downloadSettings`), and QUIC and WireGuard servers given as JSON.
- Connecting to a new server waits until the DPI bypass acts on it. When the bypass starts together with the program, AUTO and the restored connection wait for it.
- The backup route through the VPN for the DPI bypass's sites works in every routing mode, also takes over when the bypass has stopped by itself, and does not reconnect the VPN every few minutes.
- The check of strategies for sites leaves the bypass for VPN servers on, and stops and names the reason when TUN or the kill-switch is turned on.
- The DPI bypass's strategy package is downloaded before the bypass is stopped. When GitHub cannot be reached, Vair takes the package from the mirror.
- After a lost connection the web interface reconnects and shows the current state. It says when Vair cannot be reached or the access key has changed.
- The **warn+** log filter shows all of Vair's warnings. The sing-box error `read http request: EOF` does not show up in the log of a working connection.
#### Windows
- The system proxy is also set for PPPoE, dial-up and VPN connections made in Windows itself.
- TUN mode works while the computer shares its connection: Mobile Hotspot or Internet Connection Sharing is on. All traffic then goes through the VPN, the sites and apps "without VPN" included.
- An update of the portable version goes through on a slow connection too.
- When administrator rights are refused on restarting Vair, the program opens again without them.
#### Linux
- With the Vair service installed, the computer is not left without a network after it starts.
- Stopping the service or removing the package during a connection with the kill-switch on does not leave the computer without a network.
- After an engine ends by a fault, the service removes its routes and DNS settings.
- Arch Linux: after a package update the Vair service runs the new version at once.

### Security
- The addresses of WireGuard servers, SOCKS and HTTP proxies, a separate XHTTP download address (`downloadSettings`) and ECH keys are looked up through **Bootstrap DNS**, like the addresses of the other servers. The Bootstrap DNS servers from the list are asked only over DNS over HTTPS.
- WireGuard in PROXY mode: the addresses of sites are looked up through the VPN, at the **TUN Remote DNS** server.
- PROXY mode on sing-box: the DNS queries that programs send through the proxy go through the VPN. With **PROXY Kill-switch** on, the addresses of sites outside the proxy are asked of **TUN Direct DNS**.
- TUN mode: the names of sites with the local network's ending, such as `example.com.lan`, are not sent to the router. Add a device whose name looks the same (`git.dev.lan`) to **Static hosts**.
- PROXY mode: the names of devices on the local network, such as `printer.lan`, are not sent to the VPN server.
- The address of a site that is both on the DPI bypass and on the without-VPN list is looked up at the server in **DNS for these sites**. The check of strategies beside a connected VPN looks up its sites there too.
- The kill-switch and the persistent block also hold the traffic the computer forwards for other devices: containers, virtual machines behind NAT, a shared connection.
- The kill-switch keeps its block when the Vair service fails during a connection: in TUN mode until the service runs again and for 20 more seconds, in PROXY mode until the end of the connection. If the block could not be removed, the program says so.
- Chains: an XHTTP download from a separate address (`downloadSettings`) goes through the server before it. The port that joins the two engines is closed with a login.
- The ping and the speed test of WireGuard servers go through the server itself.
- The certificate pin (`pinSHA256`) and ECH in Hysteria2 links take effect. Clearing **Allow insecure** turns the certificate check on whichever way the link writes that parameter.
- The web interface controls only Vair: the computer's clipboard, screen and files cannot be reached from another device. It answers only devices on the computer's local networks and takes no requests from other pages in the browser.
- Subscriptions and lists whose address starts with https are loaded only over https, redirects included. The next server does not get the subscription's address.
- Copies of the engines' configurations and the sing-box log do not stay on the disk. The diagnostics report hides all that its window promises, whichever way names and addresses are written.
- Remote access is not written to an export file and is not taken from one on import. An import does not change the settings that the file does not hold.
- The Vair service runs sing-box only with a configuration the program itself could have made.
#### Windows
- The service and the program run system programs (PowerShell, netsh) by their full path.
- The firewall rules for sharing the proxy on the local network open the ports only to Vair and sing-box.
- Source files on other computers of the network are imported turned off.
#### Linux
- The kill-switch keeps its block for 20 seconds after the program fails, and after a failed change of server.
- While the kill-switch blocks without a tunnel, DNS queries do not go to the router either.
- The Vair service takes commands only from the account it was installed for and from root.

## [3.1.0] - 2026-12-21

### Добавлено
- Обход DPI для серверов QUIC (Hysteria, Hysteria2, TUIC) и WireGuard, в том числе WARP: **Bypass for QUIC servers / Обход для QUIC-серверов** и **Bypass for WireGuard servers / Обход для WireGuard-серверов** на вкладке **VPN servers / VPN-серверы** панели обхода DPI. Оба по умолчанию выключены. У каждой группы свои стратегии и своя кнопка **Find a strategy by ping / Подобрать стратегию по пингу**.
- Отчёт для диагностики: **Settings → System → Save diagnostics… / Настройки → Система → Сохранить диагностику…**. Сохраняет на рабочий стол zip-файл с настройками, состоянием подключения и сети и концом лога. Адреса серверов и сайтов заменены метками, пароли и ключи в него не попадают, файл никуда не отправляется.
- Кнопка **save diagnostics / сохранить диагностику** рядом с причиной неудачного подключения.
- **Auto-refresh of candidate tabs (minutes) / Автообновление вкладок-кандидатов (минуты)** в панели AUTO: интервал и переключатель для каждой вкладки из **Candidate tabs / Вкладки-кандидаты**. Это та же настройка, что **Auto-refresh / Автообновление** в настройках вкладки, изменение видно в обоих местах.

### Изменено
- Движки обновлены: sing-box 1.14.10, zapret2 1.0.9 (winws2 и nfqws2).
- Если в режиме TUN трафик не идёт через туннель, строка подключения называет причину. Если сервер при этом отвечает, AUTO не считает его нерабочим. ([#7](https://github.com/lm705/vair/issues/7))
#### Windows
- Проверка туннеля ждёт до 25 секунд, пока трафик пойдёт в туннель.
- Программа ставится в выбранную папку, а служба, движки и деинсталлятор — всегда в Program Files\Vair. Установщик показывает это под полем выбора папки и на странице **Ready to Install / Всё готово к установке**.
- При обновлении установщик удаляет службу и движки из прежней папки, а при смене папки программы — и прежнюю копию программы.
- Служба переносит правила брандмауэра и **Persistent kill-switch / Постоянный kill-switch** на новые пути.

### Исправлено
#### Windows
- Служба удаляет скрытые адаптеры vair-<номер>, оставшиеся после сеансов TUN: при запуске и после каждого отключения. Удаление Vair убирает все.
- Обновление при подключённом VPN проходит до конца: установщик сам завершает программу и движки, если они не закрылись по запросу.

### Безопасность
- С **TUN Kill-switch / TUN: Kill-switch** соединения, открытые до подключения, останавливаются, как только начинается подключение, и не уходят мимо туннеля.
#### Windows
- Служба не запускает программы из папки, которую может изменить кто-то кроме администраторов. TUN и обход DPI тогда не включаются, причина называет папку.
- Деинсталлятор запускает Vair.exe из папки программы, только если совпала контрольная сумма.
- Портативная копия с правами администратора на компьютере без службы распаковывает движки в C:\ProgramData\Vair\portable\bin.

---

### Added
- DPI bypass for QUIC (Hysteria, Hysteria2, TUIC) and WireGuard servers, WARP included: **Bypass for QUIC servers** and **Bypass for WireGuard servers** on the **VPN servers** tab of the DPI bypass panel. Both are off by default. Each group has its own strategies and its own **Find a strategy by ping** button.
- Diagnostics report: **Settings → System → Save diagnostics…**. Saves a zip file on the desktop with the settings, the state of the connection and the network, and the end of the log. Addresses of servers and sites are replaced with tokens, passwords and keys are left out, and the file is not sent anywhere.
- A **save diagnostics** button next to the reason of a failed connection.
- **Auto-refresh of candidate tabs (minutes)** in the AUTO panel: an interval and a switch for each tab in **Candidate tabs**. It is the same setting as **Auto-refresh** in the tab's settings, and a change shows in both places.

### Changed
- Engines updated: sing-box 1.14.10, zapret2 1.0.9 (winws2 and nfqws2).
- When traffic does not go through the tunnel in TUN mode, the connection bar names the cause. If the server answers, AUTO does not count it as down. ([#7](https://github.com/lm705/vair/issues/7))
#### Windows
- The tunnel check waits up to 25 seconds for traffic to go into the tunnel.
- The program goes to the folder you choose, and the service, the engines and the uninstaller always to Program Files\Vair. The setup shows this under the folder field and on the **Ready to Install** page.
- An update removes the service and the engines from the old folder, and the old copy of the program when its folder changed.
- The service moves the firewall rules and **Persistent kill-switch** to the new paths.

### Fixed
#### Windows
- The service removes the hidden vair-<number> adapters left after TUN sessions: when it starts and after every disconnect. Uninstalling Vair removes them all.
- An update with the VPN connected goes through: the setup ends the program and the engines itself if they do not close when asked.

### Security
- With **TUN Kill-switch**, connections opened before connecting stop as soon as the connection starts and do not go around the tunnel.
#### Windows
- The service runs no program from a folder that anyone but administrators can change. TUN and the DPI bypass then do not start, and the reason names the folder.
- The uninstaller runs Vair.exe from the program's folder only if its checksum matches.
- A portable copy run as administrator on a computer without the service unpacks the engines to C:\ProgramData\Vair\portable\bin.
