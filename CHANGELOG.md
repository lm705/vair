# Changelog

**Русский.** Изменения в каждой версии Vair. Раздел **Unreleased** — то, что уже есть в ветке `dev` и войдёт в следующую версию. Описание релиза на GitHub берётся из раздела версии. Версии до 3.1.0 описаны на странице [Releases](https://github.com/lm705/vair/releases).

**English.** The changes in each Vair version. **Unreleased** lists what is already on the `dev` branch and goes into the next version. A release's notes on GitHub are its section here. Versions before 3.1.0 are described on the [Releases](https://github.com/lm705/vair/releases) page.

## [Unreleased]

### Добавлено
- Файлы релиза собираются на GitHub из кода этой версии, у каждого есть аттестация происхождения. Проверка: `gh attestation verify <файл> -R lm705/vair`.
- Если Windows считает текущую сеть общедоступной, настройки предупреждают, что другие устройства могут не подключиться к веб-интерфейсу и локальному прокси.

### Изменено
- Движки обновлены: xray 26.12.22, sing-box 1.14.11.
- После выключения **Save logs to a file / Сохранять логи в файл** файл журнала удаляется: в нём записаны адреса посещённых сайтов.
- Если сертификат сервера не совпадает с закреплённым в ссылке, пинг и подключение называют эту причину вместо «трафик не идёт».
- Строка **Server certificate / Проверка сертификата** на вкладке **session** называет способ проверки: **включена**, **выключена (allowInsecure)**, **по закреплённому SHA-256**, **по имени из ссылки**, **по ключу REALITY**.

### Исправлено
- Ошибка sing-box `read http request: EOF` больше не появляется в логе работающего подключения.
- Для конфигурации с `allowInsecure`, которая работает через xray, строка **Server certificate / Проверка сертификата** показывает **включена**: сертификат в этом случае проверяется.
- Импорт ссылок: больше не отбрасываются ссылки Shadowsocks с `+` в base64, Hysteria2 с несколькими портами в адресе (`host:443,20000-30000`), Hysteria2 и TUIC с символом `%` в имени, Trojan с `?` в имени, vmess с полем неожиданного типа.
- Пароли с `+`, `#`, `?` и `%` в ссылках Shadowsocks 2022, Trojan и SOCKS/HTTP читаются и сохраняются без искажений.
- Имена с `#` и `+` («DE #1», «A+B») сохраняются целиком, в том числе после переименования.
- Форма правки больше не теряет плагин Shadowsocks, если в ссылке он записан с `;`.
- Ключи WireGuard в любом виде base64 и `reserved` в base64 из ссылок принимаются.
- Конфигурации, которые отличаются только портами Hysteria, `headerType`, режимом gRPC/xhttp или seed mKCP, больше не считаются дубликатами.
- Список HTTP-прокси вида `http://user:pass@host:port` из буфера обмена добавляется как конфигурации, а не как подписки.
- Подключённый сервер подсвечивается на всех вкладках, где он есть, даже если его ссылка записана иначе или имя vmess отличается.
- Фильтр журнала **warn+** показывает все предупреждения Vair: раньше часть из них в него не попадала.
- Скорость отдачи и загрузки в конфигурациях Hysteria2 передаётся движку: раньше поля формы и `up=`/`down=` в ссылке ни на что не влияли.
- При первом запуске на миг не появляется сообщение, что конфигурации скрыты фильтром исключений.
- Веб-интерфейс после обрыва связи (телефон уснул, сменилась сеть) переподключается и показывает текущее состояние, а не то, что было до обрыва.
- Имя VPN-сервера больше не запрашивается открытым DNS у серверов Bootstrap DNS из списка и у своего сервера, который уже отвечал по DNS over HTTPS: раньше для этого хватало одного неудачного запроса.
- Снятая галочка **Allow insecure** действительно включает проверку сертификата. Раньше она не срабатывала, если ссылка Hysteria2, TUIC или AnyTLS записывала этот параметр другим именем.
- Прокси из файла Clash с `dialer-proxy` больше не импортируются: такой сервер подключался напрямую, в обход прокси, через который должен идти.
- Отпечаток сертификата в ссылках Hysteria2 (`pinSHA256`) проверяется: подключение принимается только от сервера с этим сертификатом. Раньше отпечаток не проверялся. Такие конфигурации работают на xray.
- ECH в ссылках Hysteria2 (`ech=`) применяется: имя сервера не видно в сети. Раньше параметр отбрасывался без сообщения.
- Сервер, у имени которого есть только адрес IPv6, больше не считается несуществующим.
- Ссылка с портом вне 1–65535 или VLESS без UUID показывается в списке как ошибочная.
- Новая ссылка в **Свои правила — через VPN (по ссылке)** в режиме **Только заблокированное в РФ** действует с первого подключения к серверу Hysteria2, TUIC или WireGuard, а не со второго.
- В режиме TUN HTTP/3 (QUIC) работает через VLESS с `flow=xtls-rprx-vision-udp443`, а сайты в цепочке, последний сервер которой использует `xtls-rprx-vision`, открываются без задержки: раньше решение принималось по первому серверу цепочки.
- Правило, на котором xray или sing-box не запускается, больше не мешает подключению: опечатка в `geosite:` или `geoip:`, неверный адрес или выражение в правилах JSON, ещё не скачанный список режима **Только заблокированное в РФ**. Такое правило пропускается с записью в журнале, а поле правил сразу сообщает, что категории нет в базах xray.
- Списки сайтов по ссылке в формате hosts читаются правильно: комментарий в конце строки больше не принимается за сайт, из строки берутся все имена.
- HTTPUpgrade с `?ed=` в пути и VMess с шифром, которого нет в sing-box, работают, когда конфигурацию запускает sing-box.
- Конфигурации с транспортом ws, httpupgrade или xhttp без TLS и без `host=` передают серверу его имя, а не IP-адрес: подключения через CDN по таким ссылкам работают.
- WireGuard: `keepalive` из ссылки и `persistent-keepalive` из Clash передаются движку.
- После быстрой смены вкладки, фильтра или подключения больше не появляются счётчики, сведения о подписке, выделение, пинг и внешний IP, запрошенные до неё.
- Две настройки, изменённые одна сразу за другой, сохраняются обе.
- Вкладка **session** в режиме PROXY с kill-switch показывает DNS-сервер, к которому движок обращается за адресами сайтов мимо прокси. Раньше там всегда был указан системный.
- Время сеанса в строке подключения не отстаёт, пока окно свёрнуто или закрыто другими.
- Сообщения о перетащенных файлах и об установке службы Vair переведены на русский, а неудачная вставка конфигураций больше не проходит молча.
- После разворачивания или сужения окна кнопка выбора колонок стоит ровно под фильтром по типу.
- Когда открыты и программа, и веб-интерфейс, новая вкладка остаётся на экране. Раньше второе окно иногда переключало программу на Sources, в том числе при открытии веб-интерфейса.
- Конфигурации, вставленные сразу после переключения вкладки, попадают в открытую вкладку, а не в прежнюю.
- Проверка утечек, прямой запрос к сайтам обхода DPI и системный DNS работают на подключении PPPoE и через модем.
- Linux: с установленной службой Vair компьютер больше не загружается без сети. systemd иногда не запускал NetworkManager из-за ошибки в файле службы.
- Linux: если движок туннеля аварийно завершился, служба убирает и его правила маршрутизации IPv6, а блокировка kill-switch снимается, если программа не подключилась снова. Раньше эти правила оставались, а без запущенной программы блокировка держалась до перезапуска службы.
- Linux: если программа и движок туннеля аварийно завершились одновременно, служба убирает всё, что движок настроил в системе. Раньше DNS на компьютере не работал до следующего подключения.
- Linux: если движок туннеля не запустился, программа сразу называет причину. Раньше она сначала показывала подключение, а затем его обрыв без причины.
- Arch Linux: после обновления пакета служба Vair сразу работает в новой версии. Раньше до перезагрузки работала старая.
- Если блокировку kill-switch снять не удалось, программа и удаление программы сообщают об этом. Раньше кнопка снятия блокировки могла исчезнуть, хотя блокировка оставалась.
- Туннель не закрывается, если служба Vair один раз не ответила вовремя, например на сильно загруженном компьютере.
- Конфигурация, которую нельзя подключить, больше не обрывает текущее подключение: причина показывается сообщением.
- Если во время подключения выбрать другой сервер или нажать **disconnect**, начатая попытка сразу прекращается. Раньше все попытки выполнялись по очереди.
- Если аварийно завершился любой из движков подключения, программа закрывает его и называет причину. Раньше без xray в режиме TUN или без одного из движков цепочки она продолжала показывать **connected**.
- Когда соединение обрывается, а kill-switch ещё держит блокировку, строка подключения говорит об этом при любой причине обрыва. Это сообщение теперь всегда переведено на русский.
- Причина обрыва показывается и тогда, когда подключённая конфигурация за это время пропала из вкладки.
- Если движок не запустился, строка подключения всегда показывает его сообщение об ошибке. Иногда вместо него было только «остановился».
- Цепочка, подключённая в режиме TUN, восстанавливается при запуске целиком. Раньше программа подключалась напрямую к её первому серверу.
- После неудачной смены сервера в режиме PROXY системный прокси возвращается к прежней настройке. Раньше он оставался направлен на порт, где уже никто не отвечает.
- Если служба Vair остановилась из-за сбоя во время подключения, программа сообщает об этом, а kill-switch держит блокировку, пока служба не запустится снова, и ещё 20 секунд. В режиме PROXY блокировка держится до конца подключения. Раньше блокировка пропадала вместе со службой, и трафик шёл напрямую, а программа показывала, что подключение работает.
- Linux: остановка службы или удаление пакета во время подключения с включённым kill-switch больше не оставляет компьютер без сети.
- Проверка связи с прежним сервером больше не обрывает новое подключение, если вы успели переключиться во время проверки.
- Локальный порт прокси продолжает работать после единичной ошибки приёма соединения. Раньше он переставал отвечать до следующего подключения.
- Если системный прокси включить не удалось, прежняя настройка возвращается целиком, а программа показывает уведомление. Раньше об этом ничего не сообщалось.
- Копии конфигураций, с которыми запускались движки, и журнал sing-box больше не остаются на диске. В них были адреса и ключи серверов, в том числе удалённых из программы. Оставшиеся от прежних версий и после сбоя файлы удаляются при запуске.
- Отчёт для диагностики скрывает всё, что обещает его окно, как бы это ни было записано: имена серверов и сайтов с заглавными буквами и не латиницей, префиксы IPv6, логины и пароли в адресах, ссылки на конфигурации и правила `keyword:` и `regexp:` в журнале. Часового пояса и имени файла фона в отчёте больше нет.
- Отчёт для диагностики берёт конец журнала и тогда, когда файл журнала только что начат заново: недостающие строки читаются из прошлого файла.
- Строки, которые приходят в момент открытия журнала, не теряются и не показываются дважды.
- Веб-интерфейс сообщает, если связь с Vair пропала или ключ доступа изменён. Раньше страница молча показывала старые данные.
- Веб-интерфейс запрашивает состояние заново, если телефон не успел принять часть событий. Раньше они терялись.
- Если нажать **New key / Новый ключ** или сменить порт на самой странице веб-интерфейса, она продолжает работать.
- Кнопка **Copy / Копировать** у ссылки на веб-интерфейс работает и на его странице.
- Если веб-интерфейс не запустился, настройки называют верную причину. Раньше там всегда было написано, что порт занят другой программой.
- В адресах веб-интерфейса больше нет адреса самого туннеля Vair.
- Ссылка `vair://`, с которой запущена программа, открывается в её окне, а не на открытой странице веб-интерфейса.
- Подключение, тесты и звезда в строке действуют на ту конфигурацию, которую вы нажали, даже если список в этот момент обновился.
- Если список вкладок или настройки не читаются (файл повреждён или занят другой программой), Vair берёт копию, сделанную при прошлом запуске, и показывает уведомление. Раньше список вкладок мог быть перезаписан пустым, а о настройках сообщал только лог.
- Если один из источников вкладки не загрузился, его конфигурации остаются на месте, а уведомление называет причину. Раньше они пропадали, если загрузился другой источник этой вкладки.
- Обновление, которое закончилось после того, как вы изменили или убрали источники вкладки, больше не возвращает прежние источники и конфигурации.
- Результаты тестов и новые имена после перезапуска остаются у своих конфигураций. Раньше, если список за это время обновился, они могли достаться другой строке.
- Строки можно перемещать и во время **PING ALL** и **SPEED ALL**.
- После перезапуска посреди теста строки больше не показывают, что проверка ещё идёт.
- Если в форме правки указать другой сервер, внешний IP прежнего сервера со строки пропадает.
- Настройка, изменённая в одном окне, больше не возвращает прежние значения настроек, которые в это время изменили в другом: в панели AUTO или веб-интерфейсе.
- Импорт из GitHub загружает файлы больше 1 МБ. Раньше такой список приходил пустым.
- Длинная подписка загружается и на медленном подключении: раньше на всю загрузку отводилось 15 секунд.
- Источник-файл в base64 читается, а в файле, сохранённом Блокнотом с меткой UTF-8, больше не теряется первая конфигурация.
- Порты локального прокси по умолчанию не совпадают с портом удалённого доступа.
- После импорта настроек из файла переключатель обхода DPI показывает, работает ли обход на этом компьютере, а не на том, где сделан файл.
- Список сайтов для маршрутизации, который не удалось загрузить напрямую, Vair загружает через туннель сразу после подключения. Раньше повторная попытка была только через полчаса.
- Вместо списка сайтов больше не сохраняется веб-страница, которой ответил сервер: остаётся прежний список.
- Фильтр `unlock:` в таблице обновляется, когда проверка сервисов закончилась.
- Общий трафик в статистике не считается дважды в момент отключения, а в журнале сеансов нет трафика за время, когда статистика была выключена.
- Если обход DPI включается вместе с программой, восстановление подключения и AUTO ждут его запуска. Раньше подключение могло пройти без обхода, и строка подключения сразу просила переподключиться.
- Обход DPI для VPN-серверов: подключение к новому серверу ждёт, пока движок действительно его примет. Раньше первое подключение или проверка могли уйти без обхода.
- Обход DPI больше не показывается выключенным после перезапуска движка и включённым после потери связи со службой.
- Проверка обновлений пакета стратегий обхода DPI скачивает пакет до остановки обхода. Раньше при медленном или недоступном GitHub обход нельзя было выключить, а неудачная загрузка перезапускала его.
- Если вместо пакета стратегий провайдер отдаёт свою страницу, Vair берёт пакет с зеркала.
- Подбор стратегии для сайтов не отключает обход для VPN-серверов, а подключение на время подбора не просит переподключиться.
- Если во время подбора стратегии для сайтов включается TUN или kill-switch, подбор останавливается и называет причину. Раньше он продолжался и давал неверный результат.
- Во время подбора стратегии для VPN-серверов PING ALL, SPEED ALL, IP ALL и проверка отдельных серверов не запускаются: их результат зависел бы от проверяемой стратегии.
- Подбор стратегии для серверов QUIC и WireGuard проверяет до 15 конфигураций: больше серверов по UDP движок обхода не держит, и остальные проверялись без обхода.
- Одна строка подписки с адресом 127.0.0.1 или недопустимым именем сервера больше не отключает обход DPI целиком.
- Обход для VPN-серверов действует также на SOCKS поверх TLS, Shadowsocks с ShadowTLS или v2ray-plugin поверх TLS, XHTTP через HTTP/3 и на серверы QUIC и WireGuard, заданные через JSON.
- Панель session показывает стратегию обхода для вида сервера, к которому вы подключены, а если обход на него не действует — называет причину.
- Запасной путь через VPN срабатывает и тогда, когда обход DPI остановился сам или провайдер блокирует его DNS-сервер.
- Если стратегия работает с перебоями, запасной путь больше не переподключает VPN каждые несколько минут: после каждого нового сбоя набор возвращается на обход позже.
- Если списки выбранных наборов не удалось прочитать, панель обхода DPI говорит, что их сайты идут через VPN.
- Запасной путь через VPN действует во всех режимах маршрутизации. Раньше в режимах, где через VPN идут только выбранные или заблокированные сайты, набор, который обход не открывает, мог идти напрямую.
- Остановленный тест больше не считается неудачей сервера: в строке остаётся прежний результат, а история замеров не меняется.
- Тест останавливается сразу, даже если сервер принял соединение и молчит. Раньше **SPEED ALL** и **RELOAD** ждали, пока истечёт время загрузки.
- Без подключения к сети тесты не запускаются, а начатые останавливаются. Раньше все серверы в таблице отмечались как недоступные.
- **PING ALL**, **SPEED ALL** и **IP ALL** проверяют строки в том порядке, в котором они стоят на экране, и не проверяют скрытые.
- Одновременные тесты больше не получают один и тот же порт. Раньше тест мог измерить другой сервер.
- Если проверить строку кнопкой во время **PING ALL**, в ней остаётся последний результат, а не части двух тестов.
- После автообновления вкладки её серверы проверяются один раз. Раньше вкладка, из которой выбирает AUTO, проверялась дважды, а если шёл **PING ALL**, не проверялась совсем.
- **Service check / Проверка доступа** верно определяет, открыты ли ChatGPT, Claude, Gemini и Netflix. Раньше ChatGPT и Claude отмечались как доступные на любом сервере, а отказы Gemini и Netflix программа не замечала.
- **Service check / Проверка доступа** показывает «нет ответа», если сервис ответил «слишком много запросов», сообщил о своей ошибке или потребовал пройти проверку на робота. Раньше это считалось отказом.
- После остановки и нового запуска **Service check / Проверка доступа** в таблице больше нет ответов прошлой проверки.
- Фильтр `unlock:` помнит ответы и тогда, когда обновление списка меняет имена конфигураций.
- AUTO: проверка прежнего подключения больше не влияет на новое. Раньше AUTO мог уйти с сервера, к которому только что подключился.
- AUTO: без подключения к сети программа ждёт его и показывает это. Раньше она перебирала серверы и отмечала их как недоступные.
- AUTO: если ни один кандидат не ответил, их проверка повторяется — через минуту, затем реже, до одного раза в 10 минут. Раньше AUTO перебирал их по старым результатам.
- AUTO: если перестал отвечать единственный кандидат, строка подключения и уведомление говорят об этом, а подключение восстанавливается, как только сервер снова отвечает. Раньше оставалось **connected**.
- AUTO: серверы вкладки, добавленной в кандидаты, проверяются сразу. Раньше AUTO не выбирал их до следующего обновления или **PING ALL**.
- AUTO: пауза сервера после неудачи сохраняется и тогда, когда обновление списка меняет его имя.
- **Switch now / Переключить сейчас** сообщает, что переключаться не на что, если во вкладках-кандидатах есть только текущий сервер. Раньше кнопка ничего не делала.
- AUTO уходит с переставшего отвечать сервера и тогда, когда часы компьютера в это время подводятся.
- **Mux** собирает в одно соединение с сервером столько соединений, сколько указано в настройке, а не всегда до 128.
- **TUN Direct DNS** и **TUN Remote DNS**: порт в адресе (`192.168.1.5:5353`, `https://адрес:8443/…`), IPv6-адреса и `tls://адрес:853` работают. Раньше порт терялся, а IPv6-адрес обрезался.
- **TUN Direct DNS** с адресом вида `https://IP/dns-query` спрашивает сервер через DoH. Раньше запросы на этот адрес уходили обычным DNS.
- Поля своего адреса **Bootstrap DNS**, **TUN Direct DNS** и **TUN Remote DNS** сообщают, если адрес не подходит. Раньше вместо него молча использовался сервер по умолчанию.
- Цепочка, которой нужны оба движка, работает и с авторизацией на локальном прокси. Цепочка с Hysteria2 или TUIC после сервера xray работает, когда имя сертификата (SNI) не ведёт на этот сервер.
- Внутренний порт, через который соединяются два движка в цепочке, закрыт логином, который создаётся при каждом запуске: другие программы на компьютере не могут им пользоваться.
- Цепочка, где первый сервер работает на xray, а за ним стоит Hysteria2, TUIC или WireGuard с адресом домашней сети (`192.168.…`, `10.…`), подключается.
- Обход DPI для VPN-серверов действует и на отдельный адрес загрузки XHTTP (`downloadSettings`).
#### Windows
- Настройки сохраняются и тогда, когда их файл на мгновение занят другой программой — антивирусом или резервным копированием.
- Системный прокси включается и для подключений PPPoE, модемных и VPN, созданных в самой Windows. Раньше он включался только для локальной сети, и при интернете через такое подключение программы шли в обход Vair.
- Команды PowerShell, которые запускает Vair, работают и тогда, когда программа запущена из окна PowerShell 7. Раньше Windows PowerShell 5.1 пытался загрузить модули версии 7 и не находил команды из них.
- Обновление портативной версии не обрывается на медленном подключении: раньше на загрузку отводилось 20 минут.
- Если отказать в правах администратора при перезапуске Vair, программа открывается снова без них. Раньше она просто закрывалась.
- Режим TUN работает, пока компьютер раздаёт интернет: включён мобильный хот-спот или общий доступ к подключению. Раньше VPN-сервер и сайты «без VPN» были недоступны. Пока раздача включена, через VPN идёт весь трафик, в том числе сайты и приложения «без VPN».

### Безопасность
- Служба Vair запускает sing-box только с той конфигурацией, которую может создать программа. Раньше другая программа, запущенная от имени того же пользователя, могла обойти эту проверку и записать файл или запустить программу с правами системы (Windows) или root (Linux).
- Windows: служба и программа запускают системные программы (PowerShell, netsh) по полному пути. Раньше они искались по переменной PATH, и вместо них могла запуститься чужая программа с правами службы.
- Windows: правила брандмауэра для общего прокси в локальной сети открывают порты только для Vair и sing-box. Раньше TCP-порты открывались для любой программы, которая их займёт.
- Linux: если программа упала, kill-switch держит блокировку ещё 20 секунд, как на Windows. Так же она остаётся после неудачной попытки подключения при смене сервера. Раньше в этих случаях блокировка снималась сразу.
- Linux: служба Vair выполняет команды только той учётной записи, для которой её установили, и root. Раньше в системах, где у всех пользователей одна основная группа, службой мог управлять любой из них.
- Kill-switch и постоянная блокировка держат и трафик, который компьютер пересылает за другие устройства: контейнеры, виртуальные машины за NAT, раздачу интернета. Под блокировкой он идёт только через туннель, а на Linux ещё и в локальную сеть, если она разрешена. Раньше, пока туннеля не было, он выходил напрямую.
- Адреса серверов WireGuard, SOCKS и HTTP-прокси, а также отдельного адреса загрузки XHTTP (`downloadSettings`) программа узнаёт сама через **Bootstrap DNS**, по зашифрованному DNS, как и у остальных протоколов. Раньше их искал движок через системный DNS, и имя сервера видел провайдер. Ключи ECH (`ech=имя+udp://…`) тоже больше не запрашиваются открытым DNS.
- Цепочка: соединение загрузки XHTTP с отдельным адресом (`downloadSettings`) тоже идёт через предыдущий сервер. Раньше оно устанавливалось напрямую с этого компьютера.
- Linux: пока kill-switch держит блокировку без туннеля, запросы DNS не уходят и к роутеру. Адрес следующего VPN-сервера в это время узнаёт служба Vair. Раньше при разрешённой локальной сети такие запросы получал роутер, а через него провайдер.
- WireGuard в режиме PROXY: адреса сайтов программа узнаёт через VPN, у сервера **TUN Remote DNS**. Раньше движок спрашивал системный DNS, и провайдер видел имена всех сайтов.
- Пинг и тест скорости серверов WireGuard идут через сам сервер. Раньше они шли напрямую с этого компьютера, и неработающий сервер проходил проверку.
- Режим PROXY на движке sing-box: запросы DNS, которые программы отправляют через прокси, идут через VPN. Раньше на них отвечал системный DNS.
- PROXY Kill-switch на движке sing-box: адреса сайтов мимо прокси узнаются у сервера **TUN Direct DNS**, а сайтов обхода DPI — у сервера из **DNS for these sites / DNS для этих сайтов**. Раньше так было только на xray.
- Режим PROXY: имена устройств локальной сети, например `printer.lan`, больше не отправляются VPN-серверу, и эти устройства открываются.
- Режим TUN: имена сайтов с окончанием локальной сети, например `example.com.lan`, больше не отправляются роутеру, а в режимах, где через VPN идёт только часть сайтов, — и серверу **TUN Direct DNS**. Система сама составляет такие имена, если сайт не найден, и по ним было видно, какой сайт вы открывали. Устройство с похожим именем (`git.dev.lan`) добавьте в **Static hosts / Статические хосты**.
- Режим TUN: обратный поиск имени по адресу самого туннеля больше не отправляется роутеру. По такому запросу было видно, что на компьютере включён VPN.
- Веб-интерфейс управляет только Vair. С другого устройства нельзя прочитать буфер обмена компьютера, снять его экран, указать файл на нём или закрыть программу. Раньше страница не показывала таких кнопок, но сервер выполнял эти запросы, если в них был ключ.
- Веб-интерфейс отвечает только устройствам из локальных сетей компьютера. Раньше на Linux и в портативной версии он отвечал и на внешнем адресе компьютера, если такой есть; ключ при этом тоже требовался.
- Ключ веб-интерфейса больше не остаётся в адресной строке браузера.
- После **New key / Новый ключ** прежнее устройство не получает ответа и на запрос, который отправило до смены ключа.
- Веб-интерфейс не принимает запросы от других страниц, открытых в том же браузере.
- Подписки, списки сайтов и другие загрузки программы не переходят с https на адрес без шифрования. Раньше сервер мог перенаправить туда программу, и список могли прочитать или подменить по дороге.
- При перенаправлении следующий сервер не получает адрес подписки, с которой пришла программа. В этом адресе обычно есть ключ доступа.
- Удалённый доступ не попадает в файл экспорта и не берётся из файла при импорте. Раньше чужой файл мог включить веб-интерфейс с известным его автору ключом.
- Импорт не выключает настройки, которых нет в файле. Раньше файл от старой версии мог выключить kill-switch и защиту от утечек DNS.
- Windows: файлы-источники на других компьютерах сети импортируются выключенными. Чтобы прочитать такой файл, Windows входит на тот компьютер под вашей учётной записью; включите файл в настройках вкладки, если компьютер вам знаком.
- Подбор стратегии обхода DPI при подключённом VPN узнаёт адреса проверяемых сайтов у сервера из **DNS for these sites / DNS для этих сайтов**. Раньше он спрашивал системный DNS, и провайдер видел их имена.
- Сайт, который есть и в обходе DPI, и в списке «без VPN», разрешается через «DNS для этих сайтов». Раньше в режиме TUN его имя уходило в Direct DNS, по умолчанию открытым текстом.

---

### Added
- Release files are built on GitHub from this version's code, and each has a provenance attestation. To check one: `gh attestation verify <file> -R lm705/vair`.
- When Windows treats the current network as public, the settings warn that other devices may not be able to reach the web interface and the local proxy.

### Changed
- Engines updated: xray 26.12.22, sing-box 1.14.11.
- Turning **Save logs to a file** off deletes the log file: it holds the addresses of the sites that were visited.
- When the server's certificate is not the one pinned in the link, the ping and the connection say so instead of "no traffic".
- In Russian, the **Server certificate** row on the **session** tab names how the certificate is checked: «Проверка сертификата: включена» rather than «Сертификат сервера: проверяется».

### Fixed
- The sing-box error `read http request: EOF` no longer shows up in the log of a working connection.
- For a configuration with `allowInsecure` that runs on xray, the **Server certificate** row says **checked**: the certificate is checked in that case.
- Importing links: Shadowsocks links with a `+` in their base64, Hysteria2 with several ports in the address (`host:443,20000-30000`), Hysteria2 and TUIC with a `%` in the name, Trojan with a `?` in the name and vmess with a field of an unexpected type are no longer rejected.
- Passwords with `+`, `#`, `?` and `%` in Shadowsocks 2022, Trojan and SOCKS/HTTP links are read and saved as they are.
- Names with `#` and `+` ("DE #1", "A+B") are kept whole, after a rename too.
- The edit form no longer loses a Shadowsocks plugin written with `;` in the link.
- WireGuard keys in any form of base64, and `reserved` in base64, are accepted in links.
- Configurations that differ only in Hysteria's ports, `headerType`, the gRPC/xhttp mode or the mKCP seed are no longer taken for duplicates.
- HTTP proxies pasted as `http://user:pass@host:port` are added as configurations, not as subscriptions.
- The connected server is lit on every tab that has it, also when its link is written differently or its vmess name differs.
- The log's **warn+** filter shows every warning of Vair's own; some were left out of it.
- The upload and download speed of a Hysteria2 configuration reaches the engine; the form's fields and `up=`/`down=` in links had no effect.
- The first start no longer says for a moment that the exclude filter hides every configuration.
- After a lost connection (the phone slept, the network changed) the web interface reconnects and shows the current state rather than the one from before.
- The VPN server's name is no longer asked in plain DNS at the Bootstrap DNS servers from the list, or at your own server once it has answered over DNS over HTTPS; one failed request used to be enough for that.
- Clearing **Allow insecure** really turns the certificate check on. It had no effect when a Hysteria2, TUIC or AnyTLS link wrote that parameter under another name.
- Clash proxies with `dialer-proxy` are no longer imported: such a server was connected to directly, past the proxy it is meant to be reached through.
- The certificate pin in Hysteria2 links (`pinSHA256`) is checked: only the server with that certificate is accepted. It was not checked before. Such configurations run on xray.
- ECH in Hysteria2 links (`ech=`) is used, so the server's name is not visible on the network. The parameter used to be dropped without a word.
- A server whose name has only an IPv6 address is no longer reported as not existing.
- A link with a port outside 1–65535, or VLESS without a UUID, is shown in the list as broken.
- A new link in **Custom rules — through VPN (URL)** in the **Only blocked-in-Russia resources** mode takes effect from the first connection to a Hysteria2, TUIC or WireGuard server, not from the second.
- In TUN mode HTTP/3 (QUIC) works through VLESS with `flow=xtls-rprx-vision-udp443`, and sites open without a delay through a chain whose last server uses `xtls-rprx-vision`: the chain's first server used to decide.
- A rule xray or sing-box does not start on no longer stops the connection: a misspelt `geosite:` or `geoip:`, a wrong address or expression in the JSON rules, a list of the **Only blocked-in-Russia resources** mode that has not been downloaded yet. Such a rule is left out with a line in the log, and the rules field says at once when a category is not in xray's databases.
- Site lists by URL in the hosts format are read correctly: a comment at the end of a line is no longer taken for a site, and every name on a line counts.
- HTTPUpgrade with `?ed=` in its path, and VMess with a cipher sing-box does not have, work when sing-box runs the configuration.
- Configurations over ws, httpupgrade or xhttp without TLS and without `host=` send the server its name rather than its IP address: connections through a CDN work with such links.
- WireGuard: `keepalive` in a link and `persistent-keepalive` in a Clash entry reach the engine.
- After a quick change of tab, filter or connection, the counters, the subscription line, the selection, the ping and the exit IP asked for before it no longer show up.
- Two settings changed one right after the other are both kept.
- In PROXY mode with the kill-switch, the **session** tab shows the DNS server the engine asks for the addresses of sites outside the proxy. It always named the system one.
- The session time in the connection bar no longer falls behind while the window is minimised or covered.
- The messages about dropped files and about installing the Vair service are translated, and a paste that failed now says so.
- After the window is maximised or narrowed, the columns button lines up with the type filter above it.
- With both the program and the web interface open, a new tab stays on screen. The second window sometimes moved the program to Sources, also when the web interface was opened.
- Configurations pasted right after a switch of tabs go to the tab on screen, not to the one before it.
- The leak check, direct requests to the DPI-bypass sites and the system DNS work on a PPPoE or modem connection.
- Linux: a machine with the Vair service installed no longer boots without a network. systemd at times did not start NetworkManager because of a mistake in the unit file.
- Linux: when the tunnel's engine crashes, the service removes its IPv6 routing rules too, and the kill-switch comes down if the program does not connect again. Before, those rules stayed, and with the program gone the block stood until the service was restarted.
- Linux: when the program and the tunnel engine crash at the same time, the service undoes everything the engine set up in the system. Before, DNS did not work on the computer until the next connection.
- Linux: when the tunnel engine does not start, the program names the reason at once. Before, it first showed a connection and then its loss with no reason given.
- Arch Linux: after a package update the Vair service runs the new version at once. Before, the old one ran until the next boot.
- When the kill-switch block could not be lifted, the program and the uninstaller say so. Before, the button that lifts it could disappear while the block stayed.
- The tunnel is no longer closed when the Vair service misses one answer, for example on a heavily loaded computer.
- A configuration that cannot be connected no longer ends the current connection: a message says why.
- Choosing another server or pressing **disconnect** while a connection is being made ends that attempt at once. Before, the attempts were all made one after another.
- When any engine of a connection crashes, the program closes the connection and says why. Without xray in TUN mode, or without one of a chain's engines, it went on showing **connected**.
- When a connection is lost and the kill-switch still holds the block, the connection bar says so whatever the reason was. In Russian this message is now always translated.
- The reason for a lost connection is shown also when the connected configuration has left its tab meanwhile.
- When an engine does not start, the connection bar always shows its error message. At times it only said that the engine had stopped.
- A chain connected in TUN mode is restored whole at the next start. Before, the program connected straight to its first server.
- After a failed switch of servers in PROXY mode the system proxy goes back to the previous setting. It used to stay pointed at a port where nothing answers any more.
- When the Vair service crashes during a connection, the program says so, and the kill-switch holds the block until the service is running again and for 20 seconds more. In PROXY mode the block holds to the end of the connection. The block used to go with the service: traffic went out directly while the program showed a working connection.
- Linux: stopping the service or removing the package during a connection with the kill-switch on no longer leaves the computer without a network.
- A check of the previous server no longer ends the new connection when you switched while it was running.
- The local proxy port goes on working after one failed accept. Before, it stopped answering until the next connection.
- When the system proxy cannot be set, the previous setting is put back in full and a notification says so. Before, nothing did.
- Copies of the configurations the engines were started with, and a sing-box log, are no longer left on disk. They held server addresses and keys, also of servers deleted from the program. Files left by earlier versions or by a crash are removed at start.
- The diagnostics report hides all that its window says it does, however it is written: server and site names with capital letters or not in Latin script, IPv6 prefixes, logins and passwords in addresses, configuration links and `keyword:` and `regexp:` rules in the log. The time zone and the name of the background picture are no longer in it.
- The diagnostics report has the end of the log also right after the log file is started anew: the missing lines are read from the previous file.
- Log lines that come while the log is being opened are neither lost nor shown twice.
- The web interface says when Vair is out of reach or the access key was changed. Before, the page silently went on showing old data.
- The web interface asks for the state again when a phone could not keep up with the events. Before, those events were lost.
- Pressing **New key** or changing the port on the web interface's own page no longer cuts that page off.
- The **Copy** button at the web interface's link works on its own page too.
- When the web interface does not start, the settings name the right reason. Before, they always said that another program had taken the port.
- The addresses offered for the web interface no longer include the Vair tunnel's own.
- The `vair://` link the program was started with opens in its window, not on a web interface page that happens to be open.
- Connecting, the tests and the star in a row act on the configuration you pressed, also when the list was refreshed at that moment.
- When the tab list or the settings cannot be read (the file is damaged or held by another program), Vair takes the copy made at the last start and shows a notification. Before, the tab list could be overwritten with an empty one, and only the log told about the settings.
- When one of a tab's sources does not load, its configurations stay in place and a notification says why. Before, they were gone as soon as another source of the tab loaded.
- A refresh that ends after you changed or removed the tab's sources no longer brings the old sources and configurations back.
- Test results and new names stay with their configurations after a restart. Before, when the list was refreshed meanwhile, another row could get them.
- Rows can be moved during **PING ALL** and **SPEED ALL** too.
- After a restart in the middle of a test, rows no longer show that they are being tested.
- Putting another server into the edit form clears the exit IP of the previous one from the row.
- A setting changed in one window no longer puts back the previous values of settings that were changed meanwhile in another: in the AUTO panel or the web interface.
- The GitHub import loads files over 1 MB. Before, such a list came empty.
- A long subscription loads on a slow connection too: the whole download used to be given 15 seconds.
- A file source in base64 is read, and a file saved by Notepad with a UTF-8 mark no longer loses its first configuration.
- The local proxy's default ports keep clear of the remote access port.
- After settings are imported from a file, the DPI bypass switch shows whether the bypass runs on this computer, not on the one the file came from.
- A site list for routing that could not be loaded directly is loaded through the tunnel right after connecting. Before, the next attempt was half an hour later.
- A web page the server answered with is no longer kept in place of a site list: the previous list stays.
- The table's `unlock:` filter updates when the service check has finished.
- The total traffic is no longer counted twice at the moment of disconnecting, and the session log leaves out the traffic that crossed while statistics were off.
- When the DPI bypass comes on with the program, restoring the connection and AUTO wait for it to start. Before, the connection could be made without the bypass, and the connection bar asked for a reconnect at once.
- DPI bypass for VPN servers: a connection to a new server waits until the engine really has it. Before, the first connection or test could go out without the bypass.
- The DPI bypass is no longer shown as off after its engine restarts, or as on after the connection to the service is lost.
- Checking for updates of the DPI bypass's strategy package downloads the package before stopping the bypass. Before, the bypass could not be turned off while GitHub was slow or unreachable, and a failed download restarted it.
- If the provider answers with a page of its own instead of the strategy package, Vair takes the package from the mirror.
- Finding a strategy for sites no longer turns off the bypass for VPN servers, and the connection does not ask for a reconnect while it runs.
- If TUN or the kill-switch comes on while a strategy for sites is being found, the check stops and says why. Before, it went on and gave a wrong result.
- PING ALL, SPEED ALL, IP ALL and tests of single servers do not start while a strategy for VPN servers is being found: their results would depend on the strategy being tried.
- Finding a strategy for QUIC and WireGuard servers tests up to 15 configurations: the bypass engine holds no more UDP servers, and the rest were tested without the bypass.
- One line of a subscription with the address 127.0.0.1 or a server name that is not valid no longer turns the whole DPI bypass off.
- The bypass for VPN servers also works for SOCKS over TLS, Shadowsocks with ShadowTLS or v2ray-plugin over TLS, XHTTP over HTTP/3, and QUIC and WireGuard servers given as JSON.
- The session panel shows the bypass strategy for the kind of server you are connected to, or says why the bypass does not act on it.
- The backup route through the VPN also takes over when the DPI bypass has stopped by itself or the provider blocks its DNS server.
- With a strategy that works on and off, the backup route no longer reconnects the VPN every few minutes: after each new failure a set returns to the bypass later.
- When the lists of the chosen sets could not be read, the DPI panel says that their sites go through the VPN.
- The backup route through the VPN works in every routing mode. Before, in the modes that send only the chosen or blocked sites through the VPN, a set the bypass does not open could go directly.
- A test that was stopped no longer counts as a failure of the server: the row keeps its previous result, and the measurement history does not change.
- A test stops at once, also when a server has taken the connection and sends nothing. **SPEED ALL** and **RELOAD** used to wait until the download's time was up.
- Without a network connection tests do not start, and those under way stop. Every server in the table used to be marked as failed.
- **PING ALL**, **SPEED ALL** and **IP ALL** test the rows in the order they have on screen, and leave the hidden ones out.
- Tests that run at the same time are never given the same port. A test could measure another server.
- A row tested with its own button during **PING ALL** keeps the later result, not parts of both.
- After a tab's auto-refresh its servers are tested once. A tab AUTO chooses from used to be tested twice, and not at all while **PING ALL** was running.
- **Service check** tells correctly whether ChatGPT, Claude, Gemini and Netflix are open. ChatGPT and Claude used to be marked as open on every server, and refusals by Gemini and Netflix went unnoticed.
- **Service check** shows "no answer" when a service says that there are too many requests, reports a fault of its own or asks for a check for robots. Those counted as refusals.
- When **Service check** is stopped and started again, the table no longer holds answers of the last check.
- The `unlock:` filter keeps the answers when a refresh of the list changes the names of the configurations.
- AUTO: a check of the last connection no longer counts for the new one. AUTO could leave a server it had only just connected to.
- AUTO: without a network connection the program waits for one and says so. It used to go through the servers and mark them as failed.
- AUTO: when no candidate has answered, they are tested again, after a minute and then less often, down to once in 10 minutes. AUTO used to go through them by the old results.
- AUTO: when the only candidate stops answering, the connection bar and a notification say so, and the connection is made again as soon as the server answers. The bar used to stay at **connected**.
- AUTO: the servers of a tab added to the candidates are tested at once. AUTO did not choose them before the next refresh or **PING ALL**.
- AUTO: a server's pause after a failure holds when a refresh of the list changes its name.
- **Switch now** says that there is nothing to switch to when the candidate tabs hold only the current server. The button did nothing.
- AUTO leaves a server that stopped answering even while the computer's clock is being corrected.
- **Mux** packs into one connection to the server as many connections as the setting says, and not always up to 128.
- **TUN Direct DNS** and **TUN Remote DNS**: a port in the address (`192.168.1.5:5353`, `https://address:8443/…`), IPv6 addresses and `tls://address:853` work. The port used to be lost and an IPv6 address cut short.
- **TUN Direct DNS** with an address such as `https://IP/dns-query` asks the server over DoH. The queries used to go to that address in plain DNS.
- The own-address fields of **Bootstrap DNS**, **TUN Direct DNS** and **TUN Remote DNS** say when an address cannot be used. The default server used to take its place in silence.
- A chain that needs both engines works with a login on the local proxy as well. A chain with Hysteria2 or TUIC after an xray server works when the certificate name (SNI) does not lead to that server.
- The internal port two engines meet on in a chain is behind a login made at every start: other programs on the computer cannot use it.
- A chain connects when its first server runs on xray and a Hysteria2, TUIC or WireGuard server with a private address (`192.168.…`, `10.…`) stands behind it.
- The DPI bypass for the VPN servers also acts on a separate XHTTP download address (`downloadSettings`).
#### Windows
- Settings are saved even when another program — an antivirus or a backup — holds their file for a moment.
- The system proxy is also set for PPPoE, dial-up and VPN connections made in Windows itself. It used to be set for the local network only, and with the Internet coming through such a connection programs went around Vair.
- The PowerShell commands Vair runs also work when the program was started from a PowerShell 7 window. Windows PowerShell 5.1 used to try to load version 7's modules and did not find the commands in them.
- Updating the portable version is not cut off on a slow connection: the download used to be limited to 20 minutes.
- When you refuse administrator rights on a restart of Vair, the program opens again without them. Before, it just closed.
- TUN mode works while the computer shares its connection: Mobile Hotspot or Internet Connection Sharing is on. Before, the VPN server and the sites "without VPN" could not be reached. While it shares, all traffic goes through the VPN, the sites and apps "without VPN" included.

### Security
- The Vair service runs sing-box only with a configuration the program itself could have made. Before, another program running as the same user could get past that check and write a file or start a program with the rights of the system (Windows) or root (Linux).
- Windows: the service and the program start system programs (PowerShell, netsh) by their full path. Before, they were looked up in PATH, and another program could have started in their place with the rights of the service.
- Windows: the firewall rules for the proxy shared over the local network open the ports for Vair and sing-box only. Before, the TCP ports were open for any program that took them.
- Linux: when the program crashes, the kill-switch keeps the block for 20 more seconds, as on Windows. The block also stays after a failed attempt to connect when switching servers. Before, it was taken down at once in these cases.
- Linux: the Vair service takes commands only from the account it was installed for, and from root. Before, on systems where all users share one primary group, any of them could control it.
- The kill-switch and the persistent block also hold the traffic the computer forwards for other devices: containers, virtual machines behind NAT, a shared connection. Under the block it goes only through the tunnel and, on Linux, to the local network when that is allowed. Before, it went out directly while there was no tunnel.
- The program itself looks up the addresses of WireGuard servers, of SOCKS and HTTP proxies and of a separate XHTTP download address (`downloadSettings`), through **Bootstrap DNS** and encrypted, as for the other protocols. Before, the engine asked the system DNS, and the provider saw the server's name. ECH keys (`ech=name+udp://…`) are no longer asked for in plain DNS either.
- Chains: an XHTTP download connection with an address of its own (`downloadSettings`) also goes through the server before it. Before, it was made straight from this computer.
- Linux: while the kill-switch holds the block with no tunnel up, DNS queries do not reach the router either. The Vair service looks up the address of the next VPN server meanwhile. Before, with the local network allowed, the router got these queries, and through it the provider.
- WireGuard in PROXY mode: the program looks up the addresses of sites through the VPN, at **TUN Remote DNS**. Before, the engine asked the system DNS, and the provider saw the name of every site.
- The ping and the speed test of a WireGuard server go through that server. Before, they went straight from this computer, and a server that does not work passed them.
- PROXY mode on sing-box: the DNS queries programs send through the proxy go through the VPN. Before, the system DNS answered them.
- PROXY Kill-switch on sing-box: the addresses of sites outside the proxy are asked of **TUN Direct DNS**, and those of the DPI bypass's sites of the server in **DNS for these sites**. Before, only xray did so.
- PROXY mode: the names of devices on the local network, such as `printer.lan`, are no longer sent to the VPN server, and these devices open.
- TUN mode: the names of sites with the local network's ending, such as `example.com.lan`, are no longer sent to the router nor, in the modes where only some sites use the VPN, to **TUN Direct DNS**. The system makes up such names when a site is not found, and they showed which site you were opening. Add a device whose name looks the same (`git.dev.lan`) to **Static hosts**.
- TUN mode: a reverse lookup of the tunnel's own address is no longer sent to the router. Such a query showed that the computer has a VPN up.
- The web interface controls Vair alone. From another device it is not possible to read the computer's clipboard, take a picture of its screen, name a file on it or quit the program. Before, the page did not show such buttons, but the server carried these requests out when they had the key.
- The web interface answers only devices on the computer's local networks. Before, on Linux and in the portable version, it also answered on the computer's public address, if there is one; the key was needed then too.
- The web interface's key no longer stays in the browser's address bar.
- After **New key** the old device gets no answer to a request it sent before the change either.
- The web interface does not accept requests from other pages open in the same browser.
- Subscriptions, site lists and the other downloads of the program do not follow a redirect from https to an address without encryption. Before, a server could send the program there, and the list could be read or replaced on the way.
- On a redirect the next server is not told the address of the subscription the program came from. That address usually holds the access key.
- Remote access is not written to an export file and is not taken from one on import. Before, someone else's file could switch the web interface on with a key its author knows.
- An import does not switch off settings the file does not mention. Before, a file from an older version could switch off the kill-switch and the DNS leak protection.
- Windows: source files on other computers of the network are imported switched off. To read such a file, Windows signs in to that computer with your account; switch the file on in the tab settings if you know the computer.
- Beside a connected VPN, the check of DPI bypass strategies looks up the addresses of the checked sites at the server in **DNS for these sites**. Before, it asked the system DNS, and the provider saw their names.
- A site that is both on the DPI bypass and on the without-VPN list is looked up through "DNS for these sites". Before, in TUN mode its name went to Direct DNS, by default in plain text.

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
