**Русский** | [English](#contributing)

# Как помочь проекту

## Ошибки и предложения

Пишите в [**Issues**](https://github.com/lm705/vair/issues) на удобном вам языке. Чтобы ошибку можно было повторить, укажите:

* версию Vair (**Settings → System → Updates / Настройки → Система → Обновления**) и систему: Windows 10/11 или дистрибутив Linux;
* режим подключения: **PROXY** или **TUN**;
* что вы делали, что ожидали и что произошло;
* отчёт для диагностики: **Settings → System → Save diagnostics… / Настройки → Система → Сохранить диагностику…**. Адреса серверов, публичные IP и имена сайтов в нём заменены метками. Откройте файл и проверьте его перед отправкой.

Не публикуйте ссылки на свои конфигурации и подписки: в них ключи доступа к серверу. Если ошибка проявляется только на конкретной конфигурации, отправьте её в [Telegram](https://t.me/mial705).

## Изменения в коде

Разработка идёт открыто в ветке [`dev`](https://github.com/lm705/vair/tree/dev). В `main` — только выпущенные версии: из неё установленные копии берут обновления. Pull request открывайте в `dev`. Перед большим изменением сначала откройте issue и опишите, что хотите сделать.

* Исходники — в папке `vair/`, сборка описана в Wiki: [Сборка из исходников](https://github.com/lm705/vair/wiki/Сборка-из-исходников).
* Проверки из папки `vair/` (их же запускает GitHub Actions для каждого коммита в `dev` и каждого pull request):
  * `go test ./core/ ./internal/... ./helper/...`
  * `go vet ./core/ ./internal/... ./helper/...`
  * `wails3 generate bindings -clean=true -ts -i` (привязки фронтенда к Go не хранятся в git), затем `cd frontend && npx tsc --noEmit` и `npm test`
  * `python scripts/i18n/check.py` — должно быть `missing 0`.
* Версия для Android — в папке `vair/mobile`. Это отдельный модуль Go, который использует код из `vair/internal`; сборка и тесты описаны в её [README](vair/mobile/README.md).
* Сообщение коммита — по-английски: `area: summary`; одно-два предложения ниже — если причина не видна из самого изменения.
* Заметное для пользователя изменение добавьте в раздел **Unreleased** файла [CHANGELOG.md](CHANGELOG.md), по-русски и по-английски.
* Новые надписи в интерфейсе нужно перевести на русский в `frontend/src/i18n.ts`. Главное окно (шапка, панель инструментов, вкладки, таблица, строка подключения) остаётся на английском.
* Присланный код распространяется на условиях лицензии [GPL-3.0](LICENSE).

## Уязвимости

Не публикуйте их в Issues: порядок описан в [SECURITY.md](SECURITY.md).

---

[Русский](#как-помочь-проекту) | **English**

# Contributing

## Bugs and suggestions

Open an [**issue**](https://github.com/lm705/vair/issues) in any language. So that a bug can be reproduced, include:

* the Vair version (**Settings → System → Updates**) and the system: Windows 10/11 or the Linux distribution;
* the connection mode: **PROXY** or **TUN**;
* what you did, what you expected and what happened;
* a diagnostics report: **Settings → System → Save diagnostics…**. Server addresses, public IPs and site names in it are replaced with labels. Open the file and check it before you send it.

Do not post links to your configurations or subscriptions: they contain the server's access keys. If a bug shows up only with one configuration, send it on [Telegram](https://t.me/mial705).

## Code changes

Development happens in the open on the [`dev`](https://github.com/lm705/vair/tree/dev) branch. `main` holds released versions only: installed copies take their updates from it. Open pull requests against `dev`. Before a large change, open an issue first and describe what you want to do.

* The sources are in the `vair/` folder; building is described in the wiki: [Building from source](https://github.com/lm705/vair/wiki/Сборка-из-исходников).
* Checks, run from `vair/` (GitHub Actions runs the same for every commit on `dev` and every pull request):
  * `go test ./core/ ./internal/... ./helper/...`
  * `go vet ./core/ ./internal/... ./helper/...`
  * `wails3 generate bindings -clean=true -ts -i` (the frontend's bindings to Go are not kept in git), then `cd frontend && npx tsc --noEmit` and `npm test`
  * `python scripts/i18n/check.py` — it must say `missing 0`.
* The Android version is in `vair/mobile`. It is a Go module of its own that uses code from `vair/internal`; its [README](vair/mobile/README.md) describes building and testing.
* Commit messages are in English: `area: summary`; a sentence or two below it when the change does not show its reason.
* Add a change users will notice to the **Unreleased** section of [CHANGELOG.md](CHANGELOG.md), in Russian and in English.
* New interface strings need a Russian translation in `frontend/src/i18n.ts`. The main window (header, toolbar, tabs, table, connection bar) stays in English.
* Contributed code is distributed under the [GPL-3.0](LICENSE) license.

## Vulnerabilities

Do not post them in issues: see [SECURITY.md](SECURITY.md).
