**Русский** | [English](#security)

# Безопасность

## Как сообщить об уязвимости

Не публикуйте уязвимость в Issues, пока она не исправлена. Сообщите о ней одним из способов:

* кнопка **Report a vulnerability** на вкладке [Security](https://github.com/lm705/vair/security) репозитория;
* Telegram: [t.me/mial705](https://t.me/mial705).

Опишите, что можно сделать с помощью уязвимости, и как её повторить: версию Vair, систему, режим подключения и шаги.

Исправление выходит в следующей версии, а описание — в заметках к ней. Если хотите, чтобы вас указали в заметках, напишите об этом.

## Какие версии исправляются

Только последняя версия со страницы [Releases](https://github.com/lm705/vair/releases). Проверить, есть ли новая версия, можно в **Settings → System → Updates**.

## Проверка скачанных файлов

С версии 3.1.1 файлы релиза собирает GitHub Actions из кода этой версии, и у каждого файла есть аттестация происхождения: какой workflow и из какого коммита его собрал. Проверка (нужен [GitHub CLI](https://cli.github.com/)):

```
gh attestation verify Vair.exe -R lm705/vair
```

## Что считается уязвимостью

* утечка трафика или DNS мимо туннеля, когда kill-switch включён;
* подмена обновления: список версий подписан, а файл проверяется по контрольной сумме;
* подмена пакета стратегий обхода DPI: он подписан отдельным ключом, и служба Vair проверяет подпись перед установкой;
* доступ к веб-интерфейсу или к службе Vair без ключа и без прав администратора;
* выполнение кода или чтение файлов через конфигурацию, подписку или ссылку `vair://`.

Серверы из `vless_alive.txt` и `all_alive.txt` автор не контролирует, поэтому небезопасный сервер из этих списков не считается уязвимостью Vair.

---

[Русский](#безопасность) | **English**

# Security

## Reporting a vulnerability

Do not post a vulnerability in issues until it is fixed. Report it in one of these ways:

* the **Report a vulnerability** button on the repository's [Security](https://github.com/lm705/vair/security) tab;
* Telegram: [t.me/mial705](https://t.me/mial705).

Describe what the vulnerability allows and how to reproduce it: the Vair version, the system, the connection mode and the steps.

The fix ships in the next version, and the release notes describe it. If you want to be credited in the notes, say so.

## Supported versions

Only the latest version on the [Releases](https://github.com/lm705/vair/releases) page. To check for a newer version, open **Settings → System → Updates**.

## Checking a downloaded file

From version 3.1.1 on, the release files are built by GitHub Actions from that version's code, and each has a provenance attestation: which workflow built it and from which commit. To check one (needs the [GitHub CLI](https://cli.github.com/)):

```
gh attestation verify Vair.exe -R lm705/vair
```

## What counts as a vulnerability

* traffic or DNS leaking past the tunnel while the kill-switch is on;
* a forged update: the version list is signed and the file is checked against its checksum;
* a forged DPI bypass strategy package: it is signed with a key of its own, and the Vair service checks the signature before installing it;
* access to the web interface or to the Vair service without the key and without administrator rights;
* running code or reading files through a configuration, a subscription or a `vair://` link.

The servers in `vless_alive.txt` and `all_alive.txt` are not under the author's control: an unsafe server there is not a vulnerability in Vair.
