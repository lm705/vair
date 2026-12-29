package core

import (
	"strings"
	"sync/atomic"

	"vair/internal/osutil"
)

// notifyMuted stops desktopNotify. The tests set it: a test that reaches a
// notification showed a real one on the desktop it ran on, and on Windows
// pointed Vair's notification icon in the registry at the test binary, which
// is deleted when the run ends.
var notifyMuted atomic.Bool

// desktopNotify shows a system notification.
func desktopNotify(title, body string) {
	if !notifyMuted.Load() {
		osutil.Notify(title, body)
	}
}

// WindowInView reports whether the user has a window of Vair in front of them. The
// shell sets it.
var WindowInView = func() bool { return false }

// notifyUnseen is a system notification of what a window of Vair says as well, for
// when none is looked at. A variable for the tests. In its own time: the window is
// asked on the main thread, which may be waiting for the caller.
var notifyUnseen = func(text string) {
	go func() {
		if !WindowInView() {
			desktopNotify("Vair", text)
		}
	}()
}

// NotificationsBlockedReason returns a sentence to show the user when the
// system will swallow our notifications, or "" when it will not.
func NotificationsBlockedReason(lang string) string {
	if osutil.NotificationsAllowed() {
		return ""
	}
	if lang == "ru" {
		return "Уведомления выключены в самой Windows (Параметры → Система → Уведомления) — сообщение о молчащем сервере не появится, пока они выключены"
	}
	return "Notifications are switched off in Windows itself (Settings → System → Notifications) — nothing will be shown until they are turned back on"
}

// notifyServerGone is the message shown when the watch gives up on a node.
//
// Written here rather than passed in from the frontend: a notification is
// raised while nothing is on screen, and there may be no frontend listening at
// all. The language is the one the dialogs are set to — the same setting, so
// the notification does not arrive in a language the user did not choose.
func notifyServerGone(name string, blocked bool) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	name = strings.TrimSpace(name)
	if name != "" {
		name += ": "
	}
	lapses := blocked && blockWillLapse()
	if lang == "ru" {
		if lapses {
			return name + "сервер не отвечает. Трафик заблокирован ещё на 20 секунд, затем вернётся обычное соединение"
		}
		if blocked {
			return name + "сервер не отвечает. Трафик заблокирован — отключитесь, чтобы снять блокировку"
		}
		return name + "сервер не отвечает — соединение закрыто"
	}
	if lapses {
		return name + "the server stopped responding. Traffic is blocked for 20 more seconds, then the normal connection returns"
	}
	if blocked {
		return name + "the server stopped responding. Traffic is blocked — disconnect to release it"
	}
	return name + "the server stopped responding — connection closed"
}

// notifyServerSilent is the message for a server that stopped answering while
// nothing is set to act on it: the connection stays, and what to do is named.
func notifyServerSilent(name string) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	name = strings.TrimSpace(name)
	if name != "" {
		name += ": "
	}
	if lang == "ru" {
		return name + "сервер не отвечает. Подключение не закрыто — подключитесь к другому серверу или включите «Отключаться, если сервер не отвечает»"
	}
	return name + "the server is not answering. The connection is still open — connect to another server, or turn on \"Disconnect when the server stops answering\""
}

// notifyNoOther is the message for a dead server when AUTO has no other to move
// to.
func notifyNoOther(name string) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	name = strings.TrimSpace(name)
	if name != "" {
		name += ": "
	}
	if lang == "ru" {
		return name + "сервер не отвечает, а других кандидатов у авто-подключения нет. Подключение не закрыто"
	}
	return name + "the server is not answering, and auto-connect has no other candidate. The connection is still open"
}

// notifyNobody is the message for a dead server when the others do not answer
// either.
func notifyNobody(name string) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	name = strings.TrimSpace(name)
	if name != "" {
		name += ": "
	}
	if lang == "ru" {
		return name + "сервер не отвечает, другие серверы тоже. Подключение не закрыто, авто-подключение продолжает искать сервер"
	}
	return name + "the server is not answering, and neither are the others. The connection is still open, and auto-connect goes on looking for a server"
}

// notifyKept is the message for a server picked by hand that could not take over. The
// reason is in the window, unless it is the usual one.
func notifyKept(name string, silent bool) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	switch {
	case lang == "ru" && silent:
		return "Не подключено: " + name + " — сервер не отвечает. Текущее подключение остаётся"
	case lang == "ru":
		return "Не подключено: " + name + ". Текущее подключение остаётся. Причина — в окне Vair"
	case silent:
		return "Not connected: " + name + " — the server is not answering. The current connection stays"
	}
	return "Not connected: " + name + ". The current connection stays. The reason is in the Vair window"
}

// notifyNotConnected is the message for one that could not be connected, with nothing
// up now: what the programs' traffic does is the first thing to know.
func notifyNotConnected(name string, blocked bool) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	auto, lapses := AutoEnabled(), blocked && blockWillLapse()
	if lang == "ru" {
		name = "Не подключено: " + name + ". "
		switch {
		case auto:
			return name + "Авто-подключение ищет другой сервер"
		case lapses:
			return name + "Трафик заблокирован ещё на 20 секунд, затем вернётся обычное соединение"
		case blocked:
			return name + "Трафик заблокирован — отключитесь, чтобы снять блокировку"
		}
		return name + "VPN отключён, программы идут через обычное соединение"
	}
	name = "Not connected: " + name + ". "
	switch {
	case auto:
		return name + "Auto-connect is looking for another server"
	case lapses:
		return name + "Traffic is blocked for 20 more seconds, then the normal connection returns"
	case blocked:
		return name + "Traffic is blocked — disconnect to release it"
	}
	return name + "The VPN is off, and programs use the normal connection"
}

// notifyNotSwitched is the message for "Switch now" that has led nowhere: none of the
// others answers, or there are none.
func notifyNotSwitched(others bool) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	switch {
	case lang == "ru" && others:
		return "Сервер не переключён: другие серверы не отвечают. Текущее подключение остаётся"
	case lang == "ru":
		return "Сервер не переключён: во вкладках-кандидатах авто-подключения нет других конфигураций"
	case others:
		return "The server was not changed: the others are not answering. The current connection stays"
	}
	return "The server was not changed: the candidate tabs of auto-connect have no other configurations"
}

// notifyGap is the message for a protection that is switched on and could not be put
// up: what gets out without it.
func notifyGap(what string, mode ConnMode) string {
	settingsMu.RLock()
	ru := appSettings.Language == "ru"
	settingsMu.RUnlock()
	switch {
	case what == gapIPv6 && ru:
		return "IPv6 не заблокирован: блокировку поставить не удалось, и часть программ может выходить по IPv6 мимо VPN. Подключение остаётся"
	case what == gapIPv6:
		return "IPv6 is not blocked: the block could not be put up, and some programs can use IPv6 past the VPN. The connection stays"
	case what == gapPersistent && ru:
		return "Постоянный kill-switch не работает: блокировку поставить не удалось, и без VPN трафик пойдёт через обычное соединение. Подключение остаётся"
	case what == gapPersistent:
		return "The persistent kill-switch is not working: its block could not be put up, and without the VPN traffic will use the normal connection. The connection stays"
	case mode == ModeProxy && ru:
		return "Kill-switch не работает: блокировку поставить не удалось, и программы, которые не используют прокси, выходят в интернет мимо VPN. Подключение остаётся"
	case mode == ModeProxy:
		return "The kill-switch is not working: its block could not be put up, and programs that do not use the proxy go out past the VPN. The connection stays"
	case ru:
		return "Kill-switch не работает: блокировку поставить не удалось. Если туннель оборвётся, трафик пойдёт мимо VPN. Подключение остаётся"
	}
	return "The kill-switch is not working: its block could not be put up. If the tunnel drops, traffic goes out past the VPN. The connection stays"
}

// notifyExitSilent is the message for a permanent exit that does not answer over any
// server.
func notifyExitSilent(name string) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	if lang == "ru" {
		return name + ": постоянный выход не отвечает. Подключение не закрыто, авто-подключение продолжает проверять"
	}
	return name + ": the permanent exit is not answering. The connection is still open, and auto-connect goes on checking"
}

// notifyChainGone is the message for a chain that stopped answering.
//
// Its own wording, because its ending is different: for a single config AUTO
// moves to another one and the user need not know, but a chain is a route the
// user built — through this country, then that one — and AUTO has no way to
// build another. Replacing it with one hop would quietly hand back a weaker
// connection than the one that was asked for, so the session ends and this
// says so.
func notifyChainGone(name string, blocked bool) string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	name = strings.TrimSpace(name)
	if name != "" {
		name += ": "
	}
	lapses := blocked && blockWillLapse()
	if lang == "ru" {
		if lapses {
			return name + "цепочка перестала отвечать. Трафик заблокирован ещё на 20 секунд, затем вернётся обычное соединение"
		}
		if blocked {
			return name + "цепочка перестала отвечать. Трафик заблокирован — отключитесь, чтобы снять блокировку"
		}
		return name + "цепочка перестала отвечать — соединение закрыто, автопереключение цепочку не пересобирает"
	}
	if lapses {
		return name + "the chain stopped responding. Traffic is blocked for 20 more seconds, then the normal connection returns"
	}
	if blocked {
		return name + "the chain stopped responding. Traffic is blocked — disconnect to release it"
	}
	return name + "the chain stopped responding — connection closed; auto-connect does not rebuild a chain"
}

// NotifyWatchTurnedOn confirms, in the place the real message will arrive, that
// notifications work at all.
//
// Worth a toast of its own: everything about this feature is invisible until
// something goes wrong, and a person who switches it on has no way of knowing
// whether their machine will actually show them anything. One message at the
// moment of switching answers that.
func NotifyWatchTurnedOn() {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	// A machine that will not show the notification should say so somewhere the
	// user is already looking, instead of staying silent about staying silent.
	if reason := NotificationsBlockedReason(lang); reason != "" {
		vlog("warning", "%s", reason)
		return
	}
	if lang == "ru" {
		desktopNotify("Vair", "Уведомления работают: сюда придёт сообщение, если сервер перестанет отвечать")
		return
	}
	desktopNotify("Vair", "Notifications work: this is where a server that stops answering will be reported")
}

// notifyRestoreGone is raised when a start was to bring the last connection
// back and its configuration — or one hop of its chain — is no longer in any
// tab. No block is standing; the connection bar says which one is missing.
func notifyRestoreGone() string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	if lang == "ru" {
		return "Подключение не восстановлено: его конфигурации больше нет ни в одной вкладке"
	}
	return "The connection was not restored: its configuration is no longer in any tab"
}

// notifyRestoreNotConnected is raised when a start spent its time trying to
// bring the last connection back and none of the attempts connected. No block
// is standing; the reason is on the connection bar.
func notifyRestoreNotConnected() string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	if lang == "ru" {
		return "Не удалось восстановить подключение — причина в окне программы"
	}
	return "The connection could not be restored — the reason is in the app"
}

// notifyRestoreFailed is raised when the connection a start tried to bring back
// did not come up and a firewall block had to be lifted for it. Both halves
// matter: the tunnel is not there, and the protection that was standing in for
// it is not there either.
func notifyRestoreFailed() string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	if lang == "ru" {
		return "Не удалось восстановить подключение. Трафик остаётся заблокированным — снимите блокировку в окне программы или подключитесь заново"
	}
	return "The connection could not be restored. Traffic stays blocked — release it in the app, or connect something else"
}

// notifyBlockedAfterStart is raised when the program starts on a machine the
// block is still holding — after a crash, and after the reboot a Windows update
// makes, which is where most people will meet it. Nothing is wrong: the setting
// is doing exactly what it says. But a computer with no internet and no
// explanation is a computer somebody is about to start repairing.
func notifyBlockedAfterStart() string {
	settingsMu.RLock()
	lang := appSettings.Language
	settingsMu.RUnlock()
	if lang == "ru" {
		return "Трафик заблокирован постоянным kill-switch. Интернета нет, пока вы не подключитесь или не нажмёте «трафик заблокирован ✕» в окне Vair"
	}
	return "Traffic is blocked by the persistent kill-switch. There is no internet until you connect, or press \"traffic blocked ✕\" in Vair"
}
