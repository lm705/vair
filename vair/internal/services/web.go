package services

import "strings"

// What the web interface may call. Its page is the window's own, and has most
// of what the window has; what acts on the computer itself rather than on Vair
// — a dialog, a folder or a second window on its screen, its clipboard, a
// picture of its screen — is for the person sitting at it. The page does not
// show those; here is where they are refused (remote.SetMethods).
//
// Every method is in one of the two lists: a new one belongs to neither, and
// TestEveryMethodIsDecidedOn says so.

var forWeb = []string{
	"AutoService: Enabled SetEnabled SwitchNow Sweep Candidates ConnectCand ReloadPool MainVisible Sessions ClearSessions",
	"ConfigService: Count Window Stats Reload BuildConfigURL ConfigToForm AddConfig UpdateConfig Indices RawsAll RawsFor " +
		"DeleteFailed ToggleFavorite Favorites RemoveFavorites RestoreFavorites RenameEntry MoveEntries DeleteEntries UndoDelete " +
		"IndicesOf ReadPaste BeginPaste PasteChunk EndPaste DeleteDuplicatesOf History HistoryRaw",
	"ConnService: Prepare Connect Reconnect Disconnect ReleaseBlock State SessionInfo LastKey CheckExit PingLive ConnectChain PermanentExit SetPermanentExit AppInfo",
	"ConnectionsService: List Totals ClearTotals Tracking SetTracking MissedEarlier Bypass",
	"DPIService: Status SetEnabled SetPart UpdateBundle Manifest StartPick CancelPick PickStatus UsePreset StartVPNPick " +
		"CancelVPNPick VPNPickStatus UseVPNStrategy",
	"LogService: Get GetImportant FilePath Clear",
	"QRService: ForConfig ForText",
	"SettingsService: Get Change SetSelectedMode SetBackgroundImage ClearBackgroundImage BackgroundImage CheckProxyPort " +
		"CheckProxyBind Remote RegenerateRemoteToken Version ResetStats NotificationsBlocked BlockNotInForce RuleStats CheckRules " +
		"CheckRulesJSON RulesToJSON RulesFromJSON TesterReport ListProcesses",
	"TabService: List Active Switch Create Delete UndoDelete Rename Detail SourcesInfo Reorder AddSourceURL SetSettings SetRefresh",
	"TestService: PingAll SpeedAll PingOne SpeedOne ExitOne ExitAll PingSelected SpeedSelected ExitSelected",
	"UnlockService: Services Start Cancel State SetServices ResetServices",
	"UpdateService: Check Pending Apply Dismiss",
}

var forComputer = []string{
	"AutoService: OpenAuto Detach Attach CloseAuto", // windows of the program
	"ClipboardService: Text",
	"ConnService: RestartAdmin",      // the system's question on the computer's screen
	"QRService: ScanFile ScanScreen", // a file dialog, a picture of the screen
	"SettingsService: OpenDataFolder OpenReportFolder Export Import BackupProgress OpenURL Quit TakePendingDeepLink",
	"TabService: PickFiles",
}

const servicesPath = "vair/internal/services."

// methodNames spells a list out the way Wails names bound methods.
func methodNames(list []string) []string {
	var out []string
	for _, l := range list {
		service, methods, _ := strings.Cut(l, ":")
		for _, m := range strings.Fields(methods) {
			out = append(out, servicesPath+service+"."+m)
		}
	}
	return out
}

// WebMethods are the full names of the methods the web interface may call.
func WebMethods() []string { return methodNames(forWeb) }
