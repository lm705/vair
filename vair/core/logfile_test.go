package core

import (
	"encoding/json"
	"os"
	"testing"
)

// The log file names the sites that were visited: with its setting off there is
// none on disk, whichever way the setting was turned off.
func TestNoLogFileWithItsSettingOff(t *testing.T) {
	settingsMu.Lock()
	saved := appSettings
	settingsMu.Unlock()
	t.Cleanup(func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
		SetFileLogging(false)
	})
	for name, turnOff := range map[string]func(){
		"settings window": func() {
			s := GetSettings()
			s.LogToFile = false
			changeSettings(func(to *AppSettings) { *to = s })
		},
		"imported settings": func() {
			s := GetSettings()
			s.LogToFile = false
			body, _ := json.Marshal(settingsExport{Version: settingsExportVersion, AppSettings: s})
			if res := importSettings(body, false, ""); res != "" {
				t.Fatal(res)
			}
		},
	} {
		s := GetSettings()
		s.LogToFile = true
		changeSettings(func(to *AppSettings) { *to = s })
		vlog("info", "a line for the file")
		if _, err := os.Stat(logFilePath()); err != nil {
			t.Fatalf("%s: no log file with the setting on: %v", name, err)
		}
		turnOff()
		if _, err := os.Stat(logFilePath()); !os.IsNotExist(err) {
			t.Errorf("%s: the log file is still there: %v", name, err)
		}
	}
}
