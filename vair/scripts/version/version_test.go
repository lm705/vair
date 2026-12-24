// Package version holds no code, only a check that every file that carries the
// program's version carries the same one. The update check compares what the
// program says about itself with what a release publishes, the service answers
// with its own number, and Windows shows the one in the file's properties: a
// file missed when the version is raised makes one of them wrong.
package version

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestTheVersionIsTheSameEverywhere(t *testing.T) {
	const v = `(\d+\.\d+\.\d+)`
	want := ""
	for _, c := range []struct {
		file, re string
		n        int // how many times the file has it
	}{
		{"core/bridge.go", `(?m)^const appVersion = "` + v + `"`, 1},
		{"helper/cmd/vair-helper/common.go", `(?m)^const version = "` + v + `"`, 1},
		{"main.go", `Description:\s*"Vair ` + v + `"`, 1},
		{"Taskfile.yml", `(?m)^  VERSION: "` + v + `"`, 1},
		{"build/windows/info.json", `(?:"file_version"|"ProductVersion"|"FileVersion"): "` + v + `(?:\.0)?"`, 3},
		{"frontend/package.json", `(?m)^  "version": "` + v + `"`, 1},
		// The project's own two entries come first, the packages after them.
		{"frontend/package-lock.json", `(?s)\A\{\s*"name": "vair",\s*"version": "` + v + `".*?"": \{\s*"name": "vair",\s*"version": "` + v + `"`, 1},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(c.file)))
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(c.re).FindAllStringSubmatch(string(raw), -1)
		if len(m) != c.n {
			t.Errorf("%s: the version is there %d times, want %d", c.file, len(m), c.n)
		}
		for _, groups := range m {
			for _, got := range groups[1:] {
				if want == "" {
					want = got
				}
				if got != want {
					t.Errorf("%s says %s, core/bridge.go says %s", c.file, got, want)
				}
			}
		}
	}
}
