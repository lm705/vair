// The licences command writes down whose work is in Vair and under which terms:
// build.sh puts the text into the app, for whoever is given the app is to be
// given these with it. A library without a licence stops the build.
package main

import (
	"bytes"
	_ "embed"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

//go:embed Apache-2.0.txt
var apache string

//go:embed OFL-1.1.txt
var ofl string

const about = `Vair is free software: you may use, study, change and pass it on under the terms of the GNU General Public License, version 3, which is below. It comes without any warranty.

The source of this very version is given together with the app, in the file Vair_<version>_source.tar.gz. The source of a library is at the address the library is named by.
`

// What is not a Go library. The versions are in android/app/build.gradle.kts.
const android = `Jetpack Compose and the other AndroidX libraries, https://android.googlesource.com/platform/frameworks/support
Kotlin and kotlinx.coroutines, https://github.com/JetBrains/kotlin, https://github.com/Kotlin/kotlinx.coroutines
JetBrains annotations, https://github.com/JetBrains/java-annotations
JSpecify, https://github.com/jspecify/jspecify
Guava (listenablefuture), https://github.com/google/guava
ZXing, https://github.com/zxing/zxing`

const lists = `The lists of the routing modes

https://github.com/SagerNet/sing-geoip, GPL-3.0; made of GeoLite2 data created by MaxMind, https://www.maxmind.com
https://github.com/SagerNet/sing-geosite, GPL-3.0; made of https://github.com/v2fly/domain-list-community, MIT
https://github.com/runetfreedom/russia-v2ray-rules-dat, GPL-3.0
https://github.com/Loyalsoldier/v2ray-rules-dat, GPL-3.0; made of https://github.com/gfwlist/gfwlist, LGPL-2.1
`

// A part is a licence, word for word, and what is under it.
type part struct {
	names []string
	text  string
}

func main() {
	log.SetFlags(0)
	own := flag.String("own", "", "the file with Vair's own licence")
	tags := flag.String("tags", "", "the build tags of the library")
	flag.Parse()
	gpl, err := os.ReadFile(*own)
	if err != nil {
		log.Fatal(err)
	}
	mods, err := modules(*tags, flag.Args())
	if err != nil {
		log.Fatal(err)
	}
	parts, err := parts(mods)
	if err != nil {
		log.Fatal(err)
	}
	parts = append(parts, part{[]string{android}, apache}, part{[]string{"The font JetBrains Mono"}, ofl})
	write(os.Stdout, string(gpl), parts)
}

// A module is a Go library in the app, and the folder it is in.
type module struct{ name, dir string }

// modules lists the libraries the packages are built from, the Go library first.
func modules(tags string, packages []string) ([]module, error) {
	cmd := exec.Command("go", append([]string{"list", "-mod=mod", "-deps", "-tags", tags, "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}"}, packages...)...)
	cmd.Env = append(os.Environ(), "GOOS=android", "GOARCH=arm64", "CGO_ENABLED=1")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return nil, fmt.Errorf("go env: %w", err)
	}
	mods := []module{{"Go, https://go.dev, " + runtime.Version(), strings.TrimSpace(string(root))}}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		name, dir, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if ok && !seen[name] && !strings.HasPrefix(name, "vair ") { // which is the desktop program
			seen[name] = true
			mods = append(mods, module{name, dir})
		}
	}
	return mods, nil
}

// parts puts the modules with the same licence together: many have the same one.
func parts(mods []module) ([]part, error) {
	var parts []part
	at := map[string]int{}
	for _, m := range mods {
		text, err := licence(m.dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", m.name, err)
		}
		i, ok := at[text]
		if !ok {
			i = len(parts)
			at[text] = i
			parts = append(parts, part{text: text})
		}
		parts[i].names = append(parts[i].names, m.name)
	}
	return parts, nil
}

// licence reads the terms of a library, and the notices that go with them.
func licence(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var files []string
	terms := false
	for _, e := range entries {
		name := strings.ToUpper(e.Name())
		is := strings.HasPrefix(name, "LICEN") || strings.HasPrefix(name, "COPYING")
		if !e.IsDir() && (is || strings.HasPrefix(name, "NOTICE")) {
			files = append(files, e.Name())
			terms = terms || is
		}
	}
	if !terms {
		return "", fmt.Errorf("no licence in %s", dir)
	}
	sort.Strings(files)
	var out strings.Builder
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return "", err
		}
		out.WriteString(tidy(b) + "\n\n")
	}
	return strings.TrimSpace(out.String()), nil
}

func tidy(b []byte) string {
	return strings.Trim(strings.ToValidUTF8(string(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))), "?"), "\n")
}

func write(to *os.File, gpl string, parts []part) {
	const line = "\n\n================\n\n"
	fmt.Fprint(to, about, line, tidy([]byte(gpl)), line, strings.TrimSpace(lists))
	for _, p := range parts {
		fmt.Fprint(to, line, strings.Join(p.names, "\n"), "\n\n", strings.Trim(tidy([]byte(p.text)), "\n"))
	}
	fmt.Fprintln(to)
}
