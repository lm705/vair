package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// The export is written in pieces now, so that it can say how far it has got.
// The pieces have to add up to the document the import reads: the same tabs,
// the same configurations in the same order, the same settings — and every
// configuration counted once.
func TestTheStreamedExportReadsBackAsTheDocument(t *testing.T) {
	doc := settingsExport{
		Version:     settingsExportVersion,
		ExportedAt:  "2026-10-03T12:00:00Z",
		AppName:     "Vair",
		AppSettings: AppSettings{Language: "ru", KillSwitch: true, PingConcurrency: 7},
		Tabs: []persistedTab{
			{ID: "main", Name: "Sources", SourceURLs: []string{"https://example.com/sub"}},
			{ID: "t1", Name: "Tab 1", Configs: []string{
				"vless://id@1.2.3.4:443?type=tcp#A",
				`vmess://eyJ2IjoiMiJ9 "quoted" <tag> & \backslash`,
				"trojan://pw@host:443#Имя",
			}},
			{ID: "t2", Name: "Empty"},
			{ID: "t3", Name: "One", Configs: []string{"ss://x@y:1#z"}},
		},
	}
	var buf bytes.Buffer
	var counts []int
	if err := writeSettingsExport(&buf, doc, func(done int) { counts = append(counts, done) }); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(buf.Bytes()) {
		t.Fatalf("not JSON:\n%s", buf.String())
	}
	var back settingsExport
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, doc) {
		t.Fatalf("read back as\n%+v\nwant\n%+v", back, doc)
	}
	if want := []int{1, 2, 3, 4}; !reflect.DeepEqual(counts, want) {
		t.Errorf("progress %v, want %v", counts, want)
	}
	// And it is the same text the whole-document encoder writes, indentation
	// included: a file exported now diffs cleanly against one from before.
	whole, _ := json.MarshalIndent(doc, "", "  ")
	if got := bytes.TrimSpace(buf.Bytes()); !bytes.Equal(got, whole) {
		t.Errorf("differs from the whole-document encoding:\n%s\n---\n%s", got, whole)
	}
}
