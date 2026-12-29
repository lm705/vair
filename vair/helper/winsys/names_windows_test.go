package winsys

import (
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// testNames has the table under the user's own keys: the machine's own decides
// where its names go.
func testNames(t *testing.T) {
	t.Helper()
	const parent = `Software\VairNamesTest`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, parent, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	root, table := namesRoot, namesTable
	namesRoot, namesTable = registry.CURRENT_USER, parent+`\DnsPolicyConfig`
	t.Cleanup(func() {
		ForgetNames()
		registry.DeleteKey(namesRoot, namesTable+`\other`)
		registry.DeleteKey(namesRoot, namesTable)
		registry.DeleteKey(namesRoot, parent)
		namesRoot, namesTable = root, table
	})
}

func namesServer() string {
	k, err := registry.OpenKey(namesRoot, namesTable+`\`+namesRule, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	of, _, _ := k.GetStringsValue("Name")
	server, _, _ := k.GetStringValue("GenericDNSServers")
	if !slices.Equal(of, []string{"."}) {
		return "a rule for " + of[0]
	}
	return server
}

func TestNamesAreHeldUntilReleased(t *testing.T) {
	testNames(t)
	if err := HoldNames("172.19.0.2"); err != nil {
		t.Fatal(err)
	}
	if s := namesServer(); s != "172.19.0.2" {
		t.Fatalf("names go to %q", s)
	}
	// The next tunnel is up, and another change follows before the release.
	ReleaseNames(30 * time.Millisecond)
	if err := HoldNames("172.19.0.2"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if namesServer() == "" {
		t.Error("the release of the change before let the names of this one go")
	}
	ReleaseNames(30 * time.Millisecond)
	if namesServer() == "" {
		t.Error("the names were let go at once")
	}
	time.Sleep(80 * time.Millisecond)
	if s := namesServer(); s != "" {
		t.Errorf("names still go to %q", s)
	}
	if _, err := registry.OpenKey(namesRoot, namesTable, registry.READ); err == nil {
		t.Error("the table made for the rule is still there")
	}
}

// Two rules for every name, and Windows would ask both servers or neither.
func TestAnotherProgramsRuleForAllNamesStaysTheOnlyOne(t *testing.T) {
	testNames(t)
	k, _, err := registry.CreateKey(namesRoot, namesTable+`\other`, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	k.SetStringsValue("Name", []string{".corp.example"})
	if err := HoldNames("172.19.0.2"); err != nil {
		t.Errorf("a rule for some names is in the way: %v", err)
	}
	ReleaseNames(0)
	k.SetStringsValue("Name", []string{"."})
	k.Close()
	if err := HoldNames("172.19.0.2"); err == nil || namesServer() != "" {
		t.Errorf("a second rule for all names: %q, %v", namesServer(), err)
	}
	if _, err := registry.OpenKey(namesRoot, namesTable+`\other`, registry.READ); err != nil {
		t.Error("the other program's rule is gone")
	}
}

func TestARuleLeftBehindIsForgotten(t *testing.T) {
	testNames(t)
	if err := HoldNames("172.19.0.2"); err != nil {
		t.Fatal(err)
	}
	names.held = false // a new process
	ForgetNames()
	if s := namesServer(); s != "" {
		t.Errorf("names still go to %q", s)
	}
}
