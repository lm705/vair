package services

import (
	"reflect"
	"slices"
	"testing"
)

// Every method the window can call is either for the web interface too or for
// the computer alone: a new one has to be put in one of the lists (web.go).
func TestEveryMethodIsDecidedOn(t *testing.T) {
	var all []string
	for _, s := range []any{
		&AutoService{}, &ClipboardService{}, &ConfigService{}, &ConnService{}, &ConnectionsService{}, &DPIService{},
		&LogService{}, &QRService{}, &SettingsService{}, &TabService{}, &TestService{}, &UnlockService{}, &UpdateService{},
	} {
		typ := reflect.TypeOf(s)
		for i := range typ.NumMethod() {
			all = append(all, servicesPath+typ.Elem().Name()+"."+typ.Method(i).Name)
		}
		if typ.Elem().PkgPath()+"." != servicesPath {
			t.Errorf("the services are in %s", typ.Elem().PkgPath())
		}
	}
	listed := slices.Concat(methodNames(forWeb), methodNames(forComputer))
	for _, m := range all {
		if n := count(listed, m); n != 1 {
			t.Errorf("%s is in the lists %d times", m, n)
		}
	}
	for _, m := range listed {
		if !slices.Contains(all, m) {
			t.Errorf("%s is listed and does not exist", m)
		}
	}
}

func count(list []string, s string) (n int) {
	for _, l := range list {
		if l == s {
			n++
		}
	}
	return n
}
