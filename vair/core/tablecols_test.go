package core

import (
	"reflect"
	"testing"
)

// A tab's columns keep only what the window can use.
func TestSanitizeTableColumns(t *testing.T) {
	s := AppSettings{TableColumns: map[string]TableColumns{
		"main":  {Hidden: []string{"ct", "cn", "ca", "bogus", "ct", "cst", "cip"}, Order: []string{"cn", "ci", "cn", "zz", "cip", "ca"}},
		"tab-1": {Hidden: []string{"cn"}, Order: []string{"nope"}},
		"":      {Hidden: []string{"ct"}},
	}}
	sanitizeTableColumns(&s)
	want := map[string]TableColumns{
		"main": {Hidden: []string{"ct", "cst", "cip"}, Order: []string{"cn", "ci", "cip", "ca"}},
	}
	if !reflect.DeepEqual(s.TableColumns, want) {
		t.Errorf("sanitized = %+v, want %+v", s.TableColumns, want)
	}
	s = AppSettings{TableColumns: map[string]TableColumns{"main": {}}}
	sanitizeTableColumns(&s)
	if s.TableColumns != nil {
		t.Errorf("an empty entry was kept: %+v", s.TableColumns)
	}
}
