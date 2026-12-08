package core

// TableColumns is how one tab's table shows its columns: the ones the user
// hid, and the order they stand in. Both name columns by the ids the window
// uses for them.
type TableColumns struct {
	Hidden []string `json:"hidden,omitempty"`
	Order  []string `json:"order,omitempty"`
}

// tableColumnIDs are the main table's columns: #, TYPE, NAME, HOST, TRANSPORT,
// SECURITY, PING, STABILITY, SPEED, EXIT IP, ACTIONS.
var tableColumnIDs = map[string]bool{
	"ci": true, "cpr": true, "cn": true, "ch": true, "ct": true,
	"cs": true, "cp2": true, "cst": true, "csp": true, "cip": true, "ca": true,
}

// tableColumnsLocked cannot be hidden: a row with no name says nothing, and
// one with no buttons can do nothing.
var tableColumnsLocked = map[string]bool{"cn": true, "ca": true}

// maxTableColumnTabs bounds the map: a tab id per entry, and nothing a window
// could write should grow the settings file without end.
const maxTableColumnTabs = 256

// sanitizeTableColumns keeps what the window can use: known columns, each
// once, none of the two that stay, and no entry that says nothing.
func sanitizeTableColumns(s *AppSettings) {
	if len(s.TableColumns) == 0 {
		s.TableColumns = nil
		return
	}
	out := make(map[string]TableColumns, len(s.TableColumns))
	for tab, tc := range s.TableColumns {
		if tab == "" || len(tab) > 64 || len(out) >= maxTableColumnTabs {
			continue
		}
		clean := TableColumns{
			Hidden: knownColumns(tc.Hidden, true),
			Order:  knownColumns(tc.Order, false),
		}
		if len(clean.Hidden) == 0 && len(clean.Order) == 0 {
			continue
		}
		out[tab] = clean
	}
	if len(out) == 0 {
		out = nil
	}
	s.TableColumns = out
}

// knownColumns is ids with the unknown and the repeated left out — and, for a
// list of hidden ones, the columns that cannot be hidden.
func knownColumns(ids []string, hidden bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		if !tableColumnIDs[id] || seen[id] || (hidden && tableColumnsLocked[id]) {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
