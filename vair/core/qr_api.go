package core

import "vair/internal/link"

// QRForConfig returns the QR data URL for row idx of the table tab.
func QRForConfig(idx int) string {
	e, ok := memEntry(TableTab(), idx)
	if !ok {
		return ""
	}
	return link.QRDataURL(e.Raw)
}
