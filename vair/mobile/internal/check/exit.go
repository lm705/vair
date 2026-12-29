package check

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"vair/mobile/internal/fetch"
)

// Exit is the address the sites see, and where it is.
type Exit struct {
	IP      string `json:"ip"`
	Country string `json:"country"` // in English
	Code    string `json:"country_code"`
	City    string `json:"city"`
}

// ExitURL answers with the address it was asked from. It is the desktop's.
var ExitURL = "https://ipwho.is/"

const exitTime = 15 * time.Second

var errNoExit = errors.New("the answer had no address in it")

// AskExit finds out the address the sites see behind a server. The site asked
// sees that address, as every other one does.
func AskExit(ctx context.Context, through fetch.Dial) (Exit, error) {
	var e Exit
	ctx, cancel := context.WithTimeout(ctx, exitTime)
	defer cancel()
	data, err := fetch.Get(ctx, through, ExitURL, 64<<10)
	if err != nil {
		return e, plain(err)
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return Exit{}, errNoExit
	}
	if _, err := netip.ParseAddr(e.IP); err != nil {
		return Exit{}, errNoExit
	}
	return e, nil
}
