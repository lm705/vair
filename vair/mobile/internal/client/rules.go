package client

import (
	"time"

	"vair/internal/subscription"
	"vair/mobile/internal/fetch"
	"vair/mobile/internal/rules"
)

const (
	rulesAge  = 24 * time.Hour
	rulesRest = time.Hour // after a failure
	rulesMost = 32 << 20  // bytes
)

// listsOf are the lists the settings need. The tests have their own.
var listsOf = rules.Of

// refreshRules loads the lists the connection goes by anew when they are a day
// old. It asks through the server alone, so nobody on the way learns that the
// phone has a Vair with a mode like that. sing-box takes a changed list by
// itself; the one of China's blocked sites is read when a connection starts.
func (c *Client) refreshRules() {
	if !c.rulesTurn.TryLock() {
		return
	}
	defer c.rulesTurn.Unlock()
	w := c.wish.Load()
	c.mu.Lock()
	ctx := c.errands
	c.mu.Unlock()
	if w == nil || time.Since(c.rulesFailed) < rulesRest {
		return
	}
	for _, l := range listsOf(w.Settings) {
		through := c.up.Load()
		if through == nil {
			return
		}
		if l.Age(w.Lists, time.Now()) < rulesAge {
			continue
		}
		data, err := fetch.Get(ctx, *through, l.URL, rulesMost)
		if err == nil {
			err = l.Replace(w.Lists, data)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			c.rulesFailed = time.Now().Round(0) // by the calendar, as in lists.Loaded
			c.phone.Log("warning", "the list %s did not load: %s", l.File, subscription.ErrText(err))
			return
		}
		c.phone.Log("info", "the list %s is loaded anew", l.File)
	}
}
