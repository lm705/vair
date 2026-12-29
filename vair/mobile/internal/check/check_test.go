package check

import (
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The services are asked as the desktop program asks them.
func TestTheServicesAreTheDesktops(t *testing.T) {
	data, err := os.ReadFile("../../../core/unlockservices.go")
	if err != nil {
		t.Skip("without the desktop's source: ", err)
	}
	desktop := string(data)
	desktop = desktop[strings.Index(desktop, "var builtinUnlockServices"):strings.Index(desktop, "// formerUnlockServices")]
	for _, s := range services {
		for _, text := range append(append([]string{s.name, s.url}, s.openIf...), s.refusedIf...) {
			if !strings.Contains(desktop, strconv.Quote(text)) && !strings.Contains(desktop, "`"+text+"`") {
				t.Errorf("%s: the desktop has no %s", s.name, text)
			}
		}
	}
	if n := strings.Count(desktop, "ID:"); n != len(services) {
		t.Errorf("%d services, the desktop has %d", len(services), n)
	}
}

func TestWhatAServiceSays(t *testing.T) {
	yes := service{openIf: []string{"welcome"}, refusedIf: []string{"go away"}}
	any := service{}
	for _, c := range []struct {
		s      service
		status int
		answer string
		cut    bool
		want   string
	}{
		{yes, 200, "welcome", false, Open},
		{yes, 200, "welcome, but go away", false, Refused},
		{yes, 401, "welcome", false, Open},
		{yes, 200, "something else", false, Refused},
		{yes, 200, "something else", true, Unknown},
		{yes, 429, "", false, Unknown},
		{yes, 503, "", false, Unknown},
		{yes, 403, "", false, Refused},
		{any, 204, "", false, Open},
		{any, 451, "", false, Refused},
		{any, 404, "", false, Refused},
	} {
		if got := c.s.read(c.status, c.answer, c.cut); got != c.want {
			t.Errorf("%d %q: %s, not %s", c.status, c.answer, got, c.want)
		}
	}
}

// slow is a download that is ten times slower while it has the first fifth of a
// whole file to send.
type slow struct {
	left  int
	clock *time.Time
}

func (s *slow) Read(b []byte) (int, error) {
	if s.left == 0 {
		return 0, io.EOF
	}
	n := min(len(b), s.left, 10_000)
	took := time.Millisecond // 80 Mbps
	if s.left > SpeedBytes*4/5 {
		took *= 10
	}
	*s.clock = s.clock.Add(took)
	s.left -= n
	return n, nil
}

func TestTheSpeed(t *testing.T) {
	for _, c := range []struct {
		bytes int
		want  float64
	}{{SpeedBytes, 80}, {SpeedBytes / 8, 80}, {1000, 0}, {0, 0}} {
		clock := time.Unix(0, 0)
		got, err := rate(&slow{c.bytes, &clock}, func() time.Time { return clock })
		if math.Abs(got-c.want) > 1 || (err == nil) != (c.want > 0) {
			t.Errorf("%d bytes: %.1f Mbps, not %.1f: %v", c.bytes, got, c.want, err)
		}
	}
}
