package core

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"vair/internal/dpi"
	"vair/internal/link"
)

// Does this server open the thing you need?
//
// For a list of free configurations, "is it fast" is the second question. The
// first is whether ChatGPT answers, whether YouTube plays, whether the bank
// lets you in — and every client that checks this checks the one server you are
// connected to, one service at a time. We test in bulk already, so we can ask
// the whole list at once and then filter it by the answer.
//
// Each probe is one HTTP request through a throwaway engine for that config —
// the same machinery ping and speed use. What makes a probe a probe rather than
// a fetch is reading the answer: a refusal for the country is a 200 with a
// particular body, not an error, and a client that only looks at the status
// code reports every blocked service as working.

// UnlockResult is one config's answers.
type UnlockResult struct {
	Index int               `json:"index"`
	Raw   string            `json:"raw"`
	Name  string            `json:"name"`
	State map[string]string `json:"state"` // service id → open | blocked | failed
	Done  bool              `json:"done"`
}

// UnlockProgress is what the panel polls while a run is going.
type UnlockProgress struct {
	Running bool           `json:"running"`
	Done    int            `json:"done"`
	Total   int            `json:"total"`
	Rows    []UnlockResult `json:"rows"`
}

// unlockSweep is one service check. A new one has rows of its own: what a
// request of the one before still brings goes into that one's.
type unlockSweep struct {
	run      *testRun
	services []unlockService

	mu   sync.Mutex
	rows []*UnlockResult // in the table's order
	done int
}

// The last check, for the panel to read; nil before the first.
var unlockLast struct {
	sync.Mutex
	*unlockSweep
}

// UnlockCheck starts a check of the rows named, or — with none — of everything
// the table shows, as PING ALL does. raws are the configurations of the rows,
// index for index (resolveRows).
//
// Returns why it does not start. There is one check at a time: each
// configuration is a whole engine, and two of them at once would measure each
// other's contention.
func UnlockCheck(tabID, sort, filter string, proto []string, indices []int, raws, serviceIDs []string) string {
	want := map[string]bool{}
	for _, id := range serviceIDs {
		want[id] = true
	}
	var picked []unlockService
	for _, s := range effectiveUnlockServices() {
		if want[s.ID] {
			picked = append(picked, s)
		}
	}
	if len(picked) == 0 {
		return "no services selected"
	}
	if err := testsAllowed(); err != nil {
		return err.Error()
	}
	if len(indices) == 0 {
		indices = Indices(tabID, sort, filter, proto)
	} else {
		indices = resolveRows(tabID, indices, raws)
	}
	entries := loadTestEntries(tabID, indices)
	if len(entries) == 0 {
		return "nothing to check"
	}
	run := beginTest(testSites, tabID)
	if run == nil {
		return "a check is already running"
	}
	s := &unlockSweep{run: run, services: picked}
	for _, e := range entries {
		es := e.snap()
		if len(entries) > 1 && isPermanentExit(es.Raw) {
			continue
		}
		s.rows = append(s.rows, &UnlockResult{Index: es.Index, Raw: es.Raw, Name: es.Name, State: map[string]string{}})
	}
	unlockLast.Lock()
	unlockLast.unlockSweep = s
	unlockLast.Unlock()
	go s.sweep(tabID)
	return ""
}

// UnlockCancel stops a running check.
func UnlockCancel() { stopTests(ofKind(testSites)) }

// UnlockState is the current progress and whatever has been answered so far.
func UnlockState() UnlockProgress {
	unlockLast.Lock()
	s := unlockLast.unlockSweep
	unlockLast.Unlock()
	if s == nil {
		return UnlockProgress{}
	}
	return s.progress()
}

func (s *unlockSweep) progress() UnlockProgress {
	running := testsRun(func(r *testRun) bool { return r == s.run })
	s.mu.Lock()
	defer s.mu.Unlock()
	p := UnlockProgress{Running: running, Done: s.done, Total: len(s.rows)}
	for _, r := range s.rows {
		row := *r
		row.State = make(map[string]string, len(r.State))
		for k, v := range r.State {
			row.State[k] = v
		}
		p.Rows = append(p.Rows, row)
	}
	return p
}

// sweep walks the configurations, several at a time, asking each one every
// selected service.
func (s *unlockSweep) sweep(tabID string) {
	defer func() {
		s.run.end()
		loadedSignal(tabID) // the rows a filter by service shows
	}()
	raws := make([]string, len(s.rows))
	for i, r := range s.rows {
		raws[i] = r.Raw
	}
	dpi.PrepareServers(raws)
	s.run.each(len(s.rows), currentPingConcurrency(), func(i int) { s.ask(s.rows[i]) }, nil)
	if sum := unlockSummary(s.progress(), s.services); sum != "" {
		vlog("info", "service check finished: %s", sum)
	}
}

// ask puts every service to one configuration, in one engine session: starting
// an engine is most of the cost, and the answers are about the server, not
// about the moment.
func (s *unlockSweep) ask(row *UnlockResult) {
	answered := func(id string, st unlockState) {
		if st == unlockFailed && !networkLooksUp() {
			s.run.stop() // not the server's silence
		}
		if s.run.stopped() {
			return
		}
		s.mu.Lock()
		row.State[id] = string(st)
		s.mu.Unlock()
		rememberUnlock(row.Raw, id, st)
	}
	defer func() {
		if p := recover(); p != nil { // this row's, not the program's end
			vlog("error", "service check of %s: stopped on an internal error: %v", row.Name, p)
		}
		s.mu.Lock()
		if !s.run.stopped() {
			row.Done = true
			s.done++
		}
		s.mu.Unlock()
	}()

	n, err := testableNode(row.Raw)
	if err == nil {
		ttl := startupTimeout + time.Duration(len(s.services)+1)*8*time.Second
		err = throughServer(s.run.ctx, n, ttl, func(ctx context.Context, tr *http.Transport) error {
			client := unlockClient(tr)
			for _, svc := range s.services {
				answered(svc.ID, probeService(ctx, client, svc))
			}
			return nil
		})
	}
	if err != nil { // nothing was asked: none of them opens
		for _, svc := range s.services {
			answered(svc.ID, unlockFailed)
		}
	}
}

// unlockClient asks through one engine. Redirects are followed, and the page
// they end on is what is judged — its status, its body and its address
// (probeService). Stopping at the first redirect read every 3xx as "opens",
// including the one that leads to a "not available in your country" page.
func unlockClient(tr *http.Transport) *http.Client {
	return &http.Client{
		Transport: tr,
		Timeout:   8 * time.Second,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// unlockBodyLimit is how much of an answer is read, of a service whose answer is
// looked into. The page that says a title is not there says so 350 KB into it.
const unlockBodyLimit = 1 << 20

// probeService asks one service and reads enough of the answer to judge it.
func probeService(ctx context.Context, client *http.Client, s unlockService) unlockState {
	req, err := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
	if err != nil {
		return unlockFailed
	}
	// A browser's headers: several of these services answer a bare Go client
	// with a challenge page that says nothing about the country.
	req.Header.Set("User-Agent",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return unlockFailed
	}
	defer resp.Body.Close()
	if resp.Header.Get("Cf-Mitigated") == "challenge" {
		return unlockFailed // "prove that you are not a robot": neither yes nor no
	}
	// The address the redirects ended on is part of the answer: a refusal is
	// often a page whose path says so (/unavailable, /blocked, ?country=…), and
	// a marker can name it.
	answer, cut := "", false
	if resp.Request != nil && resp.Request.URL != nil {
		answer = resp.Request.URL.String() + "\n"
	}
	if len(s.OpenIf)+len(s.BlockedIf) > 0 {
		body, err := io.ReadAll(io.LimitReader(resp.Body, unlockBodyLimit))
		answer, cut = answer+string(body), err != nil || len(body) == unlockBodyLimit
	}
	return s.verdict(resp.StatusCode, answer, cut)
}

// unlockSummary is the log line at the end of a run: how many configurations
// open each service.
func unlockSummary(p UnlockProgress, services []unlockService) string {
	open := map[string]int{}
	for _, r := range p.Rows {
		for id, st := range r.State {
			if st == string(unlockOpen) {
				open[id]++
			}
		}
	}
	var parts []string
	for _, s := range services {
		if n := open[s.ID]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", s.Name, n))
		}
	}
	return strings.Join(parts, ", ")
}

// ─────────────────── what the table filter reads ───────────────────
//
// The results of a run are also an answer to "which of these servers opens
// ChatGPT", and that is a question about the LIST, not about the panel. Keyed by
// the link without its name, not by the row or the whole link: the index is a
// position in the current sort, and a refresh of the source can give the same
// server another name.
//
// In memory, like everything else here, and dropped when the program closes.

var unlockIndex = struct {
	sync.RWMutex
	m   map[string]map[string]unlockState // link.NodeBody → service id → answer
	ver int64                             // bumped on every write, so the table's cache knows
}{m: map[string]map[string]unlockState{}}

func rememberUnlock(raw, service string, st unlockState) {
	if raw == "" {
		return
	}
	key := link.NodeBody(raw)
	unlockIndex.Lock()
	byService := unlockIndex.m[key]
	if byService == nil {
		byService = map[string]unlockState{}
		unlockIndex.m[key] = byService
	}
	byService[service] = st
	unlockIndex.ver++
	unlockIndex.Unlock()
}

// unlockOpens reports whether the last check said this config opens the service.
// An unchecked config is not a match: "show me what opens ChatGPT" cannot
// honestly include the ones nobody asked.
func unlockOpens(raw, service string) bool {
	unlockIndex.RLock()
	defer unlockIndex.RUnlock()
	return unlockIndex.m[link.NodeBody(raw)][service] == unlockOpen
}

// unlockVersion lets the window cache notice that answers have arrived.
func unlockVersion() int64 {
	unlockIndex.RLock()
	defer unlockIndex.RUnlock()
	return unlockIndex.ver
}
