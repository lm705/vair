package core

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"vair/internal/enginecfg"
	"vair/internal/link"
)

// A connection goes on with the settings it was made with. Whether they are
// still the ones the user has is asked at every change of a setting: the
// configurations of its engines are built again, once from what they were made
// from and once with the settings of now, and compared. So the window says
// "reconnect to apply" for a change that would make another connection, and for
// no other: not for the MTU in proxy mode, nor for a rule in a list that is
// switched off, and no longer once the change is taken back.

// recipe is what a session's engines were made from.
type recipe struct {
	session *enginecfg.Session
	tun     bool
	// build makes the configurations, on ports of no meaning.
	build func(*enginecfg.Session) []map[string]interface{}
	// asked are the links of the servers asked for, and way with the permanent exit.
	asked, way []string
}

func (p *connPlan) recipe(session *enginecfg.Session) *recipe {
	nodes := p.nodes
	asked := rawsOf(p.entries)
	way := asked
	if p.fixed != "" {
		way = append(slices.Clone(asked), p.fixed)
	}
	behind := func(s *enginecfg.Session) []map[string]interface{} {
		if len(p.halves) == 2 {
			up, down := p.chainConfigs(s, 2, 3, 4)
			return []map[string]interface{}{up, down}
		}
		return []map[string]interface{}{p.serverConfig(s, 2, 3)}
	}
	return &recipe{session: session, tun: p.mode == ModeTUN, asked: asked, way: way, build: func(s *enginecfg.Session) []map[string]interface{} {
		if p.mode == ModeTUN {
			tunnel := []map[string]interface{}{hybridTUNConfig(s, nodes, "vair", 1)}
			if p.exit != nil {
				tunnel = append(tunnel, s.ExitBehindTUN(p.exit, 5, 6, 7))
			}
			return append(tunnel, behind(s)...)
		}
		if p.exit != nil {
			return append(behind(s), s.ExitProxy(p.exit, 5, 6, 7))
		}
		if len(p.halves) == 2 {
			return []map[string]interface{}{s.ChainUpstream(p.halves[0], 4), s.ChainDownstream(p.halves[1], 2, 3, 4)}
		}
		if p.engine == "singbox" {
			return []map[string]interface{}{s.SingboxProxy(nodes, 2, 3)}
		}
		return []map[string]interface{}{s.Xray(nodes, 2, 3)}
	}}
}

// outdated reports whether set would make other engines of the same servers.
func (r *recipe) outdated(set *AppSettings) bool {
	if way, _, _ := wayOver(r.asked, set.PermanentExit); !slices.EqualFunc(way, r.way, sameServer) {
		return true
	}
	now := *r.session
	set.decide(&now, r.tun)
	if now.Shared {
		now.KeepInTunnel()
	}
	if reflect.DeepEqual(&now, r.session) {
		return false // most changes: a colour, a test's timeout
	}
	return r.key(*r.session) != r.key(now)
}

func sameServer(a, b string) bool { return link.NodeBody(a) == link.NodeBody(b) }

// key is the same for two sessions that make engines that do the same. An entry
// taken out of a list and put back comes last in it, and that is no change.
func (r *recipe) key(s enginecfg.Session) string {
	if !r.tun {
		// These are in a proxy session's configuration and do nothing there: every
		// program comes to the engine through Vair's own port, and the names of
		// what goes out directly are asked of the system (SingboxProxy).
		s.DirectApps = nil
		if !s.EngineResolves {
			s.DirectDNS = ""
		}
	}
	for _, list := range []*[]string{&s.Block, &s.Direct, &s.Proxy, &s.DirectApps, &s.ListFiles} {
		sorted := slices.Clone(*list)
		slices.SortFunc(sorted, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		*list = slices.Compact(sorted)
	}
	// A list just added is not in the configuration yet: a new connection
	// downloads it first (refreshRoutingLists).
	var lists []string
	if s.Mode != "proxy_all" {
		lists = append(slices.Clone(s.ListFiles), s.Countries...)
	}
	data, err := json.Marshal([]any{r.build(&s), lists})
	if err != nil {
		return ""
	}
	return string(data)
}

// comparing is held while the two are built, and building says nothing then:
// what a setting has wrong is said when a connection is made with it.
var comparing struct {
	sync.Mutex
	quiet atomic.Bool
}

// builderLog is what the building of a configuration has to say.
func builderLog(level, format string, args ...interface{}) {
	if !comparing.quiet.Load() {
		vlog(level, format, args...)
	}
}

// compareSettings finds out whether the session that is up is behind the
// settings, and reports whether the answer is another than before.
func (cm *connManager) compareSettings() (changed bool) {
	comparing.Lock() // the last to come reads the newest settings
	defer comparing.Unlock()
	cm.mu.Lock()
	facts, legs, mode := cm.startedWith, cm.legs, cm.state.Mode
	cm.mu.Unlock()
	go dropSpare(nil) // it was started with the settings before
	if facts == nil || facts.recipe == nil {
		return false
	}
	comparing.quiet.Store(true)
	set := settingsNow()
	outdated := facts.recipe.outdated(&set)
	comparing.quiet.Store(false)
	if mode == ModeProxy && legs != nil && legs.listeners != proxyListeners() {
		outdated = true
	}
	cm.mu.Lock()
	defer cm.mu.Unlock()
	changed = facts.outdated != outdated
	facts.outdated = outdated
	return changed && cm.startedWith == facts
}
