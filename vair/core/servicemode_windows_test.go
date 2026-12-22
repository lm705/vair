package core

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"vair/helper/api"

	"vair/internal/tunclient"
)

// fakeService stands in for the Windows helper service on the far end of a
// pipe: it answers every request and records what it was asked.
type fakeService struct {
	mu                  sync.Mutex
	ops                 []string
	persistent, session bool
}

func (f *fakeService) record(r *api.Request) string {
	var b strings.Builder
	b.WriteString(string(r.Op))
	switch r.Op {
	case api.OpPersistentBlock, api.OpSessionBlock:
		if r.Enable {
			b.WriteString(":on")
		} else {
			b.WriteString(":off")
		}
		if r.KeepBlock {
			b.WriteString(":keep")
		}
		if r.AllowLAN {
			b.WriteString(":lan")
		}
	case api.OpFirewall:
		b.WriteString(":" + itoa(r.RemotePort) + "," + itoa(r.LANHTTPPort) + "," + itoa(r.LANSocksPort))
	case api.OpKillSwitch:
		if r.KillSwitch {
			b.WriteString(":on")
		} else {
			b.WriteString(":off")
		}
	}
	return b.String()
}

func (f *fakeService) serve(nc net.Conn) {
	c := api.NewConn(nc)
	for {
		r, err := c.ReadRequest()
		if err != nil {
			return
		}
		f.mu.Lock()
		if r.Op != api.OpHello && r.Op != api.OpStatus {
			f.ops = append(f.ops, f.record(r))
		}
		switch r.Op {
		case api.OpPersistentBlock:
			f.persistent = r.Enable
		case api.OpSessionBlock:
			f.session = r.Enable || r.KeepBlock
		case api.OpKillSwitch:
			if !r.KillSwitch {
				f.session = false
			}
		}
		resp := &api.Response{ID: r.ID, OK: true, Protocol: api.ProtocolVersion,
			Block: &api.BlockState{Persistent: f.persistent, Known: true, Session: f.session}}
		f.mu.Unlock()
		c.WriteResponse(resp) //nolint:errcheck
	}
}

func (f *fakeService) took() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

// withFakeService puts the app on the service's paths, its control connection
// talking to a stand-in.
func withFakeService(t *testing.T) *fakeService {
	t.Helper()
	f := &fakeService{}
	a, b := net.Pipe()
	go f.serve(b)
	h, err := tunclient.New(a)
	if err != nil {
		t.Fatal(err)
	}
	tunclient.SetInstalledForTest(true)
	tunclient.SetControlForTest(h)
	t.Cleanup(func() {
		tunclient.SetInstalledForTest(false)
		tunclient.SetControlForTest(nil)
		h.Close()
		b.Close()
		svcProxyBlock.Store(false)
		keptBlock.Lock()
		keptBlock.at = time.Time{}
		keptBlock.Unlock()
	})
	return f
}

// With the service installed, the persistent block is the service's to put up
// and take down, and the app asks — telling it only whether the local network
// may pass; the service builds the rest from its own installation.
func TestThePersistentBlockGoesThroughTheService(t *testing.T) {
	f := withFakeService(t)
	if err := wfpInstallBlock(blockOptions{LAN: true, Apps: []string{`C:\elsewhere\evil.exe`}}); err != nil {
		t.Fatal(err)
	}
	if present, known := wfpBlockPresent(); !present || !known {
		t.Errorf("present=%v known=%v after the service put it up", present, known)
	}
	if err := wfpRemoveBlock(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.took(), " "); got != "persistent_block:on:lan persistent_block:off" {
		t.Errorf("the service was asked %q", got)
	}
	if !ksPrivileged() {
		t.Error("with the service the blocks are available without administrator rights")
	}
	if !tunAvailable() {
		t.Error("with the service TUN is available without administrator rights")
	}
}

// The proxy kill-switch's block: up, handed over at a switch, and taken down at
// a disconnect even though it was handed over.
func TestTheProxyBlockGoesThroughTheService(t *testing.T) {
	f := withFakeService(t)
	settingsMu.Lock()
	prev := appSettings
	appSettings.BlockLAN = false
	settingsMu.Unlock()
	t.Cleanup(func() { settingsMu.Lock(); appSettings = prev; settingsMu.Unlock() })

	if handled, err := engageProxySessionBlock(); !handled || err != nil {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	if !tunnelBlockHeld() {
		t.Error("the block is not reported as held")
	}
	handOverTunnelBlock()
	if !tunnelBlockHeld() {
		t.Error("a handed-over block is still standing for its grace")
	}
	releaseTunnelBlock()
	got := strings.Join(f.took(), " ")
	if got != "session_block:on:lan session_block:off:keep kill_switch:off" {
		t.Errorf("the service was asked %q", got)
	}
}

// The firewall rules: the service takes the whole set, so each change sends
// what the app last asked for, both rules together.
func TestFirewallRulesGoThroughTheService(t *testing.T) {
	f := withFakeService(t)
	ServiceFirewallRemote(19876)
	ServiceFirewallLAN(10819, 10818)
	ServiceFirewallRemote(0)
	got := strings.Join(f.took(), " ")
	if got != "firewall:19876,0,0 firewall:19876,10819,10818 firewall:0,10819,10818" {
		t.Errorf("the service was asked %q", got)
	}
}

// A 2.6.0 firewall block is the service's to release with the persistent set:
// the app does not touch the profiles itself (it has no rights to).
func TestTheAppLeavesFirewallProfilesToTheService(t *testing.T) {
	withFakeService(t)
	if err := setOutboundAction("Allow"); err != nil {
		t.Errorf("setOutboundAction: %v", err)
	}
	if err := setOutboundActionFor("Public", "Allow"); err != nil {
		t.Errorf("setOutboundActionFor: %v", err)
	}
}
