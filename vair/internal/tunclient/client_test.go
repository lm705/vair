package tunclient

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"vair/helper/api"
)

// dialled is a client talking to answer, which gets every request after the
// handshake and returns nil to stay silent.
func dialled(t *testing.T, answer func(*api.Request) *api.Response) (*Client, *api.Conn) {
	t.Helper()
	near, far := net.Pipe()
	c := api.NewConn(far)
	go func() {
		for {
			r, err := c.ReadRequest()
			if err != nil {
				return
			}
			resp := &api.Response{OK: true, Protocol: api.ProtocolVersion, Version: "test"}
			if r.Op != api.OpHello {
				if resp = answer(r); resp == nil {
					continue
				}
			}
			resp.ID = r.ID
			c.WriteResponse(resp) //nolint:errcheck
		}
	}()
	h, err := New(near)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close(); far.Close() })
	return h, c
}

// A ping nobody answered used to end the pinging, and with it the tunnel when
// the lease ran out.
func TestAPingWithoutAnAnswerIsNotTheLast(t *testing.T) {
	oldEvery, oldWait := pingEvery, pingWait
	pingEvery, pingWait = 10*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { pingEvery, pingWait = oldEvery, oldWait })
	var pings atomic.Int32
	h, _ := dialled(t, func(r *api.Request) *api.Response {
		if r.Op == api.OpPing && pings.Add(1) == 1 {
			return nil
		}
		return &api.Response{OK: true}
	})
	if _, err := h.StartTUN([]byte("{}"), Blocks{}, nil); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); pings.Load() < 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d pings, then silence", pings.Load())
		}
	}
}

// A request that could not be written whole ends the connection: what follows
// half a frame would not be read right.
func TestARequestCutShortEndsTheConnection(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	go func() {
		c := api.NewConn(far)
		r, err := c.ReadRequest()
		if err == nil {
			c.WriteResponse(&api.Response{ID: r.ID, OK: true, Protocol: api.ProtocolVersion}) //nolint:errcheck
		}
		// And reads nothing more.
	}()
	h, err := New(near)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.call(&api.Request{Op: api.OpStatus}, 20*time.Millisecond); err == nil {
		t.Fatal("answered")
	}
	select {
	case <-h.Done():
	case <-time.After(5 * time.Second):
		t.Error("the connection stays open")
	}
}

// The news that an engine stopped names the connection it came over.
func TestTheEngineStoppedNamesItsConnection(t *testing.T) {
	old := EngineStopped
	t.Cleanup(func() { EngineStopped = old })
	got := make(chan *Client, 1)
	EngineStopped = func(h *Client) { got <- h }
	h, far := dialled(t, func(*api.Request) *api.Response { return &api.Response{OK: true} })
	if err := far.WriteResponse(&api.Response{Status: &api.Status{Running: false}}); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-got:
		if c != h {
			t.Error("another connection")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not told")
	}
}

// A helper that went away is told; a connection closed here is not.
func TestALostConnectionIsTold(t *testing.T) {
	old := ConnectionLost
	t.Cleanup(func() { ConnectionLost = old })
	got := make(chan *Client, 2)
	ConnectionLost = func(h *Client) { got <- h }
	up := func() (*Client, *api.Conn) {
		h, far := dialled(t, func(*api.Request) *api.Response { return &api.Response{OK: true} })
		if _, err := h.StartTUN([]byte("{}"), Blocks{KillSwitch: true}, nil); err != nil {
			t.Fatal(err)
		}
		return h, far
	}
	ours, _ := up()
	ours.Close()
	lost, far := up()
	far.Close()
	select {
	case h := <-got:
		if h != lost {
			t.Error("told of the connection closed here")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not told")
	}
	// The block is the helper's to take down, and it has not.
	if kept, err := lost.StopForHandover(); err == nil || !kept {
		t.Errorf("kept=%v err=%v", kept, err)
	}
	select {
	case <-got:
		t.Error("told twice")
	case <-time.After(50 * time.Millisecond):
	}
}

// A block the service could not put up is not one this tunnel holds: it is neither
// shown nor left for the next tunnel, and can be asked for again.
func TestABlockThatIsNotUpIsNotHeld(t *testing.T) {
	h, _ := dialled(t, func(r *api.Request) *api.Response {
		if r.Op == api.OpStartTUN {
			return &api.Response{OK: true, Status: &api.Status{Running: true, BlockError: "refused", IPv6Error: "refused too"}}
		}
		return &api.Response{OK: true}
	})
	st, err := h.StartTUN([]byte("{}"), Blocks{KillSwitch: true, IPv6: true}, nil)
	if err != nil || st.BlockError != "refused" || st.IPv6Error != "refused too" {
		t.Fatalf("%+v, %v", st, err)
	}
	if h.HoldsBlock() {
		t.Error("held")
	}
	if err := h.SetKillSwitch(true, false, false); err != nil || !h.HoldsBlock() {
		t.Errorf("asked for again: %v, held %v", err, h.HoldsBlock())
	}
}
