//go:build windows

package dpi

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"

	"vair/helper/api"
	"vair/helper/dpirun"

	"vair/internal/tunclient"
)

// Installed is whether this Vair was put here by its installer, which has the
// service run the engine. Set by core, as the rest of host.go.
var Installed func() bool

// The DPI bypass without the service: the portable Windows app runs winws2
// itself. The installed app has the helper service for that; the portable one
// has none, so it does what the service would, in its own process — with the
// same code (helper/dpirun: the bundle store, the plan of a start, the
// timestamp guard, the winws2 supervisor and the start sequence) and over the
// same protocol: a connection to it is an in-memory pipe that speaks the
// helper's DPI requests, so everything above dialHelper is the same for both.
//
// winws2 needs administrator rights to load WinDivert, so the portable app has
// to run elevated for it — as it does for TUN. It stays tied to the app (a
// kill-on-close job), and the bundle store lives in the app's data folder.

// errPortableDPINeedsAdmin is why the bypass will not start in a portable copy
// that runs without administrator rights.
var errPortableDPINeedsAdmin = errors.New("the portable Vair runs the DPI bypass itself, and that needs administrator rights — start Vair as administrator")

var localDPI struct {
	turn  sync.Mutex // held around what starts or stops the engine (dpirun.Win.Turn)
	mu    sync.Mutex
	win   *dpirun.Win
	owner net.Conn // the connection whose start runs the engine
}

// localDPIWin is the in-process DPI runtime, made on first use: the store in
// the data folder, winws2 beside the other engines. Timestamps an earlier run
// left on are put back as it is made.
func localDPIWin() (*dpirun.Win, error) {
	localDPI.mu.Lock()
	defer localDPI.mu.Unlock()
	if localDPI.win != nil {
		return localDPI.win, nil
	}
	singbox := SingboxBin()
	if singbox == "" {
		return nil, errors.New("the engines are not ready yet — try again in a moment")
	}
	bin := filepath.Dir(singbox)
	dir := filepath.Join(DataDir(), "zapret")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	w := &dpirun.Win{
		Store:  dpirun.NewStore(dir, Version),
		Engine: &dpirun.WinwsEngine{Path: filepath.Join(bin, "winws2.exe")},
		TS:     dpirun.NewTCPTimestamps(dir),
		BinDir: bin,
		Turn:   &localDPI.turn,
	}
	w.Store.Load()
	w.TS.Recover()
	localDPI.win = w
	return w, nil
}

// processElevated reports whether this process holds administrator rights.
func processElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// dialLocalDPI is the portable copy's tunclient.Dial for the DPI requests: a pipe to
// the in-process runtime.
func dialLocalDPI() (*tunclient.Client, error) {
	if !processElevated() {
		return nil, errPortableDPINeedsAdmin
	}
	w, err := localDPIWin()
	if err != nil {
		return nil, err
	}
	client, server := net.Pipe()
	go serveLocalDPI(w, server)
	return tunclient.New(client)
}

// serveLocalDPI answers the DPI requests on one connection, as the service's
// handlers do. The connection that started the engine owns it: when it closes,
// the engine stops — the lease the service keeps, here too.
func serveLocalDPI(w *dpirun.Win, nc net.Conn) {
	c := api.NewConn(nc)
	var wmu sync.Mutex
	write := func(r *api.Response) {
		wmu.Lock()
		defer wmu.Unlock()
		c.WriteResponse(r) //nolint:errcheck — a closed pipe ends the loop below
	}
	own := func(on bool) {
		localDPI.mu.Lock()
		defer localDPI.mu.Unlock()
		if on {
			localDPI.owner = nc
		} else if localDPI.owner == nc {
			localDPI.owner = nil
		}
	}
	defer func() {
		nc.Close()
		w.Turn.Lock()
		defer w.Turn.Unlock()
		localDPI.mu.Lock()
		mine := localDPI.owner == nc
		if mine {
			localDPI.owner = nil
		}
		localDPI.mu.Unlock()
		if mine {
			w.StopEngine()
		}
	}()
	handle := func(req *api.Request) {
		switch req.Op {
		case api.OpDPIStart, api.OpDPIStop, api.OpPutDPIBundle, api.OpDPIVPNTargets:
			w.Turn.Lock()
			defer w.Turn.Unlock()
		}
		fail := func(err error) { write(&api.Response{ID: req.ID, Error: err.Error()}) }
		switch req.Op {
		case api.OpHello:
			write(&api.Response{ID: req.ID, OK: true, Protocol: api.ProtocolVersion, Version: Version})
		case api.OpDPIStart:
			logf := func(l api.LogLine) { write(&api.Response{Log: &l}) }
			onGiveUp := func() {
				own(false)
				write(&api.Response{DPI: w.Status()})
			}
			if err := w.Start(req, logf, onGiveUp); err != nil {
				fail(err)
				return
			}
			own(true)
			write(&api.Response{ID: req.ID, OK: true, DPI: w.Status()})
		case api.OpDPIStop:
			w.StopEngine()
			own(false)
			write(&api.Response{ID: req.ID, OK: true, DPI: w.Status()})
		case api.OpDPIStatus:
			write(&api.Response{ID: req.ID, OK: true, DPI: w.Status()})
		case api.OpDPIManifest:
			write(&api.Response{ID: req.ID, OK: true, DPIManifest: w.Manifest()})
		case api.OpPutDPIBundle:
			err := w.PutBundle(req.Manifest, req.Sig, req.Bundle)
			own(false) // the engine is down either way
			if err != nil {
				fail(err)
				return
			}
			write(&api.Response{ID: req.ID, OK: true, DPI: w.Status()})
		case api.OpDPILists:
			lists, err := w.Store.ServiceLists(req.Services)
			if err != nil {
				fail(err)
				return
			}
			write(&api.Response{ID: req.ID, OK: true, DPILists: lists})
		case api.OpDPIVPNTargets:
			if err := w.UpdateVPNTargets(req.VPN); err != nil {
				fail(err)
				return
			}
			write(&api.Response{ID: req.ID, OK: true, DPI: w.Status()})
		default:
			fail(errors.New("this needs the Vair helper service, which the portable Vair does not have"))
		}
	}
	for {
		req, err := c.ReadRequest()
		if err != nil {
			return
		}
		handle(req)
	}
}

// dialHelper connects to whoever runs the DPI engine: the service when there is
// one — or should be, in a copy the setup program installed — and the app
// itself in a portable copy.
func dialHelper() (*tunclient.Client, error) {
	if tunclient.Installed() || Installed() {
		return tunclient.Dial()
	}
	return dialLocalDPI()
}
