package tunclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"vair/helper/api"
)

// The Windows helper service: a named pipe to a service running as SYSTEM.
//
// When it is installed, the app never needs administrator rights: the tunnel,
// the kill-switch's filters and the firewall rules are the service's to make,
// and the app asks over the pipe. When it is not — a portable copy on a machine
// without an installed Vair — the app does all of it itself, as before, and
// TUN needs the app to run as administrator.

// pipeClientAccess is what the pipe is opened with: read, and write data —
// what the service's descriptor grants interactive users, and no more. The
// generic write right would be refused: for a pipe it includes making another
// instance of it.
const pipeClientAccess = windows.GENERIC_READ | windows.FILE_WRITE_DATA

// serviceForTests answers instead of the service manager while a test has set
// it (SetInstalledForTest).
var serviceForTests atomic.Pointer[bool]

// SetInstalledForTest makes the tests see a service, or none, whatever the
// machine they run on has.
func SetInstalledForTest(yes bool) { serviceForTests.Store(&yes) }

// SetControlForTest puts a stand-in behind Control; nil takes it away.
func SetControlForTest(h *Client) {
	controlConn.Lock()
	controlConn.h = h
	controlConn.Unlock()
	if h != nil {
		go watchControl(h)
	}
}

// serviceState caches whether the service is registered — asked of the
// service manager at most every few seconds, since half the app asks.
var serviceState struct {
	sync.Mutex
	at        time.Time
	installed bool
	exe       string
}

const serviceStateTTL = 5 * time.Second

// openServiceQuery opens the service with the least access that answers the
// question: the manager for connecting, the service for status and its
// configuration — what an ordinary user may do. nil when it is not installed.
func openServiceQuery() (windows.Handle, windows.Handle, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, 0, fmt.Errorf("service manager: %w", err)
	}
	name, _ := windows.UTF16PtrFromString(api.ServiceName)
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|windows.SERVICE_START)
	if err != nil {
		// No start right on a service set up by an older build: ask again for
		// the two that answer questions.
		h, err = windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	}
	if err != nil {
		windows.CloseServiceHandle(scm) //nolint:errcheck
		return 0, 0, err
	}
	return scm, h, nil
}

func refreshServiceState() {
	serviceState.Lock()
	defer serviceState.Unlock()
	if time.Since(serviceState.at) < serviceStateTTL {
		return
	}
	serviceState.at = time.Now()
	serviceState.installed, serviceState.exe = false, ""
	scm, h, err := openServiceQuery()
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(scm) //nolint:errcheck
	defer windows.CloseServiceHandle(h)   //nolint:errcheck
	serviceState.installed = true
	var need uint32
	windows.QueryServiceConfig(h, nil, 0, &need) //nolint:errcheck
	if need == 0 {
		return
	}
	buf := make([]byte, need)
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if windows.QueryServiceConfig(h, cfg, need, &need) == nil {
		serviceState.exe = strings.Trim(windows.UTF16PtrToString(cfg.BinaryPathName), `"`)
	}
}

// ForgetState asks the service manager again at the next question.
func ForgetState() {
	serviceState.Lock()
	serviceState.at = time.Time{}
	serviceState.Unlock()
}

// Installed reports whether the helper service is installed on this
// machine: then everything that needs administrator rights goes through it.
func Installed() bool {
	if v := serviceForTests.Load(); v != nil {
		return *v
	}
	refreshServiceState()
	serviceState.Lock()
	defer serviceState.Unlock()
	return serviceState.installed
}

// ServiceInstallDir is where the service is installed — Program Files\Vair —
// whose bin\ holds the engines the service runs and lets out of its blocks.
// The app runs its own engines from there too when the service is in use, so
// what the blocks permit is what actually runs. "" without a service.
func InstallDir() string {
	refreshServiceState()
	serviceState.Lock()
	defer serviceState.Unlock()
	if serviceState.exe == "" {
		return ""
	}
	return filepath.Dir(serviceState.exe)
}

// DefaultDir is where the setup program puts the service and the
// engines — Program Files\Vair — wherever it put the program. "" when the
// folder cannot be named.
func DefaultDir() string {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return ""
	}
	return filepath.Join(pf, "Vair")
}

// RepairProgram is the vair-helper.exe a repair runs: the registered
// service's, else the one in Program Files\Vair, else one beside the
// program. "" when there is none.
func RepairProgram() string {
	var dirs []string
	if d := InstallDir(); d != "" {
		dirs = append(dirs, d)
	}
	if d := DefaultDir(); d != "" {
		dirs = append(dirs, d)
	}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	for _, d := range dirs {
		h := filepath.Join(d, "vair-helper.exe")
		if st, err := os.Stat(h); err == nil && !st.IsDir() {
			return h
		}
	}
	return ""
}

// PID is the service's process, or 0 when it is not running.
func PID() (uint32, error) {
	scm, h, err := openServiceQuery()
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(scm) //nolint:errcheck
	defer windows.CloseServiceHandle(h)   //nolint:errcheck
	var st windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &need); err != nil {
		return 0, err
	}
	if st.CurrentState != windows.SERVICE_RUNNING {
		return 0, nil
	}
	return st.ProcessId, nil
}

// startService asks the service manager to start a stopped service — which
// an interactive user may do (the service's descriptor allows it), so the
// app can bring the service back without asking for administrator rights.
func startService() error {
	scm, h, err := openServiceQuery()
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm) //nolint:errcheck
	defer windows.CloseServiceHandle(h)   //nolint:errcheck
	if err := windows.StartService(h, 0, nil); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	for i := 0; i < 40; i++ {
		if pid, _ := PID(); pid != 0 {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("the service did not start")
}

var procGetNamedPipeServerProcessId = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNamedPipeServerProcessId")

// Dial connects to the service and completes the handshake.
//
// At identification level, so the service can tell who is asking — an
// anonymous connection is refused. And only after checking that the process at
// the other end of the pipe is the service the service manager knows: while
// the service is stopped, any program can take the pipe's name, and a
// configuration carries the server's keys.
func Dial() (*Client, error) {
	nc, err := dialPipe()
	if err != nil {
		if !Installed() {
			return nil, errors.New("the Vair helper service is not installed")
		}
		// Stopped — by hand, or by a crash the service manager gave up
		// restarting: an interactive user may start it, so the app does,
		// rather than leave a persistent block nobody can take down.
		if pid, _ := PID(); pid == 0 {
			// Not while the setup program replaces the service's files: it
			// stopped the service on purpose, and starting it again is what
			// made an upgrade over an open window roll back.
			if setupRunning() {
				return nil, errors.New("Vair is being updated — the helper service starts again when the setup finishes")
			}
			if serr := startService(); serr != nil {
				return nil, fmt.Errorf("the Vair helper service is stopped and could not be started: %w", serr)
			}
			nc, err = dialPipe()
		}
		if err != nil {
			return nil, fmt.Errorf("cannot reach the Vair helper service: %w", err)
		}
	}
	if err := checkPipeServer(nc); err != nil {
		nc.Close()
		return nil, err
	}
	return New(nc)
}

func dialPipe() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return winio.DialPipeAccessImpLevel(ctx, api.PipeName, pipeClientAccess, winio.PipeImpLevelIdentification)
}

func checkPipeServer(nc interface{}) error {
	f, ok := nc.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("not a pipe")
	}
	var pid uint32
	if r, _, err := procGetNamedPipeServerProcessId.Call(f.Fd(), uintptr(unsafe.Pointer(&pid))); r == 0 {
		return fmt.Errorf("the pipe's server: %w", err)
	}
	spid, err := PID()
	if err != nil {
		return fmt.Errorf("the Vair helper service: %w", err)
	}
	if spid == 0 || spid != pid {
		Logf("error", "helper: the pipe %s is served by process %d, not by the Vair helper service (%d) — refusing to use it", api.PipeName, pid, spid)
		return errors.New("the pipe is not served by the Vair helper service")
	}
	return nil
}

// control is the app's own connection to the service for everything that is
// not a tunnel: the persistent block, the proxy kill-switch's block, the
// firewall rules, the block's state. One, kept open, dialled again when it
// has gone — the proxy block belongs to the connection that put it up, so a
// connection per request would hand it over at every call.
var controlConn struct {
	sync.Mutex
	h *Client
}

func Control() (*Client, error) {
	controlConn.Lock()
	defer controlConn.Unlock()
	if controlConn.h != nil {
		select {
		case <-controlConn.h.done:
			controlConn.h = nil
		default:
			return controlConn.h, nil
		}
	}
	h, err := dial()
	if err != nil {
		return nil, err
	}
	controlConn.h = h
	go watchControl(h)
	return h, nil
}

func watchControl(h *Client) {
	<-h.done
	if !h.closed.Load() {
		ControlLost()
	}
}

// ControlLost is told that the control connection ended, and not by Close: the
// service stopped or crashed.
var ControlLost = func() {}

// ForKeptBlock is the control connection: a block kept for a successor
// may be the proxy kill-switch's, which belongs to it.
func ForKeptBlock() (*Client, func(), error) {
	h, err := Control()
	if err != nil {
		return nil, nil, err
	}
	return h, func() {}, nil
}

// Reachable answers Capabilities: is there a service we can talk to,
// speaking our protocol?
func Reachable() (bool, string) {
	code, _ := Problem()
	return code == "", code
}

// Problem is the same question with the sentence for the user.
func Problem() (code, message string) {
	if !Installed() {
		return "no_service", "TUN mode needs the Vair helper service, which the setup program installs. Reinstall Vair."
	}
	// The control connection answers it: dialled when there is none, kept
	// for the requests that follow rather than a connection per question.
	if _, err := Control(); err != nil {
		Logf("warning", "helper: %v", err)
		return "no_service", err.Error()
	}
	return "", ""
}

// setupRunning reports whether Vair's setup program is running: it holds the
// mutex its SetupMutex directive names (build/windows/installer/vair.iss) for
// as long as it runs.
func setupRunning() bool {
	name, err := windows.UTF16PtrFromString(`Global\VairSetupRunning`)
	if err != nil {
		return false
	}
	h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, name)
	if err != nil {
		return false
	}
	windows.CloseHandle(h) //nolint:errcheck
	return true
}
