package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"

	"vair/mobile/internal/phone"

	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/core"
	xruntime "github.com/xtls/xray-core/core/runtime"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

// current is the phone of the connection there is: xray knows of one way to be
// told what protects its sockets and takes its log, for the whole process.
var current atomic.Pointer[phone.Phone]

func init() {
	protect := func(network, address string, c syscall.RawConn) error {
		p := current.Load()
		if p == nil {
			return phone.ErrUnprotected
		}
		return p.Control(network, address, c)
	}
	common.Must(internet.RegisterDialerController(protect))
	common.Must(internet.RegisterListenerController(protect))
	applog.HandlerCreators[applog.LogType_Console] = func(applog.LogType, applog.HandlerCreatorOptions) (xlog.Handler, error) {
		return xrayLog{}, nil
	}
	// Until an instance has a log xray prints, and what a library prints ends up
	// in Android's system log.
	xlog.RegisterHandler(xrayLog{})
}

// xrayCore is the xray of one connection. The instance is another one after the
// phone changes networks.
type xrayCore struct {
	config []byte

	mu     sync.RWMutex
	inst   *core.Instance
	closed bool
}

var errXrayStopped = errors.New("xray is not running")

func startXray(config []byte) (*xrayCore, error) {
	x := &xrayCore{config: config}
	return x, x.restart()
}

// restart puts a fresh instance in place of the old one, whose connections end.
func (x *xrayCore) restart() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return errXrayStopped
	}
	if x.inst != nil {
		_ = x.inst.Close()
		x.inst = nil
	}
	inst, err := caught(func() (*core.Instance, error) { return core.StartInstance("json", x.config) })
	// Each instance makes its own log the whole process's, and takes it along
	// when it is closed.
	xlog.RegisterHandler(xrayLog{})
	if err != nil {
		return fmt.Errorf("xray: %w", err)
	}
	x.inst = inst
	return nil
}

func (x *xrayCore) close() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.closed = true
	if x.inst != nil {
		_ = x.inst.Close()
		x.inst = nil
	}
}

// ahead is how many bytes a connection takes before the server does. It is xray's
// own measure for a phone, here for every processor: what lies in a buffer must
// not look like something the server has taken (stillPushing).
const ahead = 4 << 10

// dispatcher is where the instance takes connections, with the context it wants
// them in: cut from the caller's, which may end when the dialling does.
func (x *xrayCore) dispatcher(ctx context.Context) (context.Context, routing.Dispatcher, error) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	if x.inst == nil || x.inst.Dispatcher == nil {
		return nil, nil, errXrayStopped
	}
	ctx = policy.ContextWithBufferPolicy(context.WithoutCancel(ctx), policy.Buffer{PerConnection: ahead})
	return xruntime.ContextWithInstance(ctx, x.inst), x.inst.Dispatcher, nil
}

// dialTCP opens a connection to dest through the server. It is core.Dial with
// one thing more: the side that has said everything can say so and go on
// listening (CloseWrite).
func (x *xrayCore) dialTCP(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
	ctx, d, err := x.dispatcher(ctx)
	if err != nil {
		return nil, err
	}
	l, err := d.Dispatch(ctx, dest)
	if err != nil {
		return nil, err
	}
	return &xrayConn{
		Conn:   cnc.NewConnection(cnc.ConnectionInputMulti(l.Writer), cnc.ConnectionOutputMulti(l.Reader)),
		writer: l.Writer,
	}, nil
}

type xrayConn struct {
	net.Conn
	writer buf.Writer
}

func (c *xrayConn) CloseWrite() error { return common.Close(c.writer) }
