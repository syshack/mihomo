package outbound

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type cfMuxPacketConn struct {
	client cfPacketOpener
	ctx    context.Context
	cancel context.CancelFunc

	mu            sync.RWMutex
	conns         map[string]net.PacketConn
	readDeadline  time.Time
	writeDeadline time.Time

	readQ       chan cfMuxPacket
	queuedBytes atomic.Int64
	closeOnce   sync.Once
}

type cfPacketOpener interface {
	OpenPacket(ctx context.Context, target string) (net.PacketConn, error)
}

type cfMuxBuf struct {
	b []byte
}

type cfMuxPacket struct {
	b    []byte
	raw  *cfMuxBuf
	addr net.Addr
	err  error
}

const (
	cfMuxPacketBufSize  = 64 * 1024
	cfMuxSmallBufSize   = 2048
	cfMuxMaxQueuedBytes = 2 * 1024 * 1024
)

var (
	cfMuxReadBufPool  = sync.Pool{New: func() any { return &cfMuxBuf{b: make([]byte, cfMuxPacketBufSize)} }}
	cfMuxSmallBufPool = sync.Pool{New: func() any { return &cfMuxBuf{b: make([]byte, cfMuxSmallBufSize)} }}
)

func getCFMuxBuf(n int) *cfMuxBuf {
	if n <= cfMuxSmallBufSize {
		return cfMuxSmallBufPool.Get().(*cfMuxBuf)
	}
	if n <= cfMuxPacketBufSize {
		return cfMuxReadBufPool.Get().(*cfMuxBuf)
	}
	return &cfMuxBuf{b: make([]byte, n)}
}

func putCFMuxBuf(buf *cfMuxBuf) {
	if buf == nil {
		return
	}
	switch cap(buf.b) {
	case cfMuxSmallBufSize:
		buf.b = buf.b[:cfMuxSmallBufSize]
		cfMuxSmallBufPool.Put(buf)
	case cfMuxPacketBufSize:
		buf.b = buf.b[:cfMuxPacketBufSize]
		cfMuxReadBufPool.Put(buf)
	}
}

func newCFMuxPacketConn(client cfPacketOpener) net.PacketConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &cfMuxPacketConn{
		client: client,
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[string]net.PacketConn),
		readQ:  make(chan cfMuxPacket, 512),
	}
}

func (c *cfMuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	deadline := c.getReadDeadline()
	var timer *time.Timer
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		timeout = timer.C
		defer timer.Stop()
	}

	select {
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	case pkt := <-c.readQ:
		c.queuedBytes.Add(-int64(len(pkt.b)))
		if pkt.err != nil {
			putCFMuxBuf(pkt.raw)
			return 0, nil, pkt.err
		}
		n := copy(p, pkt.b)
		putCFMuxBuf(pkt.raw)
		return n, pkt.addr, nil
	}
}

func (c *cfMuxPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("UDP 目的地址为空")
	}
	deadline := c.getWriteDeadline()
	pc, err := c.getOrCreateConn(addr, deadline)
	if err != nil {
		return 0, err
	}
	if !deadline.IsZero() {
		_ = pc.SetWriteDeadline(deadline)
	}
	return pc.WriteTo(b, addr)
}

func (c *cfMuxPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.mu.Lock()
		conns := c.conns
		c.conns = nil
		c.mu.Unlock()

		for _, pc := range conns {
			_ = pc.Close()
		}
		for {
			select {
			case pkt := <-c.readQ:
				c.queuedBytes.Add(-int64(len(pkt.b)))
				putCFMuxBuf(pkt.raw)
			default:
				return
			}
		}
	})
	return nil
}

func (c *cfMuxPacketConn) LocalAddr() net.Addr {
	return cfMuxAddr("cf-mux")
}

func (c *cfMuxPacketConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *cfMuxPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *cfMuxPacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *cfMuxPacketConn) getReadDeadline() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.readDeadline
}

func (c *cfMuxPacketConn) getWriteDeadline() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.writeDeadline
}

func (c *cfMuxPacketConn) getOrCreateConn(addr net.Addr, deadline time.Time) (net.PacketConn, error) {
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	key := addr.String()
	c.mu.RLock()
	pc := c.conns[key]
	c.mu.RUnlock()
	if pc != nil {
		return pc, nil
	}

	ctx := c.ctx
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	pc, err := c.client.OpenPacket(ctx, key)
	if err != nil {
		if c.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, err
	}

	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		_ = pc.Close()
		return nil, err
	}
	if old := c.conns[key]; old != nil {
		c.mu.Unlock()
		_ = pc.Close()
		return old, nil
	}
	c.conns[key] = pc
	c.mu.Unlock()

	go c.readLoop(key, pc)
	return pc, nil
}

func (c *cfMuxPacketConn) queuePacket(payload []byte, addr net.Addr, err error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ctx.Err() != nil || len(c.readQ) == cap(c.readQ) {
		return
	}
	size := int64(len(payload))
	if c.queuedBytes.Add(size) > cfMuxMaxQueuedBytes {
		c.queuedBytes.Add(-size)
		return
	}
	var raw *cfMuxBuf
	var cloned []byte
	if len(payload) > 0 {
		raw = getCFMuxBuf(len(payload))
		cloned = raw.b[:len(payload)]
		copy(cloned, payload)
	}
	select {
	case c.readQ <- cfMuxPacket{b: cloned, raw: raw, addr: addr, err: err}:
	default:
		putCFMuxBuf(raw)
		c.queuedBytes.Add(-size)
	}
}

func (c *cfMuxPacketConn) readLoop(key string, pc net.PacketConn) {
	defer func() {
		c.mu.Lock()
		if c.conns[key] == pc {
			delete(c.conns, key)
		}
		c.mu.Unlock()
		_ = pc.Close()
	}()
	rb := cfMuxReadBufPool.Get().(*cfMuxBuf)
	buf := rb.b[:cfMuxPacketBufSize]
	defer putCFMuxBuf(rb)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				c.queuePacket(nil, nil, err)
			}
			return
		}
		c.queuePacket(buf[:n], addr, nil)
	}
}

type cfMuxAddr string

func (a cfMuxAddr) Network() string { return "cf" }
func (a cfMuxAddr) String() string  { return string(a) }
