package cf

import (
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type streamConn struct {
	tc *Client
	s  *session

	mu               sync.Mutex
	readMu           sync.Mutex
	writeMu          sync.Mutex
	readBuf          []byte
	readRaw          *frameBuf
	readEOF          bool
	writeClosed      atomic.Bool
	closed           atomic.Bool
	readDeadlineNS   atomic.Int64
	writeDeadlineNS  atomic.Int64
}

func newStreamConn(tc *Client, s *session) net.Conn {
	return &streamConn{tc: tc, s: s}
}

func deadlineFromNS(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func deadlineToNS(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func (c *streamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() || c.readEOF {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		if len(c.readBuf) == 0 {
			c.readBuf = nil
			if c.readRaw != nil {
				putFrameBuf(c.readRaw)
				c.readRaw = nil
			}
		}
		return n, nil
	}
	deadline := deadlineFromNS(c.readDeadlineNS.Load())
	var timer *time.Timer
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = getTimer(d)
		timeout = timer.C
		defer putTimer(timer)
	}

	var chunk frameChunk
	select {
	case chunk = <-c.s.readCh:
	case <-c.s.done:
		// 先交付已入队的数据，再报告会话结束。
		select {
		case chunk = <-c.s.readCh:
		default:
			return 0, c.s.getErr()
		}
	case <-c.tc.closed:
		return 0, io.EOF
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	}
	if chunk.payload == nil {
		putFrameBuf(chunk.raw)
		c.readEOF = true
		return 0, io.EOF
	}
	n := copy(p, chunk.payload)
	if n < len(chunk.payload) {
		c.readBuf = chunk.payload[n:]
		c.readRaw = chunk.raw
	} else {
		putFrameBuf(chunk.raw)
	}
	return n, nil
}

func (c *streamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.writeClosed.Load() {
		return 0, net.ErrClosed
	}
	deadline := deadlineFromNS(c.writeDeadlineNS.Load())

	if err := c.tc.waitWriteJitter(c.s.done, deadline); err != nil {
		return 0, err
	}
	fb := getFrameBuf(len(p))
	payload := fb.b[:len(p)]
	copy(payload, p)
	var timeout time.Duration
	if !deadline.IsZero() {
		timeout = time.Until(deadline)
		if timeout <= 0 {
			putFrameBuf(fb)
			return 0, os.ErrDeadlineExceeded
		}
	}
	if _, err := c.tc.sendFrame(c.tc.ctx, c.s.gen, Frame{Type: TypeData, ConnID: c.s.id, Nonce: c.s.outNonce.Add(1), Payload: payload, rawBuf: fb}, timeout); err != nil {
		if timeout > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, err
	}
	return len(p), nil
}

func (c *streamConn) CloseWrite() error {
	if !c.s.halfClose {
		return c.Close()
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.writeClosed.Load() {
		return nil
	}
	deadline := deadlineFromNS(c.writeDeadlineNS.Load())
	select {
	case <-c.s.done:
		return net.ErrClosed
	default:
	}
	var timeout time.Duration
	if !deadline.IsZero() {
		timeout = time.Until(deadline)
		if timeout <= 0 {
			return os.ErrDeadlineExceeded
		}
	}
	f := Frame{Type: TypeCloseWrite, ConnID: c.s.id, Nonce: c.s.outNonce.Add(1)}
	queued, err := c.tc.sendFrame(c.tc.ctx, c.s.gen, f, timeout)
	if queued {
		c.writeClosed.Store(true)
	}
	return err
}

func (c *streamConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}

	c.tc.removeSession(c.s.id, net.ErrClosed)
	c.tc.closeRemote(c.s.gen, Frame{Type: TypeClose, ConnID: c.s.id, Nonce: c.s.outNonce.Add(1)}, c.tc.writeQ)
	return nil
}

func (c *streamConn) LocalAddr() net.Addr  { return dummyAddr("cf-local") }
func (c *streamConn) RemoteAddr() net.Addr { return dummyAddr(c.s.target) }
func (c *streamConn) SetDeadline(t time.Time) error {
	ns := deadlineToNS(t)
	c.readDeadlineNS.Store(ns)
	c.writeDeadlineNS.Store(ns)
	return nil
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	c.readDeadlineNS.Store(deadlineToNS(t))
	return nil
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadlineNS.Store(deadlineToNS(t))
	return nil
}

type dummyAddr string

func (d dummyAddr) Network() string { return "cf" }
func (d dummyAddr) String() string  { return string(d) }

type packetConnCF struct {
	tc *Client
	s  *udpSession

	closed          atomic.Bool
	readDeadlineNS  atomic.Int64
	writeDeadlineNS atomic.Int64

	raddr     net.Addr
	udpHeader []byte
	hdrErr    error
}

func newPacketConnCF(tc *Client, s *udpSession) net.PacketConn {
	if s.multiDest {
		return &packetConnCF{tc: tc, s: s}
	}
	raddr := parseUDPAddr(s.target)
	hdr, err := encodeUDPHeader(raddr.String())
	return &packetConnCF{tc: tc, s: s, raddr: raddr, udpHeader: hdr, hdrErr: err}
}

func parseUDPAddr(target string) net.Addr {
	if strings.HasPrefix(target, "[") || strings.Count(target, ":") == 1 {
		if a, err := net.ResolveUDPAddr("udp", target); err == nil {
			return a
		}
	}
	if host, port, err := net.SplitHostPort(target); err == nil {
		if a, e := net.ResolveUDPAddr("udp", net.JoinHostPort(host, port)); e == nil {
			return a
		}
	}
	return dummyAddr(target)
}

func (c *packetConnCF) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.closed.Load() {
		return 0, nil, net.ErrClosed
	}
	deadline := deadlineFromNS(c.readDeadlineNS.Load())
	raddr := c.raddr

	var timer *time.Timer
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer = getTimer(d)
		timeout = timer.C
		defer putTimer(timer)
	}

	select {
	case pkt := <-c.s.readCh:
		n := copy(p, pkt.b)
		putFrameBuf(pkt.raw)
		if pkt.addr != nil {
			return n, pkt.addr, nil
		}
		return n, raddr, nil
	case <-c.s.done:
		return 0, nil, c.s.getErr()
	case <-c.tc.closed:
		return 0, nil, io.EOF
	case <-timeout:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *packetConnCF) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if !c.s.multiDest && c.hdrErr != nil {
		return 0, c.hdrErr
	}
	deadline := deadlineFromNS(c.writeDeadlineNS.Load())

	if err := c.tc.waitWriteJitter(c.s.done, deadline); err != nil {
		return 0, err
	}

	var (
		fb      *frameBuf
		wrapped []byte
	)
	if c.s.multiDest {
		fb = getFrameBuf(maxUDPAddrHeaderLen + len(p))
		hdr, err := appendUDPHeaderAddr(fb.b[:0], addr)
		if err != nil {
			putFrameBuf(fb)
			return 0, err
		}
		totalLen := len(hdr) + len(p)
		if totalLen > cap(fb.b) {
			// 罕见超大载荷：直接分配新缓冲并归还小缓冲
			buf := make([]byte, totalLen)
			copy(buf, hdr)
			copy(buf[len(hdr):], p)
			putFrameBuf(fb)
			fb = nil
			wrapped = buf
		} else {
			wrapped = append(hdr, p...)
		}
	} else {
		totalLen := len(c.udpHeader) + len(p)
		fb = getFrameBuf(totalLen)
		wrapped = fb.b[:totalLen]
		copy(wrapped, c.udpHeader)
		copy(wrapped[len(c.udpHeader):], p)
	}

	var timeout time.Duration
	if !deadline.IsZero() {
		timeout = time.Until(deadline)
		if timeout <= 0 {
			putFrameBuf(fb)
			return 0, os.ErrDeadlineExceeded
		}
	}
	if _, err := c.tc.sendFrame(c.tc.ctx, c.s.gen, Frame{Type: TypeUDPData, ConnID: c.s.id, Nonce: c.s.outNonce.Add(1), Payload: wrapped, rawBuf: fb}, timeout); err != nil {
		if timeout > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, err
	}
	return len(p), nil
}

func (c *packetConnCF) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}

	c.tc.removeUDPSession(c.s.id, net.ErrClosed)
	c.tc.closeRemote(c.s.gen, Frame{Type: TypeClose, ConnID: c.s.id, Nonce: c.s.outNonce.Add(1)}, c.tc.writeQ)
	for {
		select {
		case pkt := <-c.s.readCh:
			putFrameBuf(pkt.raw)
		default:
			return nil
		}
	}
}

func (c *packetConnCF) LocalAddr() net.Addr { return dummyAddr("cf-local") }

func (c *packetConnCF) SetDeadline(t time.Time) error {
	ns := deadlineToNS(t)
	c.readDeadlineNS.Store(ns)
	c.writeDeadlineNS.Store(ns)
	return nil
}

func (c *packetConnCF) SetReadDeadline(t time.Time) error {
	c.readDeadlineNS.Store(deadlineToNS(t))
	return nil
}

func (c *packetConnCF) SetWriteDeadline(t time.Time) error {
	c.writeDeadlineNS.Store(deadlineToNS(t))
	return nil
}
