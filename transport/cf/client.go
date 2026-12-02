package cf

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

type ContextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type Option struct {
	ServerAddr      string
	Secret          string
	LegacyHandshake bool
	Dialer          ContextDialer

	OpenTimeout             time.Duration
	IdleTimeout             time.Duration
	WriteTimeout            time.Duration
	ReconnectInitialBackoff time.Duration
	ReconnectMaxBackoff     time.Duration
	FlushInterval           time.Duration
	ReadBufSize             int
	FlushBatch              int
	TunnelCount             int

	ObfsNegotiate       bool
	ObfsStrictNegotiate bool
	ObfsFallbackMode    string
	ObfsPadMin          int
	ObfsPadMax          int
	ObfsRotateMin       int
	ObfsRotateMax       int
	ObfsDynamicRotate   bool
	ObfsRotateSpan      int
	ObfsJitterMinMs     int
	ObfsJitterMaxMs     int
}

func (o Option) dialTCP(ctx context.Context) (net.Conn, error) {
	dialer := o.Dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	conn, err := dialer.DialContext(ctx, "tcp", o.ServerAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(60 * time.Second)
	}
	return conn, nil
}

func (o Option) openTimeout() time.Duration {
	if o.OpenTimeout > 0 {
		return o.OpenTimeout
	}
	return 20 * time.Second
}

func (o Option) connect(ctx context.Context, secret []byte, opts HelloOptions) (net.Conn, ObfsParams, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, o.openTimeout())
	defer cancel()
	for {
		conn, err := o.dialTCP(ctx)
		if err != nil {
			return nil, ObfsParams{}, false, err
		}

		// 握手也受拨号预算约束。取消时关闭套接字，唤醒阻塞的握手。
		stop := make(chan struct{})
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			select {
			case <-ctx.Done():
				_ = conn.Close()
			case <-stop:
			}
		}()
		var params ObfsParams
		var halfClose bool
		if opts.Secure {
			params, halfClose, err = writeSecureClientHello(conn, secret, opts)
		} else {
			params, err = writeClientHelloWithOptions(conn, secret, opts)
		}
		close(stop)
		<-stopped
		if ctxErr := ctx.Err(); ctxErr != nil {
			_ = conn.Close()
			return nil, ObfsParams{}, false, ctxErr
		}
		if err == nil {
			return conn, params, halfClose, nil
		}
		_ = conn.Close()
		if !opts.Negotiate || o.ObfsStrictNegotiate || strings.EqualFold(o.ObfsFallbackMode, "fail") {
			return nil, ObfsParams{}, false, err
		}
		log.Warnln("[CF] 混淆参数协商失败，使用默认参数重试: %v", err)
		opts.Negotiate = false
	}
}

type frameChunk struct {
	payload []byte
	raw     *frameBuf
}

type session struct {
	id        uint32
	target    string
	gen       uint64
	halfClose bool

	opened chan openResult
	readCh chan frameChunk
	done   chan struct{}
	once   sync.Once

	// outNonce numbers every client frame carried on this session.
	// A per-session counter cannot wrap within a session's lifetime,
	// so the server-side replay window never mistakes fresh frames for replays.
	outNonce atomic.Uint32

	errMu sync.RWMutex
	err   error
}

func (s *session) closeDone() {
	s.once.Do(func() { close(s.done) })
}

func (s *session) setErr(err error) {
	s.errMu.Lock()
	s.err = err
	s.errMu.Unlock()
}

func (s *session) getErr() error {
	s.errMu.RLock()
	err := s.err
	s.errMu.RUnlock()
	if err == nil {
		return io.EOF
	}
	return err
}

type udpPacket struct {
	addr net.Addr
	b    []byte
	raw  *frameBuf
}

type udpSession struct {
	id        uint32
	target    string
	multiDest bool
	gen       uint64

	opened chan openResult
	readCh chan udpPacket
	done   chan struct{}
	once   sync.Once

	// outNonce numbers every client frame carried on this session.
	// A per-session counter cannot wrap within a session's lifetime,
	// so the server-side replay window never mistakes fresh frames for replays.
	outNonce atomic.Uint32

	errMu sync.RWMutex
	err   error
}

func (s *udpSession) closeDone() {
	s.once.Do(func() { close(s.done) })
}

func (s *udpSession) setErr(err error) {
	s.errMu.Lock()
	s.err = err
	s.errMu.Unlock()
}

func (s *udpSession) getErr() error {
	s.errMu.RLock()
	err := s.err
	s.errMu.RUnlock()
	if err == nil {
		return io.EOF
	}
	return err
}

type openResult struct {
	rep byte
	err error
}

type writeReq struct {
	f   Frame
	gen uint64
	res chan error
}

type tunnelConnState struct {
	conn      net.Conn
	writer    *bufio.Writer
	obfs      ObfsParams
	gen       uint64
	halfClose bool
}

var (
	resChanPool = sync.Pool{New: func() any { return make(chan error, 1) }}
	timerPool   = sync.Pool{
		New: func() any {
			t := time.NewTimer(time.Hour)
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			return t
		},
	}
)

func getTimer(d time.Duration) *time.Timer {
	t := timerPool.Get().(*time.Timer)
	t.Reset(d)
	return t
}

func putTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	timerPool.Put(t)
}

type reconnAttempt struct {
	done chan struct{}
	err  error
}

type Client struct {
	opt Option

	secret    []byte
	obfs      ObfsParams
	hello     HelloOptions
	halfClose bool

	conn           net.Conn
	reader         *bufio.Reader
	writer         *bufio.Writer
	connState      atomic.Pointer[tunnelConnState]
	connected      atomic.Bool
	lastActivityNS atomic.Int64
	connMu         sync.RWMutex

	nonceGen *nonceGen
	nonceWin *NonceWindow

	writeQ chan writeReq
	ctrlQ  chan writeReq

	reconnMu      sync.Mutex
	reconnStateMu sync.Mutex
	reconnWait    *reconnAttempt

	nextConnID atomic.Uint32

	sessionsMu sync.RWMutex
	sessions   map[uint32]*session
	udpSession map[uint32]*udpSession

	closed    chan struct{}
	closeOnce sync.Once
	ctx       context.Context
	cancel    context.CancelFunc

	connGen atomic.Uint64
}

const sessionReadQueueSize = 256

type deadlineWriter struct {
	conn    net.Conn
	timeout time.Duration
	refresh time.Duration
	lastSet time.Time
}

func (w *deadlineWriter) Write(p []byte) (int, error) {
	if w.timeout > 0 {
		now := time.Now()
		if w.lastSet.IsZero() || now.Sub(w.lastSet) >= w.refresh {
			_ = w.conn.SetWriteDeadline(now.Add(w.timeout))
			w.lastSet = now
		}
	}
	return w.conn.Write(p)
}

func (o Option) readerBufSize() int {
	sz := o.ReadBufSize * 2
	if sz < 128*1024 {
		sz = 128 * 1024
	}
	return sz
}

func (o Option) writerBufSize() int {
	sz := o.FlushBatch * 2
	if sz < o.ReadBufSize+4096 {
		sz = o.ReadBufSize + 4096
	}
	if sz < 128*1024 {
		sz = 128 * 1024
	}
	return sz
}

func newBufferedWriter(conn net.Conn, size int, timeout time.Duration) *bufio.Writer {
	refresh := timeout / 4
	if refresh > 250*time.Millisecond {
		refresh = 250 * time.Millisecond
	}
	return bufio.NewWriterSize(&deadlineWriter{conn: conn, timeout: timeout, refresh: refresh}, size)
}

func NewClient(opt Option) (*Client, error) {
	return newClient(context.Background(), opt)
}

func newClient(ctx context.Context, opt Option) (*Client, error) {
	initialObfs := ObfsParams{
		PadMin:        uint8(opt.ObfsPadMin),
		PadMax:        uint8(opt.ObfsPadMax),
		RotateMin:     uint8(opt.ObfsRotateMin),
		RotateMax:     uint8(opt.ObfsRotateMax),
		DynamicRotate: opt.ObfsDynamicRotate,
		RotateSpan:    uint8(opt.ObfsRotateSpan),
		JitterMinMs:   uint8(opt.ObfsJitterMinMs),
		JitterMaxMs:   uint8(opt.ObfsJitterMaxMs),
	}
	if !opt.ObfsNegotiate && opt.ObfsPadMax == 0 && opt.ObfsRotateMin == 0 && opt.ObfsRotateMax == 0 && opt.ObfsRotateSpan == 0 {
		initialObfs = defaultObfsParams()
	}
	normalizedObfs, err := initialObfs.Normalize()
	if err != nil {
		return nil, err
	}

	helloOpts := HelloOptions{Negotiate: opt.ObfsNegotiate, Params: normalizedObfs, Secure: !opt.LegacyHandshake, HalfClose: !opt.LegacyHandshake}
	secret := []byte(opt.Secret)
	conn, negotiatedObfs, halfClose, err := opt.connect(ctx, secret, helloOpts)
	if err != nil {
		return nil, err
	}

	reader := bufio.NewReaderSize(conn, opt.readerBufSize())
	writer := newBufferedWriter(conn, opt.writerBufSize(), opt.WriteTimeout)
	runCtx, cancel := context.WithCancel(context.Background())
	tc := &Client{
		opt:        opt,
		secret:     secret,
		obfs:       negotiatedObfs,
		halfClose:  halfClose,
		hello:      helloOpts,
		conn:       conn,
		reader:     reader,
		writer:     writer,
		nonceGen:   newNonceGen(),
		nonceWin:   NewNonceWindow(),
		writeQ:     make(chan writeReq, 2048),
		ctrlQ:      make(chan writeReq, 512),
		sessions:   make(map[uint32]*session),
		udpSession: make(map[uint32]*udpSession),
		closed:     make(chan struct{}),
		ctx:        runCtx,
		cancel:     cancel,
	}
	tc.connState.Store(&tunnelConnState{
		conn:      conn,
		writer:    writer,
		obfs:      negotiatedObfs,
		gen:       1,
		halfClose: halfClose,
	})
	tc.connected.Store(true)
	tc.lastActivityNS.Store(time.Now().UnixNano())
	tc.nextConnID.Store(1)
	tc.connGen.Store(1)

	go tc.writerLoop()
	go tc.readLoop(conn, reader, 1, negotiatedObfs)
	go tc.heartbeatLoop()

	return tc, nil
}

func (tc *Client) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	addrPayload, err := EncodeAddress(target)
	if err != nil {
		return nil, err
	}
	if !tc.connected.Load() {
		if err := tc.ensureConnected(ctx); err != nil {
			return nil, err
		}
	}
	_, _, _, gen, halfClose := tc.activeConnState()
	id := tc.allocConnID()
	s := &session{
		id: id, target: target, gen: gen, halfClose: halfClose,
		opened: make(chan openResult, 1), readCh: make(chan frameChunk, sessionReadQueueSize), done: make(chan struct{}),
	}
	if !tc.addSession(id, s) {
		return nil, net.ErrClosed
	}
	f := Frame{Type: TypeOpen, ConnID: id, Nonce: s.outNonce.Add(1), Payload: addrPayload}
	if err := tc.openSession(ctx, gen, f, s.opened, s.done, s.getErr); err != nil {
		tc.removeSession(id, err)
		return nil, err
	}
	return newStreamConn(tc, s), nil
}

func (tc *Client) OpenPacket(ctx context.Context, target string) (net.PacketConn, error) {
	addrPayload, err := EncodeAddress(target)
	if err != nil {
		return nil, err
	}
	if !tc.connected.Load() {
		if err := tc.ensureConnected(ctx); err != nil {
			return nil, err
		}
	}
	gen := tc.connGen.Load()
	id := tc.allocConnID()
	s := &udpSession{
		id: id, target: target, gen: gen,
		opened: make(chan openResult, 1), readCh: make(chan udpPacket, sessionReadQueueSize), done: make(chan struct{}),
	}
	if !tc.addUDPSession(id, s) {
		return nil, net.ErrClosed
	}
	f := Frame{Type: TypeUDPOpen, ConnID: id, Nonce: s.outNonce.Add(1), Payload: addrPayload}
	if err := tc.openSession(ctx, gen, f, s.opened, s.done, s.getErr); err != nil {
		tc.removeUDPSession(id, err)
		return nil, err
	}
	return newPacketConnCF(tc, s), nil
}

// OpenPacketAny 打开单条多目标全锥形 UDP 会话，发包按 WriteTo 的目标地址动态编码，
// 回包保留服务端返回的真实源地址。
func (tc *Client) OpenPacketAny(ctx context.Context) (net.PacketConn, error) {
	if !tc.connected.Load() {
		if err := tc.ensureConnected(ctx); err != nil {
			return nil, err
		}
	}
	gen := tc.connGen.Load()
	id := tc.allocConnID()
	s := &udpSession{
		id: id, multiDest: true, gen: gen,
		opened: make(chan openResult, 1), readCh: make(chan udpPacket, sessionReadQueueSize), done: make(chan struct{}),
	}
	if !tc.addUDPSession(id, s) {
		return nil, net.ErrClosed
	}
	f := Frame{Type: TypeUDPOpen, ConnID: id, Nonce: s.outNonce.Add(1)}
	if err := tc.openSession(ctx, gen, f, s.opened, s.done, s.getErr); err != nil {
		tc.removeUDPSession(id, err)
		return nil, err
	}
	return newPacketConnCF(tc, s), nil
}

func (tc *Client) openSession(ctx context.Context, gen uint64, f Frame, opened <-chan openResult, done <-chan struct{}, sessionError func() error) error {
	ctx, cancel := context.WithTimeout(ctx, tc.opt.openTimeout())
	defer cancel()

	queued, err := tc.sendFrame(ctx, gen, f, 0)
	keep := false
	if queued {
		defer func() {
			if !keep {
				// 与 Open 一起走控制队列，确保取消通知排在打开请求之后。
				tc.closeRemote(gen, Frame{Type: TypeClose, ConnID: f.ConnID, Nonce: f.Nonce + 1}, tc.ctrlQ)
			}
		}()
	}
	if err != nil {
		return err
	}
	select {
	case r := <-opened:
		if r.err != nil {
			keep = true // 服务端已拒绝创建会话。
			return r.err
		}
		if r.rep != 0 {
			keep = true
			return fmt.Errorf("远端打开会话失败: %d", r.rep)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !tc.connected.Load() || gen != tc.connGen.Load() {
			return net.ErrClosed
		}
		keep = true
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return sessionError()
	case <-tc.closed:
		return net.ErrClosed
	}
}

func (tc *Client) Close() error {
	tc.closeWithErr(nil)
	return nil
}

func (tc *Client) allocConnID() uint32 {
	for {
		id := tc.nextConnID.Add(1)
		if id == 0 {
			continue
		}
		tc.sessionsMu.RLock()
		inUse := tc.sessions[id] != nil || tc.udpSession[id] != nil
		tc.sessionsMu.RUnlock()
		if !inUse {
			return id
		}
	}
}

func (tc *Client) activeConnState() (net.Conn, *bufio.Writer, ObfsParams, uint64, bool) {
	if st := tc.connState.Load(); st != nil {
		return st.conn, st.writer, st.obfs, st.gen, st.halfClose
	}
	tc.connMu.RLock()
	conn, writer, params, gen, halfClose := tc.conn, tc.writer, tc.obfs, tc.connGen.Load(), tc.halfClose
	tc.connMu.RUnlock()
	return conn, writer, params, gen, halfClose
}

func (tc *Client) addSession(id uint32, s *session) bool {
	tc.sessionsMu.Lock()
	defer tc.sessionsMu.Unlock()
	if !tc.connected.Load() || s.gen != tc.connGen.Load() {
		return false
	}
	tc.sessions[id] = s
	return true
}

func (tc *Client) getSession(id uint32) *session {
	tc.sessionsMu.RLock()
	s := tc.sessions[id]
	tc.sessionsMu.RUnlock()
	return s
}

func (tc *Client) getObfsParams() ObfsParams {
	_, _, p, _, _ := tc.activeConnState()
	return p
}

func (tc *Client) addUDPSession(id uint32, s *udpSession) bool {
	tc.sessionsMu.Lock()
	defer tc.sessionsMu.Unlock()
	if !tc.connected.Load() || s.gen != tc.connGen.Load() {
		return false
	}
	tc.udpSession[id] = s
	return true
}

func (tc *Client) getUDPSession(id uint32) *udpSession {
	tc.sessionsMu.RLock()
	s := tc.udpSession[id]
	tc.sessionsMu.RUnlock()
	return s
}

func (tc *Client) removeSession(id uint32, err error) {
	tc.sessionsMu.Lock()
	s := tc.sessions[id]
	if s != nil {
		delete(tc.sessions, id)
	}
	tc.sessionsMu.Unlock()
	tc.nonceWin.Remove(id)
	if s != nil {
		s.setErr(err)
		s.closeDone()
	}
}

func (tc *Client) removeUDPSession(id uint32, err error) {
	tc.sessionsMu.Lock()
	s := tc.udpSession[id]
	if s != nil {
		delete(tc.udpSession, id)
	}
	tc.sessionsMu.Unlock()
	tc.nonceWin.Remove(id)
	if s != nil {
		s.setErr(err)
		s.closeDone()
	}
}

func (tc *Client) closeAllSessions(err error) {
	tc.sessionsMu.Lock()
	sessions, udpSessions := tc.sessions, tc.udpSession
	tc.sessions = make(map[uint32]*session)
	tc.udpSession = make(map[uint32]*udpSession)
	tc.sessionsMu.Unlock()
	tc.nonceWin.reset()
	for _, s := range sessions {
		s.setErr(err)
		s.closeDone()
	}
	for _, s := range udpSessions {
		s.setErr(err)
		s.closeDone()
	}
}

func (tc *Client) closeWithErr(_ error) {
	tc.closeOnce.Do(func() {
		close(tc.closed)
		tc.cancel()
		tc.connected.Store(false)
		tc.connMu.Lock()
		c := tc.conn
		tc.conn = nil
		tc.reader = nil
		tc.writer = nil
		tc.connState.Store(nil)
		tc.connMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		tc.closeAllSessions(errors.New("tunnel closed"))
	})
}

func (tc *Client) waitWriteJitter(done <-chan struct{}, deadline time.Time) error {
	select {
	case <-done:
		return net.ErrClosed
	case <-tc.closed:
		return net.ErrClosed
	default:
	}
	if !tc.hello.Negotiate || tc.hello.Params.JitterMaxMs == 0 {
		return nil
	}
	delay, _ := randomJitter(tc.getObfsParams())
	if delay <= 0 {
		return nil
	}
	deadlineFirst := false
	if !deadline.IsZero() {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return os.ErrDeadlineExceeded
		}
		if remaining <= delay {
			delay = remaining
			deadlineFirst = true
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-done:
		return net.ErrClosed
	case <-tc.closed:
		return net.ErrClosed
	case <-timer.C:
		if deadlineFirst {
			return os.ErrDeadlineExceeded
		}
		return nil
	}
}

func (tc *Client) queueReadReply(gen uint64, f Frame) error {
	select {
	case tc.ctrlQ <- writeReq{f: f, gen: gen}:
		return nil
	case <-tc.closed:
		return net.ErrClosed
	default:
		return errors.New("隧道控制队列已满")
	}
}

func (tc *Client) closeRemote(gen uint64, f Frame, q chan writeReq) {
	tc.connMu.RLock()
	conn := tc.conn
	current := tc.connected.Load() && gen == tc.connGen.Load()
	tc.connMu.RUnlock()
	if !current || conn == nil {
		return
	}
	select {
	case q <- writeReq{f: f, gen: gen}:
	case <-tc.closed:
	default:
		// 队列无法登记关闭通知时，关闭旧隧道，让服务端释放其全部会话。
		_ = conn.Close()
	}
}

func (tc *Client) sendFrame(ctx context.Context, gen uint64, f Frame, timeout time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		f.release()
		return false, err
	}
	if gen != tc.connGen.Load() || !tc.connected.Load() {
		f.release()
		return false, net.ErrClosed
	}
	res := resChanPool.Get().(chan error)
	req := writeReq{f: f, gen: gen, res: res}
	budget := tc.opt.WriteTimeout
	if budget <= 0 {
		budget = 5 * time.Second
	}
	if f.Type == TypeData && budget > 2*time.Second {
		budget = 2 * time.Second
	}
	if timeout > 0 && timeout < budget {
		budget = timeout
	}

	timer := getTimer(budget)
	defer putTimer(timer)
	q := tc.ctrlQ
	// 正常关闭帧与数据共用队列，先交付流末尾数据。
	switch f.Type {
	case TypeClose, TypeCloseWrite, TypeData, TypeUDPData:
		q = tc.writeQ
	}
	select {
	case q <- req:
	case <-ctx.Done():
		f.release()
		resChanPool.Put(res)
		return false, ctx.Err()
	case <-tc.closed:
		f.release()
		resChanPool.Put(res)
		return false, net.ErrClosed
	case <-timer.C:
		f.release()
		resChanPool.Put(res)
		if timeout > 0 {
			return false, os.ErrDeadlineExceeded
		}
		return false, errors.New("隧道写队列等待超时")
	}
	select {
	case err := <-res:
		resChanPool.Put(res)
		return true, err
	case <-ctx.Done():
		return true, ctx.Err()
	case <-tc.closed:
		return true, net.ErrClosed
	case <-timer.C:
		if timeout > 0 {
			return true, os.ErrDeadlineExceeded
		}
		return true, errors.New("隧道写入超时")
	}
}

func (tc *Client) handleWriteReq(req writeReq) {
	tc.handleWriteReqWithScratch(req, nil)
}

func (tc *Client) handleWriteReqWithScratch(req writeReq, scratch []byte) []byte {
	scratch, _, _, _ = tc.handleWriteReqState(req, scratch)
	return scratch
}

func (tc *Client) handleWriteReqState(req writeReq, scratch []byte) ([]byte, *bufio.Writer, bool, bool) {
	conn, writer, params, curGen, _ := tc.activeConnState()
	connected := tc.connected.Load() && req.gen == curGen
	if !connected || conn == nil || writer == nil {
		req.f.release()
		if req.res != nil {
			req.res <- errors.New("隧道不可用")
		}
		return scratch, nil, false, false
	}

	scratch = scratch[:0]
	b, err := appendFrameWithParams(scratch, req.f, tc.secret, params)
	req.f.release()
	if err == nil {
		scratch = b
		_, err = writer.Write(b)
	}
	flushed := false
	if err == nil && (req.f.Type != TypeData && req.f.Type != TypeUDPData || writer.Buffered() >= tc.opt.FlushBatch) {
		err = writer.Flush()
		flushed = true
	}
	if err != nil {
		go tc.handleDisconnect(conn, err)
	} else if req.f.Type != TypePing && req.f.Type != TypePong {
		tc.lastActivityNS.Store(time.Now().UnixNano())
	}
	if req.res != nil {
		req.res <- err
	}
	return scratch, writer, flushed, err == nil
}

func (tc *Client) writerLoop() {
	flushInterval := tc.opt.FlushInterval
	if flushInterval <= 0 {
		flushInterval = 2 * time.Millisecond
	}
	flushTimer := time.NewTimer(time.Hour)
	if !flushTimer.Stop() {
		select {
		case <-flushTimer.C:
		default:
		}
	}
	defer flushTimer.Stop()
	var flushC <-chan time.Time
	armFlush := func(writer *bufio.Writer) {
		if flushC == nil && writer != nil && writer.Buffered() > 0 {
			flushTimer.Reset(flushInterval)
			flushC = flushTimer.C
		}
	}
	disarmFlush := func() {
		if flushC != nil {
			if !flushTimer.Stop() {
				select {
				case <-flushTimer.C:
				default:
				}
			}
			flushC = nil
		}
	}

	scratchCap := tc.opt.ReadBufSize + 256
	if scratchCap < 64*1024 {
		scratchCap = 64 * 1024
	}
	scratch := make([]byte, 0, scratchCap)
	handleAndSync := func(req writeReq) bool {
		var flushed, ok bool
		scratch, _, flushed, ok = tc.handleWriteReqState(req, scratch)
		if flushed {
			disarmFlush()
		}
		return ok
	}
	flushPending := func() {
		conn, writer, _, _, _ := tc.activeConnState()
		if !tc.connected.Load() || conn == nil || writer == nil || writer.Buffered() == 0 {
			disarmFlush()
			return
		}
		if err := writer.Flush(); err != nil {
			go tc.handleDisconnect(conn, err)
			return
		}
		disarmFlush()
	}
	drainBatch := func() {
		for i := 0; i < 64; i++ {
			select {
			case req := <-tc.ctrlQ:
				if !handleAndSync(req) {
					return
				}
				continue
			default:
			}
			select {
			case req := <-tc.writeQ:
				if !handleAndSync(req) {
					return
				}
			default:
				flushPending()
				return
			}
		}
		if len(tc.ctrlQ) == 0 && len(tc.writeQ) == 0 {
			flushPending()
		} else {
			_, writer, _, _, _ := tc.activeConnState()
			armFlush(writer)
		}
	}

	for {
		select {
		case <-tc.closed:
			return
		default:
		}

		select {
		case req := <-tc.ctrlQ:
			if handleAndSync(req) {
				drainBatch()
			}
			continue
		default:
		}

		select {
		case <-tc.closed:
			return
		case req := <-tc.ctrlQ:
			if handleAndSync(req) {
				drainBatch()
			}
		case req := <-tc.writeQ:
			if handleAndSync(req) {
				drainBatch()
			}
		case <-flushC:
			flushC = nil
			conn, writer, _, _, _ := tc.activeConnState()
			if !tc.connected.Load() || conn == nil || writer == nil {
				continue
			}
			if writer.Buffered() > 0 {
				if err := writer.Flush(); err != nil {
					go tc.handleDisconnect(conn, err)
				}
			}
		}
	}
}

func (tc *Client) readLoop(conn net.Conn, reader *bufio.Reader, gen uint64, params ObfsParams) {
	var fr frameReader
	refresh := tc.opt.IdleTimeout / 8
	if refresh > time.Second {
		refresh = time.Second
	}
	var lastDeadline time.Time
	for {
		if tc.opt.IdleTimeout > 0 {
			now := time.Now()
			if lastDeadline.IsZero() || now.Sub(lastDeadline) >= refresh {
				_ = conn.SetReadDeadline(now.Add(tc.opt.IdleTimeout))
				lastDeadline = now
			}
		}
		f, err := fr.readFramePooled(reader, tc.secret, params)
		if err != nil {
			tc.handleDisconnect(conn, err)
			return
		}
		if gen != tc.connGen.Load() {
			f.release()
			return
		}
		if !tc.nonceWin.Accept(f.ConnID, f.Nonce) {
			f.release()
			continue
		}
		if err := tc.dispatchFrame(gen, f); err != nil {
			tc.handleDisconnect(conn, err)
			return
		}
		if f.Type != TypePing && f.Type != TypePong {
			tc.lastActivityNS.Store(time.Now().UnixNano())
		}
	}
}

func (tc *Client) dispatchFrame(gen uint64, f Frame) error {
	switch f.Type {
	case TypePing:
		f.release()
		return tc.queueReadReply(gen, Frame{Type: TypePong, ConnID: f.ConnID, Nonce: tc.nonceGen.Next()})
	case TypePong:
		f.release()
		return nil
	case TypeData, TypeCloseWrite:
		s := tc.getSession(f.ConnID)
		if s == nil {
			f.release()
			tc.nonceWin.Remove(f.ConnID)
			return nil
		}
		payload := f.Payload
		raw := f.rawBuf
		if f.Type == TypeCloseWrite {
			f.release()
			if !s.halfClose || len(payload) != 0 {
				return nil
			}
			payload = nil
			raw = nil
		} else if len(payload) == 0 {
			f.release()
			return nil
		}
		select {
		case s.readCh <- frameChunk{payload: payload, raw: raw}:
		case <-s.done:
			putFrameBuf(raw)
		default:
			putFrameBuf(raw)
			tc.removeSession(f.ConnID, errors.New("TCP 会话接收队列已满"))
			return tc.queueReadReply(gen, Frame{Type: TypeClose, ConnID: f.ConnID, Nonce: s.outNonce.Add(1)})
		}
		return nil
	case TypeUDPData:
		us := tc.getUDPSession(f.ConnID)
		if us == nil {
			f.release()
			tc.nonceWin.Remove(f.ConnID)
			return nil
		}
		var (
			srcAddr net.Addr
			body    []byte
			err     error
		)
		if us.multiDest {
			srcAddr, body, err = parseUDPDatagramAddr(f.Payload)
		} else {
			body, err = stripUDPDatagramHeader(f.Payload)
		}
		if err != nil {
			f.release()
			log.Debugln("[CF] udp conn=%d malformed datagram: %v", f.ConnID, err)
			return nil
		}
		select {
		case us.readCh <- udpPacket{addr: srcAddr, b: body, raw: f.rawBuf}:
		case <-us.done:
			f.release()
		default:
			f.release()
			// datagrams have no delivery contract; drop rather than
			// close the association or stall the read loop
		}
		return nil
	}

	tc.sessionsMu.RLock()
	s := tc.sessions[f.ConnID]
	us := tc.udpSession[f.ConnID]
	tc.sessionsMu.RUnlock()
	if s == nil && us == nil {
		f.release()
		tc.nonceWin.Remove(f.ConnID)
		return nil
	}

	switch f.Type {
	case TypeOpenOK:
		f.release()
		if s != nil {
			select {
			case s.opened <- openResult{rep: 0x00}:
			default:
			}
		} else if us != nil {
			select {
			case us.opened <- openResult{rep: 0x00}:
			default:
			}
		}
	case TypeOpenErr:
		rep := byte(0x01)
		if len(f.Payload) > 0 {
			rep = f.Payload[0]
		}
		f.release()
		if s != nil {
			select {
			case s.opened <- openResult{rep: rep, err: fmt.Errorf("open error rep=%d", rep)}:
			default:
			}
			tc.removeSession(f.ConnID, fmt.Errorf("open error rep=%d", rep))
		} else if us != nil {
			select {
			case us.opened <- openResult{rep: rep, err: fmt.Errorf("udp open error rep=%d", rep)}:
			default:
			}
			tc.removeUDPSession(f.ConnID, fmt.Errorf("udp open error rep=%d", rep))
		}
	case TypeClose:
		f.release()
		if s != nil {
			tc.removeSession(f.ConnID, io.EOF)
		}
		if us != nil {
			tc.removeUDPSession(f.ConnID, io.EOF)
		}
	default:
		f.release()
	}
	return nil
}

func (tc *Client) activeSessionCount() int {
	tc.sessionsMu.RLock()
	n := len(tc.sessions) + len(tc.udpSession)
	tc.sessionsMu.RUnlock()
	return n
}

func (tc *Client) dialAndInstall(ctx context.Context) error {
	conn, negotiatedObfs, halfClose, err := tc.opt.connect(ctx, tc.secret, tc.hello)
	if err != nil {
		return err
	}
	reader := bufio.NewReaderSize(conn, tc.opt.readerBufSize())
	writer := newBufferedWriter(conn, tc.opt.writerBufSize(), tc.opt.WriteTimeout)
	tc.connMu.Lock()
	select {
	case <-tc.closed:
		tc.connMu.Unlock()
		_ = conn.Close()
		return net.ErrClosed
	default:
	}
	tc.conn = conn
	tc.reader = reader
	tc.writer = writer
	tc.obfs = negotiatedObfs
	tc.halfClose = halfClose
	gen := tc.connGen.Load()
	tc.connState.Store(&tunnelConnState{
		conn:      conn,
		writer:    writer,
		obfs:      negotiatedObfs,
		gen:       gen,
		halfClose: halfClose,
	})
	tc.lastActivityNS.Store(time.Now().UnixNano())
	tc.connected.Store(true)
	tc.connMu.Unlock()
	go tc.readLoop(conn, reader, gen, negotiatedObfs)
	return nil
}

// ensureConnected 在隧道处于空闲休眠或断线状态时按需建连，并发调用合并为单次拨号。
func (tc *Client) ensureConnected(ctx context.Context) error {
	if tc.connected.Load() {
		return nil
	}
	select {
	case <-tc.closed:
		return net.ErrClosed
	default:
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	tc.reconnStateMu.Lock()
	if tc.connected.Load() {
		tc.reconnStateMu.Unlock()
		return nil
	}
	w := tc.reconnWait
	if w == nil {
		w = &reconnAttempt{done: make(chan struct{})}
		tc.reconnWait = w
		go tc.runLazyReconnect(w)
	}
	tc.reconnStateMu.Unlock()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tc.closed:
		return net.ErrClosed
	case <-w.done:
		if err := ctx.Err(); err != nil {
			return err
		}
		return w.err
	}
}

func (tc *Client) runLazyReconnect(w *reconnAttempt) {
	tc.reconnMu.Lock()
	var err error
	select {
	case <-tc.closed:
		err = net.ErrClosed
	default:
		if !tc.connected.Load() {
			err = tc.dialAndInstall(tc.ctx)
		}
	}
	tc.reconnMu.Unlock()

	tc.reconnStateMu.Lock()
	w.err = err
	if tc.reconnWait == w {
		tc.reconnWait = nil
	}
	close(w.done)
	tc.reconnStateMu.Unlock()
}

func (tc *Client) enterIdleSleep(idleConn net.Conn) {
	tc.reconnMu.Lock()
	defer tc.reconnMu.Unlock()

	select {
	case <-tc.closed:
		return
	default:
	}

	tc.connMu.Lock()
	if tc.conn != idleConn || tc.activeSessionCount() > 0 {
		tc.connMu.Unlock()
		return
	}
	tc.connected.Store(false)
	tc.connGen.Add(1)
	c := tc.conn
	tc.conn = nil
	tc.reader = nil
	tc.writer = nil
	tc.connState.Store(nil)
	tc.connMu.Unlock()

	if c != nil {
		_ = c.Close()
	}
	tc.nonceWin.reset()
	log.Debugln("[CF] tunnel entered idle sleep")
}

func (tc *Client) handleDisconnect(deadConn net.Conn, _ error) {
	tc.reconnMu.Lock()
	defer tc.reconnMu.Unlock()

	select {
	case <-tc.closed:
		return
	default:
	}

	tc.connMu.Lock()
	if tc.conn != deadConn {
		tc.connMu.Unlock()
		return
	}
	hadActive := tc.activeSessionCount() > 0
	tc.connected.Store(false)
	tc.connGen.Add(1)
	discErr := errors.New("tunnel disconnected")
	c := tc.conn
	tc.conn = nil
	tc.reader = nil
	tc.writer = nil
	tc.connState.Store(nil)
	tc.connMu.Unlock()
	if c != nil {
		_ = c.Close()
	}

	log.Warnln("[CF] tunnel disconnected")
	tc.closeAllSessions(discErr)

	// 无活跃会话时不后台空转重连，等待下次业务请求按需拉起以节省电量。
	if !hadActive {
		return
	}

	// 有活跃会话断线时立即尝试一次快速重连；若网络仍不可用则退回按需重连。
	if err := tc.dialAndInstall(tc.ctx); err != nil {
		log.Debugln("[CF] immediate reconnect deferred to lazy wake: %v", err)
	}
}

func (tc *Client) heartbeatLoop() {
	interval := tc.opt.IdleTimeout / 3
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	idleSleepAfter := tc.opt.IdleTimeout / 2
	if idleSleepAfter < 30*time.Second {
		idleSleepAfter = 30 * time.Second
	}
	if idleSleepAfter > 90*time.Second {
		idleSleepAfter = 90 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-tc.closed:
			return
		case <-ticker.C:
			if !tc.connected.Load() {
				continue
			}
			tc.connMu.RLock()
			c, gen := tc.conn, tc.connGen.Load()
			tc.connMu.RUnlock()
			if c == nil {
				continue
			}
			last := tc.lastActivityNS.Load()
			idle := time.Duration(0)
			if last > 0 {
				idle = time.Since(time.Unix(0, last))
			}
			if tc.activeSessionCount() == 0 {
				if last > 0 && idle >= idleSleepAfter {
					tc.enterIdleSleep(c)
				}
				continue
			}
			if last > 0 && idle < interval {
				continue
			}
			if _, err := tc.sendFrame(tc.ctx, gen, Frame{Type: TypePing, ConnID: 0, Nonce: tc.nonceGen.Next()}, 0); err != nil {
				tc.handleDisconnect(c, err)
			}
		}
	}
}

type nonceGen struct{ v atomic.Uint32 }

func newNonceGen() *nonceGen {
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		binary.BigEndian.PutUint32(seed[:], uint32(time.Now().UnixNano()))
	}
	n := &nonceGen{}
	n.v.Store(binary.BigEndian.Uint32(seed[:]))
	return n
}

func (n *nonceGen) Next() uint32 { return n.v.Add(1) }

func jitterDuration(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	delta := base / 5
	if delta < time.Millisecond {
		return base
	}
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	rangeSize := int64(2*delta + 1)
	offset := time.Duration(int64(binary.BigEndian.Uint16(b[:]))%rangeSize) - delta
	return base + offset
}

func randomJitter(p ObfsParams) (time.Duration, bool) {
	if p.JitterMaxMs == 0 || p.JitterMinMs > p.JitterMaxMs {
		return 0, false
	}
	if p.JitterMinMs == p.JitterMaxMs {
		return time.Duration(p.JitterMinMs) * time.Millisecond, true
	}
	span := int(p.JitterMaxMs-p.JitterMinMs) + 1
	v, err := randByte(span)
	if err != nil {
		return time.Duration(p.JitterMinMs) * time.Millisecond, true
	}
	return time.Duration(int(p.JitterMinMs)+int(v)) * time.Millisecond, true
}
