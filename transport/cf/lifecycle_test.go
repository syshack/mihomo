package cf

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type contextTestDialer func(context.Context) (net.Conn, error)

func (d contextTestDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return d(ctx)
}

func newFrameTestClient(t *testing.T) *Client {
	t.Helper()
	conn, peer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	tc := &Client{
		opt: Option{OpenTimeout: 10 * time.Second}, conn: conn, ctx: ctx, cancel: cancel,
		closed: make(chan struct{}), ctrlQ: make(chan writeReq, 4), writeQ: make(chan writeReq, 4),
		sessions: make(map[uint32]*session), udpSession: make(map[uint32]*udpSession), nonceWin: NewNonceWindow(),
	}
	tc.connected.Store(true)
	tc.connGen.Store(1)
	t.Cleanup(func() {
		_ = tc.Close()
		_ = peer.Close()
	})
	return tc
}

func nextTestFrame(t *testing.T, q <-chan writeReq) writeReq {
	t.Helper()
	select {
	case req := <-q:
		return req
	case <-time.After(5 * time.Second):
		t.Fatal("没有收到预期的隧道帧")
		return writeReq{}
	}
}

func TestOpenCancellationClosesRemote(t *testing.T) {
	for _, typ := range []byte{TypeOpen, TypeUDPOpen} {
		tc := newFrameTestClient(t)
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() {
			if typ == TypeOpen {
				_, err := tc.OpenStream(ctx, "127.0.0.1:80")
				result <- err
			} else {
				_, err := tc.OpenPacket(ctx, "127.0.0.1:53")
				result <- err
			}
		}()
		open := nextTestFrame(t, tc.ctrlQ)
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("取消后返回了 %v", err)
		}
		closeReq := nextTestFrame(t, tc.ctrlQ)
		if open.f.Type != typ || closeReq.f.Type != TypeClose || closeReq.f.ConnID != open.f.ConnID || closeReq.gen != open.gen {
			t.Fatalf("打开和关闭帧未对应: %+v / %+v", open.f, closeReq.f)
		}
		if tc.getSession(open.f.ConnID) != nil || tc.getUDPSession(open.f.ConnID) != nil {
			t.Fatal("取消后本地会话仍然存在")
		}
	}
}

func TestDisconnectClearsSessionsBeforeRedial(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tc := &Client{
		conn: conn, ctx: runCtx, closed: make(chan struct{}), nonceWin: NewNonceWindow(),
		sessions:   map[uint32]*session{1: {id: 1, done: make(chan struct{})}},
		udpSession: map[uint32]*udpSession{2: {id: 2, done: make(chan struct{})}},
	}
	tc.nonceWin.Accept(2, 1)
	calls := 0
	tc.opt = Option{Dialer: contextTestDialer(func(context.Context) (net.Conn, error) {
		calls++
		close(tc.closed)
		return nil, context.Canceled
	})}
	tc.handleDisconnect(conn, io.EOF)
	if calls != 1 || len(tc.sessions) != 0 || len(tc.udpSession) != 0 || !tc.nonceWin.Accept(2, 1) {
		t.Fatal("重连前未完整清理旧会话和 nonce")
	}
}

func TestStreamHalfCloseKeepsReverseDirection(t *testing.T) {
	tc := newFrameTestClient(t)
	s := &session{id: 1, gen: 1, halfClose: true, readCh: make(chan frameChunk, 2), done: make(chan struct{})}
	tc.addSession(1, s)
	stream := &streamConn{tc: tc, s: s}
	result := make(chan error, 1)
	go func() { result <- stream.CloseWrite() }()
	fin := nextTestFrame(t, tc.writeQ)
	if fin.f.Type != TypeCloseWrite {
		t.Fatalf("发送了错误的半关闭帧: %+v", fin.f)
	}
	fin.res <- nil
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("不再发送")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("半关闭后写入返回 %v", err)
	}
	if err := tc.dispatchFrame(1, Frame{Type: TypeData, ConnID: 1, Payload: []byte("完整响应")}); err != nil {
		t.Fatal(err)
	}
	if err := tc.dispatchFrame(1, Frame{Type: TypeCloseWrite, ConnID: 1}); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(stream)
	if err != nil || string(body) != "完整响应" || tc.getSession(1) == nil {
		t.Fatalf("反向响应或会话状态错误: %q, %v", body, err)
	}
}

func TestPoolReturnsBeforeSpareTunnelDials(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	go func() {
		_, _ = io.ReadFull(peer, make([]byte, clientHelloLen))
	}()
	var attempts atomic.Int32
	spare := make(chan struct{})
	spareCancelled := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := NewPoolContext(ctx, Option{
		Secret: "测试密钥", LegacyHandshake: true, TunnelCount: 2, OpenTimeout: 10 * time.Second,
		WriteTimeout: time.Second, IdleTimeout: time.Minute, FlushInterval: time.Millisecond, FlushBatch: 4096,
		Dialer: contextTestDialer(func(ctx context.Context) (net.Conn, error) {
			if attempts.Add(1) == 1 {
				return conn, nil
			}
			close(spare)
			<-ctx.Done()
			close(spareCancelled)
			return nil, ctx.Err()
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if pool.nextClient() == nil {
		t.Fatal("首条隧道未开放")
	}
	select {
	case <-spare:
	case <-ctx.Done():
		t.Fatal("备用隧道没有开始拨号")
	}
	_ = pool.Close()
	select {
	case <-spareCancelled:
	case <-ctx.Done():
		t.Fatal("关闭连接池后备用隧道未停止拨号")
	}
}

func TestOpenPacketAnySingleSessionMultiDest(t *testing.T) {
	tc := newFrameTestClient(t)

	type openOut struct {
		pc  net.PacketConn
		err error
	}
	opened := make(chan openOut, 1)
	go func() {
		pc, err := tc.OpenPacketAny(context.Background())
		opened <- openOut{pc: pc, err: err}
	}()

	openReq := nextTestFrame(t, tc.ctrlQ)
	if openReq.f.Type != TypeUDPOpen || len(openReq.f.Payload) != 0 {
		t.Fatalf("意外的打开帧: %+v", openReq.f)
	}
	openReq.res <- nil
	if err := tc.dispatchFrame(1, Frame{Type: TypeOpenOK, ConnID: openReq.f.ConnID}); err != nil {
		t.Fatal(err)
	}

	res := <-opened
	if res.err != nil {
		t.Fatalf("OpenPacketAny failed: %v", res.err)
	}
	defer res.pc.Close()

	// nil 目标应直接返回错误。
	if _, err := res.pc.WriteTo([]byte("x"), nil); err == nil {
		t.Fatal("nil 目标地址应返回错误")
	}

	// 同一个 PacketConn 向两个不同目标发送数据包，复用同一条 ConnID。
	dst1 := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	dst2 := &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 443}
	for _, item := range []struct {
		dst  *net.UDPAddr
		body string
	}{
		{dst1, "q1"},
		{dst2, "q2"},
	} {
		errCh := make(chan error, 1)
		go func(d *net.UDPAddr, b string) {
			_, err := res.pc.WriteTo([]byte(b), d)
			errCh <- err
		}(item.dst, item.body)
		wr := nextTestFrame(t, tc.writeQ)
		if wr.f.Type != TypeUDPData || wr.f.ConnID != openReq.f.ConnID {
			t.Fatalf("应复用单条 UDP 会话: got type=%d conn=%d want conn=%d", wr.f.Type, wr.f.ConnID, openReq.f.ConnID)
		}
		gotAddr, gotBody, err := parseUDPDatagramAddr(wr.f.Payload)
		wr.f.release()
		wr.res <- nil
		if err != nil {
			t.Fatalf("parse outgoing udp: %v", err)
		}
		if gotAddr.String() != item.dst.String() || string(gotBody) != item.body {
			t.Fatalf("got (%s, %q), want (%s, %q)", gotAddr, gotBody, item.dst, item.body)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("WriteTo failed: %v", err)
		}
	}

	// 回包来自两个不同源地址，ReadFrom 应返回各自真实源地址。
	src1 := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	src2 := &net.UDPAddr{IP: net.ParseIP("2606:4700:4700::1111"), Port: 443}
	for _, item := range []struct {
		src  *net.UDPAddr
		body string
	}{
		{src1, "r1"},
		{src2, "r2"},
	} {
		pkt, err := appendUDPHeaderAddr(nil, item.src)
		if err != nil {
			t.Fatal(err)
		}
		pkt = append(pkt, []byte(item.body)...)
		if err := tc.dispatchFrame(1, Frame{Type: TypeUDPData, ConnID: openReq.f.ConnID, Payload: pkt}); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, gotSrc, err := res.pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom failed: %v", err)
		}
		if gotSrc.String() != item.src.String() || string(buf[:n]) != item.body {
			t.Fatalf("got (%s, %q), want (%s, %q)", gotSrc, buf[:n], item.src, item.body)
		}
	}
}

func TestIdleDisconnectSkipsRedialAndWakesLazily(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dialCalls atomic.Int32
	conn2, peer2 := net.Pipe()
	defer peer2.Close()
	go func() {
		_, _ = io.ReadFull(peer2, make([]byte, clientHelloLen))
	}()

	tc := &Client{
		opt: Option{
			Secret:          "secret",
			LegacyHandshake: true,
			OpenTimeout:     5 * time.Second,
			WriteTimeout:    time.Second,
			IdleTimeout:     time.Minute,
			FlushBatch:      4096,
			Dialer: contextTestDialer(func(context.Context) (net.Conn, error) {
				dialCalls.Add(1)
				return conn2, nil
			}),
		},
		secret:     []byte("secret"),
		conn:       conn,
		ctx:        runCtx,
		cancel:     cancel,
		closed:     make(chan struct{}),
		writeQ:     make(chan writeReq, 4),
		ctrlQ:      make(chan writeReq, 4),
		nonceGen:   newNonceGen(),
		nonceWin:   NewNonceWindow(),
		sessions:   make(map[uint32]*session),
		udpSession: make(map[uint32]*udpSession),
	}
	tc.connected.Store(true)
	tc.connGen.Store(1)
	defer tc.Close()

	// 零活跃会话断线时不应后台重连。
	tc.handleDisconnect(conn, io.EOF)
	if dialCalls.Load() != 0 || tc.connected.Load() {
		t.Fatalf("零活跃会话断线不应重连: calls=%d connected=%v", dialCalls.Load(), tc.connected.Load())
	}

	// 调用 ensureConnected 应按需唤醒并完成重连。
	ctx, wakeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wakeCancel()
	if err := tc.ensureConnected(ctx); err != nil {
		t.Fatalf("ensureConnected failed: %v", err)
	}
	if dialCalls.Load() != 1 || !tc.connected.Load() {
		t.Fatalf("按需唤醒状态错误: calls=%d connected=%v", dialCalls.Load(), tc.connected.Load())
	}
}

func TestEnterIdleSleepGuardsActiveSession(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	tc := newFrameTestClient(t)
	tc.conn = conn

	// 有活跃会话时不得进入休眠。
	tc.addSession(1, &session{id: 1, gen: 1, done: make(chan struct{})})
	tc.enterIdleSleep(conn)
	if !tc.connected.Load() {
		t.Fatal("有活跃会话时误入休眠")
	}

	// 会话清空后应正常关闭空闲连接进入休眠。
	tc.removeSession(1, io.EOF)
	tc.enterIdleSleep(conn)
	if tc.connected.Load() {
		t.Fatal("零活跃会话时未进入休眠")
	}
}

func TestWriterLoopFlushesImmediatelyWhenQueueDrained(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bw := newBufferedWriter(conn, 64*1024, time.Second)
	tc := &Client{
		opt: Option{
			FlushInterval: 10 * time.Second, // 极大间隔，验证不会等待定时器
			FlushBatch:    64 * 1024,
			ReadBufSize:   4096,
			WriteTimeout:  time.Second,
		},
		secret:     []byte("secret"),
		obfs:       defaultObfsParams(),
		conn:       conn,
		writer:     bw,
		ctx:        runCtx,
		cancel:     cancel,
		closed:     make(chan struct{}),
		writeQ:     make(chan writeReq, 16),
		ctrlQ:      make(chan writeReq, 16),
		nonceWin:   NewNonceWindow(),
		sessions:   make(map[uint32]*session),
		udpSession: make(map[uint32]*udpSession),
	}
	tc.connState.Store(&tunnelConnState{
		conn:   conn,
		writer: bw,
		obfs:   tc.obfs,
		gen:    1,
	})
	tc.connected.Store(true)
	tc.connGen.Store(1)
	go tc.writerLoop()
	defer tc.Close()

	readDone := make(chan error, 1)
	go func() {
		_ = peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		f, err := readFrameWithParams(peer, tc.secret, tc.obfs)
		if err != nil {
			readDone <- err
			return
		}
		if f.Type != TypeData || string(f.Payload) != "hi" {
			readDone <- errors.New("unexpected frame")
			return
		}
		readDone <- nil
	}()

	start := time.Now()
	if _, err := tc.sendFrame(context.Background(), 1, Frame{Type: TypeData, ConnID: 1, Nonce: 1, Payload: []byte("hi")}, time.Second); err != nil {
		t.Fatalf("sendFrame failed: %v", err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("小包未在队列排空后立即刷出: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("小包刷出耗时过长: %s", elapsed)
	}
}
