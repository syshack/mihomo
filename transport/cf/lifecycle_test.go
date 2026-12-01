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
