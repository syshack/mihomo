package outbound

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type gatedCFPacketOpener struct {
	started chan struct{}
	release chan struct{}
	packet  net.PacketConn
}

func (o gatedCFPacketOpener) OpenPacket(context.Context, string) (net.PacketConn, error) {
	close(o.started)
	<-o.release
	return o.packet, nil
}

type closeTrackingCFPacketConn struct {
	net.PacketConn
	closed chan struct{}
}

func (p *closeTrackingCFPacketConn) Close() error {
	close(p.closed)
	return nil
}

func TestCFUDPMuxRejectsOpenAfterClose(t *testing.T) {
	pc := &closeTrackingCFPacketConn{closed: make(chan struct{})}
	opener := gatedCFPacketOpener{started: make(chan struct{}), release: make(chan struct{}), packet: pc}
	mux := newCFMuxPacketConn(opener)
	result := make(chan error, 1)
	go func() {
		_, err := mux.WriteTo([]byte{1}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
		result <- err
	}()
	select {
	case <-opener.started:
	case <-time.After(5 * time.Second):
		t.Fatal("UDP 打开操作未开始")
	}
	_ = mux.Close()
	close(opener.release)
	if err := <-result; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("关闭后返回了 %v", err)
	}
	select {
	case <-pc.closed:
	default:
		t.Fatal("迟到的 UDP 会话未关闭")
	}
}

func TestCFUDPMuxLimitsQueuedBytes(t *testing.T) {
	mux := newCFMuxPacketConn(nil).(*cfMuxPacketConn)
	defer mux.Close()
	payload := make([]byte, cfMuxPacketBufSize)
	for i := 0; i <= cfMuxMaxQueuedBytes/len(payload); i++ {
		mux.queuePacket(payload, nil, nil)
	}
	if got := mux.queuedBytes.Load(); got != cfMuxMaxQueuedBytes {
		t.Fatalf("队列占用 %d 字节", got)
	}
	if got := len(mux.readQ); got != cfMuxMaxQueuedBytes/len(payload) {
		t.Fatalf("队列保留了 %d 个数据包", got)
	}
	_ = mux.Close()
	if mux.queuedBytes.Load() != 0 {
		t.Fatal("关闭后仍保留队列字节")
	}
}
