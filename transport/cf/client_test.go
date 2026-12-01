package cf

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type testDialer func() (net.Conn, error)

func (dial testDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return dial()
}

func TestFallbackDialFailureReturnsError(t *testing.T) {
	refused := errors.New("回退拨号失败")
	attempts := 0
	options := Option{
		OpenTimeout: time.Second,
		Dialer: testDialer(func() (net.Conn, error) {
			attempts++
			if attempts == 1 {
				conn, peer := net.Pipe()
				_ = peer.Close()
				return conn, nil
			}
			return nil, refused
		}),
	}

	conn, _, _, err := options.connect(context.Background(), []byte("测试握手密钥"), HelloOptions{
		Secure: true, Negotiate: true, Params: defaultObfsParams(),
	})
	if conn != nil || !errors.Is(err, refused) || attempts != 2 {
		t.Fatalf("回退后应返回第二次拨号的错误，尝试次数=%d，错误=%v", attempts, err)
	}
}
