package cf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	halfCloseFlag            = byte(1 << 1)
	secureServerHelloVer     = byte(2)
	secureServerHelloBodyLen = 17 + 16
	secureServerHelloLen     = secureServerHelloBodyLen + 16
)

func writeSecureClientHello(conn net.Conn, secret []byte, opts HelloOptions) (ObfsParams, bool, error) {
	if len(secret) == 0 {
		return ObfsParams{}, false, fmt.Errorf("隧道密钥为空")
	}
	params := defaultObfsParams()
	if opts.Negotiate {
		var err error
		params, err = opts.Params.Normalize()
		if err != nil {
			return ObfsParams{}, false, err
		}
	}

	hello := make([]byte, clientHelloLen2)
	copy(hello, clientHelloMagic)
	hello[4] = clientHelloVer3
	if opts.Negotiate {
		hello[5] |= 1
	}
	if opts.HalfClose {
		hello[5] |= halfCloseFlag
	}
	if _, err := rand.Read(hello[8:24]); err != nil {
		return ObfsParams{}, false, err
	}
	encodeObfsParams(hello[24:33], params)
	copy(hello[33:], handshakeMAC(secret, "", hello[:33], nil))

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if err := writeHandshake(conn, hello); err != nil {
		return ObfsParams{}, false, err
	}

	var reply [secureServerHelloLen]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return ObfsParams{}, false, err
	}
	if string(reply[:4]) != serverHelloMagic || reply[4] != secureServerHelloVer {
		return ObfsParams{}, false, fmt.Errorf("隧道服务端握手版本无效")
	}
	body := reply[:secureServerHelloBodyLen]
	if !hmac.Equal(reply[secureServerHelloBodyLen:], handshakeMAC(secret, "CF v3 server", hello, body)) {
		return ObfsParams{}, false, fmt.Errorf("隧道服务端握手认证失败")
	}
	params, err := decodeObfsParams(reply[8:17])
	if err != nil {
		return ObfsParams{}, false, err
	}
	if err := writeHandshake(conn, handshakeMAC(secret, "CF v3 client", hello, body)); err != nil {
		return ObfsParams{}, false, err
	}
	return params, opts.HalfClose && reply[5]&halfCloseFlag != 0, nil
}

func handshakeMAC(secret []byte, role string, hello, challenge []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, role)
	_, _ = mac.Write(hello)
	_, _ = mac.Write(challenge)
	return mac.Sum(nil)[:16]
}

func writeHandshake(conn net.Conn, data []byte) error {
	n, err := conn.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}
