package cf

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// The tunnel server exchanges UDPData frames in SOCKS5 datagram form:
// RSV(2) + FRAG(1) + ATYP/address + payload. wrapUDPDatagram and
// parseUDPDatagram must stay in sync with the server's codec.

func encodeUDPHeader(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	portN, err := strconv.Atoi(portStr)
	if err != nil || portN < 0 || portN > 65535 {
		return nil, fmt.Errorf("invalid port: %s", portStr)
	}

	h := strings.Trim(host, "[]")
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			hdr := make([]byte, 3+1+4+2)
			hdr[3] = 0x01
			copy(hdr[4:8], v4)
			binary.BigEndian.PutUint16(hdr[8:10], uint16(portN))
			return hdr, nil
		}
		v6 := ip.To16()
		hdr := make([]byte, 3+1+16+2)
		hdr[3] = 0x04
		copy(hdr[4:20], v6)
		binary.BigEndian.PutUint16(hdr[20:22], uint16(portN))
		return hdr, nil
	}
	if len(h) == 0 || len(h) > 255 {
		return nil, fmt.Errorf("invalid domain len")
	}
	hdr := make([]byte, 3+1+1+len(h)+2)
	hdr[3] = 0x03
	hdr[4] = byte(len(h))
	copy(hdr[5:5+len(h)], h)
	binary.BigEndian.PutUint16(hdr[5+len(h):], uint16(portN))
	return hdr, nil
}

func wrapUDPDatagram(addr string, payload []byte) ([]byte, error) {
	hdr, err := encodeUDPHeader(addr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(hdr)+len(payload))
	copy(out, hdr)
	copy(out[len(hdr):], payload)
	return out, nil
}

func parseUDPDatagram(pkt []byte) (string, []byte, error) {
	if len(pkt) < 4 {
		return "", nil, fmt.Errorf("udp packet too short")
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return "", nil, fmt.Errorf("invalid udp rsv")
	}
	if pkt[2] != 0x00 {
		return "", nil, fmt.Errorf("udp frag not supported")
	}
	body := pkt[3:]
	if len(body) < 1 {
		return "", nil, fmt.Errorf("udp address missing")
	}
	var host string
	switch body[0] {
	case 0x01:
		if len(body) < 1+4+2 {
			return "", nil, fmt.Errorf("udp v4 address truncated")
		}
		host = net.IP(body[1 : 1+4]).String()
		body = body[1+4+2:]
	case 0x03:
		dl := int(body[1])
		if len(body) < 1+1+dl+2 {
			return "", nil, fmt.Errorf("udp domain truncated")
		}
		host = string(body[2 : 2+dl])
		body = body[2+dl+2:]
	case 0x04:
		if len(body) < 1+16+2 {
			return "", nil, fmt.Errorf("udp v6 address truncated")
		}
		host = net.IP(body[1 : 1+16]).String()
		body = body[1+16+2:]
	default:
		return "", nil, fmt.Errorf("udp address type unsupported: %d", body[0])
	}

	var port uint16
	// port bytes were validated by the length checks above; re-read them
	// from the original packet since body already advanced past them
	switch pkt[3] {
	case 0x01:
		port = binary.BigEndian.Uint16(pkt[3+1+4 : 3+1+4+2])
	case 0x03:
		dl := int(pkt[4])
		port = binary.BigEndian.Uint16(pkt[3+1+1+dl : 3+1+1+dl+2])
	case 0x04:
		port = binary.BigEndian.Uint16(pkt[3+1+16 : 3+1+16+2])
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), body, nil
}

// stripUDPDatagramHeader 零分配剥离 SOCKS5 UDP 报文头，直接返回载荷切片。
func stripUDPDatagramHeader(pkt []byte) ([]byte, error) {
	if len(pkt) < 4 {
		return nil, fmt.Errorf("udp packet too short")
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return nil, fmt.Errorf("invalid udp rsv")
	}
	if pkt[2] != 0x00 {
		return nil, fmt.Errorf("udp frag not supported")
	}
	body := pkt[3:]
	switch body[0] {
	case 0x01:
		if len(body) < 1+4+2 {
			return nil, fmt.Errorf("udp v4 address truncated")
		}
		return body[1+4+2:], nil
	case 0x03:
		if len(body) < 2 {
			return nil, fmt.Errorf("udp domain truncated")
		}
		dl := int(body[1])
		if len(body) < 1+1+dl+2 {
			return nil, fmt.Errorf("udp domain truncated")
		}
		return body[2+dl+2:], nil
	case 0x04:
		if len(body) < 1+16+2 {
			return nil, fmt.Errorf("udp v6 address truncated")
		}
		return body[1+16+2:], nil
	default:
		return nil, fmt.Errorf("udp address type unsupported: %d", body[0])
	}
}

const maxUDPAddrHeaderLen = 3 + 1 + 1 + 255 + 2

// appendUDPHeaderAddr 将目标地址编码为 SOCKS5 UDP 报文头并追加到 dst，
// 对常见 *net.UDPAddr 走零分配快路径。
func appendUDPHeaderAddr(dst []byte, addr net.Addr) ([]byte, error) {
	if addr == nil {
		return nil, fmt.Errorf("UDP 目的地址为空")
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil || a.Port < 0 || a.Port > 65535 {
			return nil, fmt.Errorf("invalid udp addr")
		}
		if v4 := a.IP.To4(); v4 != nil {
			start := len(dst)
			dst = append(dst, 0, 0, 0, 0x01, v4[0], v4[1], v4[2], v4[3], 0, 0)
			binary.BigEndian.PutUint16(dst[start+8:start+10], uint16(a.Port))
			return dst, nil
		}
		if v6 := a.IP.To16(); v6 != nil {
			start := len(dst)
			dst = append(dst, make([]byte, 22)...)
			dst[start+3] = 0x04
			copy(dst[start+4:start+20], v6)
			binary.BigEndian.PutUint16(dst[start+20:start+22], uint16(a.Port))
			return dst, nil
		}
	case interface{ AddrPort() netip.AddrPort }:
		ap := a.AddrPort()
		if ap.IsValid() {
			ip := ap.Addr().Unmap()
			if ip.Is4() {
				b := ip.As4()
				start := len(dst)
				dst = append(dst, 0, 0, 0, 0x01, b[0], b[1], b[2], b[3], 0, 0)
				binary.BigEndian.PutUint16(dst[start+8:start+10], ap.Port())
				return dst, nil
			}
			b := ip.As16()
			start := len(dst)
			dst = append(dst, make([]byte, 22)...)
			dst[start+3] = 0x04
			copy(dst[start+4:start+20], b[:])
			binary.BigEndian.PutUint16(dst[start+20:start+22], ap.Port())
			return dst, nil
		}
	}
	hdr, err := encodeUDPHeader(addr.String())
	if err != nil {
		return nil, err
	}
	return append(dst, hdr...), nil
}

// parseUDPDatagramAddr 解析 SOCKS5 UDP 报文头的源地址并返回独立拷贝的 net.Addr 与载荷切片，
// 避免返回的 net.Addr 引用池化帧缓冲。
func parseUDPDatagramAddr(pkt []byte) (net.Addr, []byte, error) {
	if len(pkt) < 4 {
		return nil, nil, fmt.Errorf("udp packet too short")
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return nil, nil, fmt.Errorf("invalid udp rsv")
	}
	if pkt[2] != 0x00 {
		return nil, nil, fmt.Errorf("udp frag not supported")
	}
	body := pkt[3:]
	switch body[0] {
	case 0x01:
		if len(body) < 1+4+2 {
			return nil, nil, fmt.Errorf("udp v4 address truncated")
		}
		ip := make(net.IP, net.IPv4len)
		copy(ip, body[1:5])
		port := int(binary.BigEndian.Uint16(body[5:7]))
		return &net.UDPAddr{IP: ip, Port: port}, body[7:], nil
	case 0x03:
		if len(body) < 2 {
			return nil, nil, fmt.Errorf("udp domain truncated")
		}
		dl := int(body[1])
		if len(body) < 1+1+dl+2 {
			return nil, nil, fmt.Errorf("udp domain truncated")
		}
		host := string(body[2 : 2+dl])
		port := int(binary.BigEndian.Uint16(body[2+dl : 2+dl+2]))
		return dummyAddr(net.JoinHostPort(host, strconv.Itoa(port))), body[2+dl+2:], nil
	case 0x04:
		if len(body) < 1+16+2 {
			return nil, nil, fmt.Errorf("udp v6 address truncated")
		}
		ip := make(net.IP, net.IPv6len)
		copy(ip, body[1:17])
		port := int(binary.BigEndian.Uint16(body[17:19]))
		return &net.UDPAddr{IP: ip, Port: port}, body[19:], nil
	default:
		return nil, nil, fmt.Errorf("udp address type unsupported: %d", body[0])
	}
}
