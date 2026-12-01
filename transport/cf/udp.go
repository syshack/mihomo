package cf

import (
	"encoding/binary"
	"fmt"
	"net"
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
