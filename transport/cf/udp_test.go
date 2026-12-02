package cf

import (
	"bytes"
	"net"
	"testing"
)

func TestUDPDatagramRoundTripIPv4(t *testing.T) {
	payload := []byte("hello dns query")
	wrapped, err := wrapUDPDatagram("8.8.8.8:53", payload)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	addr, body, err := parseUDPDatagram(wrapped)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if addr != "8.8.8.8:53" {
		t.Fatalf("addr = %s, want 8.8.8.8:53", addr)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("payload = %q, want %q", body, payload)
	}
}

func TestUDPDatagramRoundTripIPv6(t *testing.T) {
	payload := []byte("v6 payload")
	wrapped, err := wrapUDPDatagram("[2001:4860:4860::8888]:443", payload)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	addr, body, err := parseUDPDatagram(wrapped)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	gotHost, gotPort, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("parsed addr not host:port: %v", err)
	}
	if net.ParseIP(gotHost) == nil || net.ParseIP(gotHost).To16() == nil || gotPort != "443" {
		t.Fatalf("addr = %s, want [2001:4860:4860::8888]:443", addr)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("payload = %q, want %q", body, payload)
	}
}

func TestUDPDatagramRoundTripDomain(t *testing.T) {
	payload := []byte{0x12, 0x34, 0x00, 0x01, 0x00, 0x00}
	wrapped, err := wrapUDPDatagram("dns.google:53", payload)
	if err != nil {
		t.Fatalf("wrap: %v", err)
	}
	addr, body, err := parseUDPDatagram(wrapped)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if addr != "dns.google:53" {
		t.Fatalf("addr = %s, want dns.google:53", addr)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestParseUDPDatagramRejectsBarePayload(t *testing.T) {
	// bare DNS query starts with random txn id; the first two bytes must
	// not look like RSV 0x0000 for this to be a meaningful rejection test
	bare := []byte{0xab, 0xcd, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00}
	if _, _, err := parseUDPDatagram(bare); err == nil {
		t.Fatalf("bare payload unexpectedly accepted")
	}
}

func TestUDPDatagramAddrFastPathAndIsolation(t *testing.T) {
	cases := []struct {
		name string
		addr net.Addr
		want string
	}{
		{name: "ipv4", addr: &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}, want: "8.8.8.8:53"},
		{name: "ipv6", addr: &net.UDPAddr{IP: net.ParseIP("2001:4860:4860::8888"), Port: 443}, want: "[2001:4860:4860::8888]:443"},
		{name: "domain", addr: dummyAddr("dns.google:53"), want: "dns.google:53"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr, err := appendUDPHeaderAddr(nil, tc.addr)
			if err != nil {
				t.Fatalf("appendUDPHeaderAddr: %v", err)
			}
			raw := append(hdr, []byte("ping")...)
			gotAddr, body, err := parseUDPDatagramAddr(raw)
			if err != nil {
				t.Fatalf("parseUDPDatagramAddr: %v", err)
			}
			if !bytes.Equal(body, []byte("ping")) {
				t.Fatalf("body = %q, want ping", body)
			}
			// 篡改底层缓冲以验证返回的 net.Addr 不引用池化内存。
			for i := range raw {
				raw[i] = 0xFF
			}
			if gotAddr.String() != tc.want {
				t.Fatalf("addr = %s, want %s", gotAddr.String(), tc.want)
			}
		})
	}
	if _, err := appendUDPHeaderAddr(nil, nil); err == nil {
		t.Fatal("nil addr should fail")
	}
}
