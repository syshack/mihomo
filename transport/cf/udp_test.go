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
