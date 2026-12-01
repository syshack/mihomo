package cf

import (
	"bytes"
	"testing"
)

func TestEncodeDecodePayloadWithParamsRoundTrip(t *testing.T) {
	params := ObfsParams{
		PadMin:        1,
		PadMax:        4,
		RotateMin:     2,
		RotateMax:     6,
		DynamicRotate: true,
		RotateSpan:    3,
	}
	secret := []byte("test-secret")
	payload := []byte("hello through android cf")
	nonce := uint32(42)

	enc, err := encodePayloadWithParams(payload, secret, nonce, params)
	if err != nil {
		t.Fatalf("encodePayloadWithParams returned error: %v", err)
	}
	dec, err := decodePayloadWithParams(enc, secret, nonce, params)
	if err != nil {
		t.Fatalf("decodePayloadWithParams returned error: %v", err)
	}
	if !bytes.Equal(dec, payload) {
		t.Fatalf("decoded payload = %q, want %q", dec, payload)
	}
}

func TestSWARPayloadMatrix(t *testing.T) {
	secretLens := []int{1, 3, 4, 6, 8, 12, 16, 31, 32, 37}
	payloadLens := []int{0, 1, 7, 24, 31, 64, 1024, 4099}
	params := ObfsParams{PadMin: 0, PadMax: 12, RotateMin: 1, RotateMax: 7, DynamicRotate: true, RotateSpan: 3}
	var dst []byte
	for _, sLen := range secretLens {
		secret := make([]byte, sLen)
		for i := range secret {
			secret[i] = byte(i*29 + 7)
		}
		for _, pLen := range payloadLens {
			payload := make([]byte, pLen)
			for i := range payload {
				payload[i] = byte(i*17 + 3)
			}
			for nonce := uint32(1); nonce <= 8; nonce++ {
				var err error
				dst, err = appendEncodePayloadWithParams(dst[:0], payload, secret, nonce, params)
				if err != nil {
					t.Fatalf("encode sLen=%d pLen=%d: %v", sLen, pLen, err)
				}
				dec, err := decodePayloadWithParams(dst, secret, nonce, params)
				if err != nil {
					t.Fatalf("decode sLen=%d pLen=%d: %v", sLen, pLen, err)
				}
				if !bytes.Equal(dec, payload) {
					t.Fatalf("mismatch sLen=%d pLen=%d nonce=%d", sLen, pLen, nonce)
				}
			}
		}
	}
}

func BenchmarkAppendEncodePayload64K(b *testing.B) {
	secret := []byte("whoami")
	payload := make([]byte, 64*1024)
	dst := make([]byte, 0, 64*1024+64)
	params := defaultObfsParams()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var err error
		dst, err = appendEncodePayloadWithParams(dst[:0], payload, secret, uint32(i+1), params)
		if err != nil {
			b.Fatal(err)
		}
	}
}
