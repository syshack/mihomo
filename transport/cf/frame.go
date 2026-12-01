package cf

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	TypeOpen       byte = 1
	TypeData       byte = 2
	TypeClose      byte = 3
	TypeOpenOK     byte = 4
	TypeOpenErr    byte = 5
	TypeUDPOpen    byte = 6
	TypeUDPData    byte = 7
	TypePing       byte = 8
	TypePong       byte = 9
	TypeCloseWrite byte = 10
)

const HeaderLen = 13

const (
	bufBucketSmall  = 4 * 1024
	bufBucketMed    = 16 * 1024
	bufBucketLarge  = 36 * 1024
	bufBucketXLarge = 68 * 1024
)

type frameBuf struct {
	b []byte
}

var (
	framePoolSmall  = sync.Pool{New: func() any { return &frameBuf{b: make([]byte, bufBucketSmall)} }}
	framePoolMed    = sync.Pool{New: func() any { return &frameBuf{b: make([]byte, bufBucketMed)} }}
	framePoolLarge  = sync.Pool{New: func() any { return &frameBuf{b: make([]byte, bufBucketLarge)} }}
	framePoolXLarge = sync.Pool{New: func() any { return &frameBuf{b: make([]byte, bufBucketXLarge)} }}
)

func getFrameBuf(n int) *frameBuf {
	switch {
	case n <= bufBucketSmall:
		return framePoolSmall.Get().(*frameBuf)
	case n <= bufBucketMed:
		return framePoolMed.Get().(*frameBuf)
	case n <= bufBucketLarge:
		return framePoolLarge.Get().(*frameBuf)
	case n <= bufBucketXLarge:
		return framePoolXLarge.Get().(*frameBuf)
	default:
		return &frameBuf{b: make([]byte, n)}
	}
}

func putFrameBuf(fb *frameBuf) {
	if fb == nil {
		return
	}
	switch cap(fb.b) {
	case bufBucketSmall:
		fb.b = fb.b[:bufBucketSmall]
		framePoolSmall.Put(fb)
	case bufBucketMed:
		fb.b = fb.b[:bufBucketMed]
		framePoolMed.Put(fb)
	case bufBucketLarge:
		fb.b = fb.b[:bufBucketLarge]
		framePoolLarge.Put(fb)
	case bufBucketXLarge:
		fb.b = fb.b[:bufBucketXLarge]
		framePoolXLarge.Put(fb)
	}
}

type Frame struct {
	Type    byte
	ConnID  uint32
	Nonce   uint32
	Payload []byte
	rawBuf  *frameBuf
}

func (f *Frame) release() {
	if f.rawBuf != nil {
		putFrameBuf(f.rawBuf)
		f.rawBuf = nil
	}
}

func marshalFrame(f Frame, secret []byte) ([]byte, error) {
	return marshalFrameWithParams(f, secret, defaultObfsParams())
}

func marshalFrameWithParams(f Frame, secret []byte, params ObfsParams) ([]byte, error) {
	return appendFrameWithParams(nil, f, secret, params)
}

func appendFrameWithParams(dst []byte, f Frame, secret []byte, params ObfsParams) ([]byte, error) {
	start := len(dst)
	need := HeaderLen + 6 + len(f.Payload) + int(params.PadMax)*2
	if params.PadMax == 0 {
		need += 16
	}
	if cap(dst)-start < need {
		newCap := cap(dst) * 2
		if newCap < start+need {
			newCap = start + need
		}
		grown := make([]byte, start, newCap)
		copy(grown, dst)
		dst = grown
	}
	dst = dst[:start+HeaderLen]
	dst[start] = f.Type
	binary.BigEndian.PutUint32(dst[start+1:start+5], f.ConnID)
	binary.BigEndian.PutUint32(dst[start+9:start+13], f.Nonce)

	payloadStart := len(dst)
	dst, err := appendEncodePayloadWithParams(dst, f.Payload, secret, f.Nonce, params)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(dst[start+5:start+9], uint32(len(dst)-payloadStart))
	return dst, nil
}

type frameReader struct {
	hdr [HeaderLen]byte
}

func (fr *frameReader) readFramePooled(r io.Reader, secret []byte, params ObfsParams) (Frame, error) {
	if _, err := io.ReadFull(r, fr.hdr[:]); err != nil {
		return Frame{}, err
	}
	l := binary.BigEndian.Uint32(fr.hdr[5:9])
	if l > 16*1024*1024 {
		return Frame{}, fmt.Errorf("frame too large: %d", l)
	}
	fb := getFrameBuf(int(l))
	b := fb.b[:int(l)]
	if _, err := io.ReadFull(r, b); err != nil {
		putFrameBuf(fb)
		return Frame{}, err
	}
	nonce := binary.BigEndian.Uint32(fr.hdr[9:13])
	p, err := decodePayloadInPlaceWithParams(b, secret, nonce, params)
	if err != nil {
		putFrameBuf(fb)
		return Frame{}, err
	}
	return Frame{Type: fr.hdr[0], ConnID: binary.BigEndian.Uint32(fr.hdr[1:5]), Nonce: nonce, Payload: p, rawBuf: fb}, nil
}

func readFrame(r io.Reader, secret []byte) (Frame, error) {
	return readFrameWithParams(r, secret, defaultObfsParams())
}

func readFrameWithParams(r io.Reader, secret []byte, params ObfsParams) (Frame, error) {
	var h [HeaderLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	l := binary.BigEndian.Uint32(h[5:9])
	if l > 16*1024*1024 {
		return Frame{}, fmt.Errorf("frame too large: %d", l)
	}
	b := make([]byte, int(l))
	if _, err := io.ReadFull(r, b); err != nil {
		return Frame{}, err
	}
	nonce := binary.BigEndian.Uint32(h[9:13])
	p, err := decodePayloadInPlaceWithParams(b, secret, nonce, params)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Type: h[0], ConnID: binary.BigEndian.Uint32(h[1:5]), Nonce: nonce, Payload: p}, nil
}
