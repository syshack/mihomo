package cf

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/bits"
	"sync"
)

const maxPad = 8

var swarLeftMask = [8]uint64{
	0xFFFFFFFFFFFFFFFF,
	0xFEFEFEFEFEFEFEFE,
	0xFCFCFCFCFCFCFCFC,
	0xF8F8F8F8F8F8F8F8,
	0xF0F0F0F0F0F0F0F0,
	0xE0E0E0E0E0E0E0E0,
	0xC0C0C0C0C0C0C0C0,
	0x8080808080808080,
}

var swarRightMask = [8]uint64{
	0x0000000000000000,
	0x0101010101010101,
	0x0303030303030303,
	0x0707070707070707,
	0x0F0F0F0F0F0F0F0F,
	0x1F1F1F1F1F1F1F1F,
	0x3F3F3F3F3F3F3F3F,
	0x7F7F7F7F7F7F7F7F,
}

type fastRand struct {
	s [4]uint64
}

var fastRandPool = sync.Pool{
	New: func() any {
		var seed [32]byte
		_, _ = rand.Read(seed[:])
		r := &fastRand{
			s: [4]uint64{
				binary.LittleEndian.Uint64(seed[0:8]),
				binary.LittleEndian.Uint64(seed[8:16]),
				binary.LittleEndian.Uint64(seed[16:24]),
				binary.LittleEndian.Uint64(seed[24:32]),
			},
		}
		if (r.s[0] | r.s[1] | r.s[2] | r.s[3]) == 0 {
			r.s[0] = 0x9e3779b97f4a7c15
		}
		return r
	},
}

func (r *fastRand) next() uint64 {
	result := bits.RotateLeft64(r.s[1]*5, 7) * 9
	t := r.s[1] << 17
	r.s[2] ^= r.s[0]
	r.s[3] ^= r.s[1]
	r.s[1] ^= r.s[2]
	r.s[0] ^= r.s[3]
	r.s[2] ^= t
	r.s[3] = bits.RotateLeft64(r.s[3], 45)
	return result
}

func (r *fastRand) fill(p []byte) {
	for len(p) >= 8 {
		binary.LittleEndian.PutUint64(p, r.next())
		p = p[8:]
	}
	if len(p) > 0 {
		v := r.next()
		for i := range p {
			p[i] = byte(v)
			v >>= 8
		}
	}
}

func lcm8(n int) int {
	switch n & 7 {
	case 0:
		return n
	case 4:
		return n * 2
	case 2, 6:
		return n * 4
	default:
		return n * 8
	}
}

func fillKeyTile(dst []byte, secret []byte, secretIdx, tileLen int) {
	pos := copy(dst[:tileLen], secret[secretIdx:])
	pos += copy(dst[pos:tileLen], secret[:secretIdx])
	for pos < tileLen {
		pos += copy(dst[pos:tileLen], dst[:pos])
	}
	copy(dst[tileLen:tileLen*2], dst[:tileLen])
}

type ObfsParams struct {
	PadMin        uint8
	PadMax        uint8
	RotateMin     uint8
	RotateMax     uint8
	DynamicRotate bool
	RotateSpan    uint8
	JitterMinMs   uint8
	JitterMaxMs   uint8
}

func defaultObfsParams() ObfsParams {
	return ObfsParams{
		PadMin:        0,
		PadMax:        maxPad,
		RotateMin:     1,
		RotateMax:     7,
		DynamicRotate: false,
		RotateSpan:    1,
		JitterMinMs:   0,
		JitterMaxMs:   0,
	}
}

func (p ObfsParams) Normalize() (ObfsParams, error) {
	if p.PadMax == 0 {
		p.PadMax = maxPad
	}
	if p.PadMax > 64 {
		return ObfsParams{}, fmt.Errorf("pad max out of range: %d", p.PadMax)
	}
	if p.PadMin > p.PadMax {
		return ObfsParams{}, fmt.Errorf("pad min out of range: %d > %d", p.PadMin, p.PadMax)
	}
	if p.RotateMin == 0 {
		p.RotateMin = 1
	}
	if p.RotateMax == 0 {
		p.RotateMax = 7
	}
	if p.RotateMin > 7 || p.RotateMax > 7 || p.RotateMin > p.RotateMax {
		return ObfsParams{}, fmt.Errorf("rotate range invalid: %d-%d", p.RotateMin, p.RotateMax)
	}
	if p.RotateSpan == 0 {
		p.RotateSpan = 1
	}
	if p.RotateSpan > 32 {
		return ObfsParams{}, fmt.Errorf("rotate span out of range: %d", p.RotateSpan)
	}
	if p.JitterMaxMs > 200 {
		return ObfsParams{}, fmt.Errorf("jitter max out of range: %d", p.JitterMaxMs)
	}
	if p.JitterMinMs > p.JitterMaxMs {
		return ObfsParams{}, fmt.Errorf("jitter range invalid: %d-%d", p.JitterMinMs, p.JitterMaxMs)
	}
	return p, nil
}

func negotiateObfsParams(client ObfsParams, server ObfsParams) (ObfsParams, error) {
	c, err := client.Normalize()
	if err != nil {
		return ObfsParams{}, err
	}
	s, err := server.Normalize()
	if err != nil {
		return ObfsParams{}, err
	}

	n := ObfsParams{}
	n.PadMin = maxU8(c.PadMin, s.PadMin)
	n.PadMax = minU8(c.PadMax, s.PadMax)
	if n.PadMin > n.PadMax {
		return ObfsParams{}, fmt.Errorf("pad range has no overlap: client=%d-%d server=%d-%d", c.PadMin, c.PadMax, s.PadMin, s.PadMax)
	}
	n.RotateMin = maxU8(c.RotateMin, s.RotateMin)
	n.RotateMax = minU8(c.RotateMax, s.RotateMax)
	if n.RotateMin > n.RotateMax {
		return ObfsParams{}, fmt.Errorf("rotate range has no overlap: client=%d-%d server=%d-%d", c.RotateMin, c.RotateMax, s.RotateMin, s.RotateMax)
	}
	n.DynamicRotate = c.DynamicRotate && s.DynamicRotate
	n.RotateSpan = minU8(c.RotateSpan, s.RotateSpan)
	if n.RotateSpan == 0 {
		n.RotateSpan = 1
	}
	n.JitterMinMs = maxU8(c.JitterMinMs, s.JitterMinMs)
	n.JitterMaxMs = minU8(c.JitterMaxMs, s.JitterMaxMs)
	if n.JitterMinMs > n.JitterMaxMs {
		return ObfsParams{}, fmt.Errorf("jitter range has no overlap: client=%d-%d server=%d-%d", c.JitterMinMs, c.JitterMaxMs, s.JitterMinMs, s.JitterMaxMs)
	}

	return n.Normalize()
}

func encodePayload(payload []byte, secret []byte, nonce uint32) ([]byte, error) {
	return encodePayloadWithParams(payload, secret, nonce, defaultObfsParams())
}

func encodePayloadWithParams(payload []byte, secret []byte, nonce uint32, params ObfsParams) ([]byte, error) {
	return appendEncodePayloadWithParams(nil, payload, secret, nonce, params)
}

func appendEncodePayloadWithParams(dst []byte, payload []byte, secret []byte, nonce uint32, params ObfsParams) ([]byte, error) {
	params, err := params.Normalize()
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("empty secret")
	}

	maxNow := int(params.PadMax)
	if params.DynamicRotate {
		delta := int((nonce / uint32(params.RotateSpan)) % uint32(params.PadMax+1))
		maxNow = max(1, int(params.PadMax)-delta)
	}

	padMinNow := int(params.PadMin)
	if params.DynamicRotate {
		padMinNow = minInt(padMinNow, maxNow)
	}

	rng := fastRandPool.Get().(*fastRand)
	var lead, tail byte
	if padMinNow == maxNow {
		lead = byte(padMinNow)
		tail = byte(padMinNow)
	} else {
		span := uint64(maxNow - padMinNow + 1)
		rv := rng.next()
		lead = byte(padMinNow) + byte((rv&0xFF)%span)
		tail = byte(padMinNow) + byte(((rv>>8)&0xFF)%span)
	}

	realLen := len(payload)
	startLen := len(dst)
	prefixLen := 6 + int(lead)
	need := prefixLen + realLen + int(tail)
	if cap(dst)-startLen < need {
		newCap := cap(dst) * 2
		if newCap < startLen+need {
			newCap = startLen + need
		}
		grown := make([]byte, startLen, newCap)
		copy(grown, dst)
		dst = grown
	}
	dst = dst[:startLen+need]
	out := dst[startLen:]

	binary.BigEndian.PutUint32(out[0:4], uint32(realLen))
	out[4] = lead
	out[5] = tail
	if lead > 0 {
		rng.fill(out[6:prefixLen])
	}
	if tail > 0 {
		rng.fill(out[prefixLen+realLen:])
	}
	fastRandPool.Put(rng)

	rangeWidth := params.RotateMax - params.RotateMin + 1
	rot := uint((nonce % uint32(rangeWidth)) + uint32(params.RotateMin))
	sLen := len(secret)
	secretIdx := int(uint64(nonce) % uint64(sLen))

	tileLen := lcm8(sLen)
	if realLen >= 24 && tileLen <= 256 {
		var keyBuf [512]byte
		fillKeyTile(keyBuf[:], secret, secretIdx, tileLen)

		kOff := 0
		for i := 0; i < prefixLen; i++ {
			out[i] = bits.RotateLeft8(out[i]^keyBuf[kOff], int(rot))
			kOff++
			if kOff == tileLen {
				kOff = 0
			}
		}

		dstPay := out[prefixLen : prefixLen+realLen]
		lMask := swarLeftMask[rot]
		rMask := swarRightMask[rot]
		rShift := 8 - rot
		i := 0
		for i+8 <= realLen {
			w := binary.LittleEndian.Uint64(payload[i:]) ^ binary.LittleEndian.Uint64(keyBuf[kOff:])
			w = ((w << rot) & lMask) | ((w >> rShift) & rMask)
			binary.LittleEndian.PutUint64(dstPay[i:], w)
			i += 8
			kOff += 8
			if kOff >= tileLen {
				kOff -= tileLen
			}
		}
		for ; i < realLen; i++ {
			dstPay[i] = bits.RotateLeft8(payload[i]^keyBuf[kOff], int(rot))
			kOff++
			if kOff == tileLen {
				kOff = 0
			}
		}

		tailBuf := out[prefixLen+realLen:]
		for j := 0; j < len(tailBuf); j++ {
			tailBuf[j] = bits.RotateLeft8(tailBuf[j]^keyBuf[kOff], int(rot))
			kOff++
			if kOff == tileLen {
				kOff = 0
			}
		}
		return dst, nil
	}

	for i := 0; i < prefixLen; i++ {
		out[i] = bits.RotateLeft8(out[i]^secret[secretIdx], int(rot))
		secretIdx++
		if secretIdx == sLen {
			secretIdx = 0
		}
	}
	dstPay := out[prefixLen : prefixLen+realLen]
	for i := 0; i < realLen; i++ {
		dstPay[i] = bits.RotateLeft8(payload[i]^secret[secretIdx], int(rot))
		secretIdx++
		if secretIdx == sLen {
			secretIdx = 0
		}
	}
	tailBuf := out[prefixLen+realLen:]
	for i := 0; i < len(tailBuf); i++ {
		tailBuf[i] = bits.RotateLeft8(tailBuf[i]^secret[secretIdx], int(rot))
		secretIdx++
		if secretIdx == sLen {
			secretIdx = 0
		}
	}
	return dst, nil
}

func decodePayload(payload []byte, secret []byte, nonce uint32) ([]byte, error) {
	return decodePayloadWithParams(payload, secret, nonce, defaultObfsParams())
}

func decodePayloadWithParams(payload []byte, secret []byte, nonce uint32, params ObfsParams) ([]byte, error) {
	return decodePayloadInPlaceWithParams(append([]byte(nil), payload...), secret, nonce, params)
}

func decodePayloadInPlaceWithParams(buf []byte, secret []byte, nonce uint32, params ObfsParams) ([]byte, error) {
	params, err := params.Normalize()
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("empty secret")
	}
	if len(buf) < 6 {
		return nil, fmt.Errorf("payload too short")
	}
	rangeWidth := params.RotateMax - params.RotateMin + 1
	rot := uint((nonce % uint32(rangeWidth)) + uint32(params.RotateMin))
	sLen := len(secret)
	secretIdx := int(uint64(nonce) % uint64(sLen))

	tileLen := lcm8(sLen)
	if len(buf) >= 24 && tileLen <= 256 {
		var keyBuf [512]byte
		fillKeyTile(keyBuf[:], secret, secretIdx, tileLen)

		decRot := 8 - rot
		lMask := swarLeftMask[decRot]
		rMask := swarRightMask[decRot]
		rShift := rot
		i, kOff := 0, 0
		for i+8 <= len(buf) {
			w := binary.LittleEndian.Uint64(buf[i:])
			w = (((w << decRot) & lMask) | ((w >> rShift) & rMask)) ^ binary.LittleEndian.Uint64(keyBuf[kOff:])
			binary.LittleEndian.PutUint64(buf[i:], w)
			i += 8
			kOff += 8
			if kOff == tileLen {
				kOff = 0
			}
		}
		for ; i < len(buf); i++ {
			buf[i] = bits.RotateLeft8(buf[i], -int(rot)) ^ keyBuf[kOff]
			kOff++
		}
	} else {
		for i := 0; i < len(buf); i++ {
			b := bits.RotateLeft8(buf[i], -int(rot))
			buf[i] = b ^ secret[secretIdx]
			secretIdx++
			if secretIdx == sLen {
				secretIdx = 0
			}
		}
	}

	realLen := binary.BigEndian.Uint32(buf[0:4])
	lead := int(buf[4])
	tail := int(buf[5])

	maxNow := int(params.PadMax)
	if params.DynamicRotate {
		delta := int((nonce / uint32(params.RotateSpan)) % uint32(params.PadMax+1))
		maxNow = max(1, int(params.PadMax)-delta)
	}
	if lead > maxNow || tail > maxNow {
		return nil, fmt.Errorf("pad out of range")
	}

	start := 6 + lead
	if start+tail > len(buf) || uint64(realLen) > uint64(len(buf)-start-tail) {
		return nil, fmt.Errorf("invalid frame boundaries")
	}
	end := start + int(realLen)
	return buf[start:end:end], nil
}

func randByte(max int) (byte, error) {
	if max <= 0 || max > 256 {
		return 0, fmt.Errorf("invalid random max")
	}
	rng := fastRandPool.Get().(*fastRand)
	v := byte((rng.next() & 0xFF) % uint64(max))
	fastRandPool.Put(rng)
	return v, nil
}

func randByteRange(min, max int) (byte, error) {
	if min < 0 || max < min || max > 255 {
		return 0, fmt.Errorf("invalid random range")
	}
	if min == max {
		return byte(min), nil
	}
	b, err := randByte(max - min + 1)
	if err != nil {
		return 0, err
	}
	return byte(min) + b, nil
}

func minU8(a, b uint8) uint8 {
	if a < b {
		return a
	}
	return b
}

func maxU8(a, b uint8) uint8 {
	if a > b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
