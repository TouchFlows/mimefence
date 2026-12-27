package onnx

const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount
	hangulSCount = hangulLCount * hangulNCount
)

func nfdRunes(s string) []rune {
	out := make([]rune, 0, len(s)+8)
	for _, r := range s {
		switch {
		case r >= hangulSBase && r < hangulSBase+hangulSCount:
			idx := r - hangulSBase
			l := hangulLBase + idx/hangulNCount
			v := hangulVBase + (idx%hangulNCount)/hangulTCount
			t := hangulTBase + idx%hangulTCount
			out = append(out, l, v)
			if t != hangulTBase {
				out = append(out, t)
			}
		default:
			if d, ok := nfcDecomp[r]; ok {
				out = append(out, []rune(d)...)
			} else {
				out = append(out, r)
			}
		}
	}
	return out
}

func composeRunes(a, b rune) (rune, bool) {
	if a >= hangulLBase && a < hangulLBase+hangulLCount &&
		b >= hangulVBase && b < hangulVBase+hangulVCount {
		return hangulSBase + ((a-hangulLBase)*hangulVCount+(b-hangulVBase))*hangulTCount, true
	}
	if a >= hangulSBase && a < hangulSBase+hangulSCount &&
		(a-hangulSBase)%hangulTCount == 0 &&
		b > hangulTBase && b < hangulTBase+hangulTCount {
		return a + (b - hangulTBase), true
	}
	r, ok := nfcCompose[(uint64(a)<<32)|uint64(b)]
	return r, ok
}

// nfc returns the Unicode NFC form of s.
func nfc(s string) string {
	if s == "" {
		return s
	}
	runes := nfdRunes(s)

	// Canonical ordering: stable insertion sort of combining marks within
	// each starter segment.
	for i := 1; i < len(runes); i++ {
		cc := nfcCCC[runes[i]]
		if cc == 0 {
			continue
		}
		for j := i; j > 0; j-- {
			prev := nfcCCC[runes[j-1]]
			if prev == 0 || prev <= cc {
				break
			}
			runes[j], runes[j-1] = runes[j-1], runes[j]
		}
	}

	out := make([]rune, 0, len(runes))
	starter := -1
	lastCCC := uint8(0)
	for _, r := range runes {
		cc := nfcCCC[r]
		if starter >= 0 && (lastCCC == 0 || lastCCC < cc) {
			if composed, ok := composeRunes(out[starter], r); ok {
				out[starter] = composed
				continue
			}
		}
		out = append(out, r)
		if cc == 0 {
			starter = len(out) - 1
			lastCCC = 0
		} else {
			lastCCC = cc
		}
	}
	return string(out)
}
