//go:build llgo2

package runtime

import "unsafe"

// Go 1.27+ runtime/utf8.go decoderune uses uint indices.

//go:linkname rtUTF8Next __llgo2_utf8_next
func rtUTF8Next(ptr *byte, length, pos int64, outRune *int32) int64 {
	if ptr == nil || pos < 0 || pos >= length {
		if outRune != nil {
			*outRune = runeError
		}
		return length
	}
	s := unsafe.String(ptr, int(length))
	if b := s[pos]; b < runeSelf {
		if outRune != nil {
			*outRune = int32(b)
		}
		return pos + 1
	}
	r, next := decoderune(s, uint(pos))
	if outRune != nil {
		*outRune = r
	}
	return int64(next)
}

//go:linkname rtStrToRunes __llgo2_str_to_runes
func rtStrToRunes(out *rtSliceHdr, ptr *byte, length int64) {
	if ptr == nil || length <= 0 {
		*out = rtSliceHdr{Data: unsafe.Pointer(&zeroVal[0]), Len: 0, Cap: 0}
		return
	}
	s := unsafe.String(ptr, int(length))
	n := 0
	for i := uint(0); i < uint(len(s)); {
		if s[i] < runeSelf {
			i++
		} else {
			_, i = decoderune(s, i)
		}
		n++
	}
	res := make([]rune, n)
	idx := 0
	for i := uint(0); i < uint(len(s)); {
		var r rune
		if s[i] < runeSelf {
			r = rune(s[i])
			i++
		} else {
			r, i = decoderune(s, i)
		}
		res[idx] = r
		idx++
	}
	*out = *(*rtSliceHdr)(unsafe.Pointer(&res))
}
