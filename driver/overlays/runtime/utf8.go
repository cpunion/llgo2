//go:build llgo2

package runtime

import "unsafe"

// Shared UTF-8 runtime entrypoints backed by version-matched rtDecodeRune
// (compat/utf8_pre127.go for Go 1.20-1.26, compat/utf8_go127.go for Go 1.27+).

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
	r, next := rtDecodeRune(s, int(pos))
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
	for i := 0; i < len(s); {
		if s[i] < runeSelf {
			i++
		} else {
			_, i = rtDecodeRune(s, i)
		}
		n++
	}
	res := make([]rune, n)
	idx := 0
	for i := 0; i < len(s); {
		var r rune
		if s[i] < runeSelf {
			r = rune(s[i])
			i++
		} else {
			r, i = rtDecodeRune(s, i)
		}
		res[idx] = r
		idx++
	}
	*out = *(*rtSliceHdr)(unsafe.Pointer(&res))
}
