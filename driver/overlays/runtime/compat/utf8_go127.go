//go:build llgo2

package runtime

// Go 1.27+ runtime/utf8.go decoderune uses uint indices.
func rtDecodeRune(s string, pos int) (rune, int) {
	r, next := decoderune(s, uint(pos))
	return r, int(next)
}
