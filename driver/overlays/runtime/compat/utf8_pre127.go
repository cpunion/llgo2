//go:build llgo2

package runtime

// Go 1.20-1.26 runtime/utf8.go decoderune uses int indices.
func rtDecodeRune(s string, pos int) (rune, int) {
	return decoderune(s, pos)
}
