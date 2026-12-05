package specrun

// SpecRTImportPath is the synthetic, content-addressable runtime helper package
// shared by statically specialized entry packages (fmt, encoding/json).
// Separating these constant, type-independent helpers out of the entry package
// lets LLVM compile and cache specrt.o once across all warm incremental builds.
const SpecRTImportPath = "llgo2/internal/specrt"

// SpecRTSource is the complete source of package specrt.
// It depends solely on "unsafe" so specialized binaries never pull stdlib bloat,
// and unused helpers are dead-stripped by the linker via function sections.
const SpecRTSource = `package specrt

import "unsafe"

//go:linkname __llgo2_spec_c_write C.write
func __llgo2_spec_c_write(fd int32, buf unsafe.Pointer, count uintptr) int64

func WriteStr(s string) int {
	if len(s) == 0 {
		return 0
	}
	return int(__llgo2_spec_c_write(1, unsafe.Pointer(unsafe.StringData(s)), uintptr(len(s))))
}

func WriteBytes(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	return int(__llgo2_spec_c_write(1, unsafe.Pointer(&b[0]), uintptr(len(b))))
}

// --- Static fmt helpers ---

func FmtBool(buf []byte, v bool) []byte {
	if v {
		return append(buf, "true"...)
	}
	return append(buf, "false"...)
}

func FmtUint(buf []byte, u uint64, base uint64, upper bool) []byte {
	const ldigits = "0123456789abcdef"
	const udigits = "0123456789ABCDEF"
	digits := ldigits
	if upper {
		digits = udigits
	}
	var tmp [24]byte
	i := len(tmp)
	if u == 0 {
		return append(buf, '0')
	}
	for u > 0 {
		i--
		tmp[i] = digits[u%base]
		u /= base
	}
	return append(buf, tmp[i:]...)
}

func FmtInt(buf []byte, v int64) []byte {
	if v < 0 {
		buf = append(buf, '-')
		return FmtUint(buf, uint64(-v), 10, false)
	}
	return FmtUint(buf, uint64(v), 10, false)
}

func FmtIntHex(buf []byte, v int64, upper bool) []byte {
	if v < 0 {
		buf = append(buf, '-')
		return FmtUint(buf, uint64(-v), 16, upper)
	}
	return FmtUint(buf, uint64(v), 16, upper)
}

func FmtQuote(buf []byte, s string) []byte {
	buf = append(buf, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf = append(buf, '\\', '"')
		case '\\':
			buf = append(buf, '\\', '\\')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default:
			buf = append(buf, c)
		}
	}
	return append(buf, '"')
}

func FmtFloatFixed(buf []byte, f float64, prec int) []byte {
	if f != f {
		return append(buf, "NaN"...)
	}
	if f < 0 {
		buf = append(buf, '-')
		f = -f
	}
	scale := 1.0
	for i := 0; i < prec; i++ {
		scale *= 10.0
	}
	scaled := uint64(f*scale + 0.5)
	div := uint64(scale)
	whole := scaled / div
	frac := scaled % div
	buf = FmtUint(buf, whole, 10, false)
	if prec > 0 {
		buf = append(buf, '.')
		var tmp [24]byte
		for i := prec - 1; i >= 0; i-- {
			tmp[i] = byte('0' + frac%10)
			frac /= 10
		}
		buf = append(buf, tmp[:prec]...)
	}
	return buf
}

func FmtFloatG(buf []byte, f float64) []byte {
	if f != f {
		return append(buf, "NaN"...)
	}
	if f < 0 {
		buf = append(buf, '-')
		f = -f
	}
	whole := uint64(f)
	if float64(whole) == f && whole < 1000000 {
		return FmtUint(buf, whole, 10, false)
	}
	tmp := FmtFloatFixed(nil, f, 6)
	end := len(tmp)
	for end > 0 && tmp[end-1] == '0' {
		end--
	}
	if end > 0 && tmp[end-1] == '.' {
		end--
	}
	return append(buf, tmp[:end]...)
}

func FmtComplex(buf []byte, re, im float64) []byte {
	buf = append(buf, '(')
	buf = FmtFloatG(buf, re)
	if im >= 0 {
		buf = append(buf, '+')
	}
	buf = FmtFloatG(buf, im)
	return append(buf, 'i', ')')
}

// --- Static JSON encode/decode helpers ---

type JSONErr string

func (e JSONErr) Error() string { return string(e) }

func JSONAppendUint(buf []byte, u uint64) []byte {
	if u == 0 {
		return append(buf, '0')
	}
	var tmp [24]byte
	i := len(tmp)
	for u > 0 {
		i--
		tmp[i] = byte('0' + u%10)
		u /= 10
	}
	return append(buf, tmp[i:]...)
}

func JSONAppendInt(buf []byte, v int64) []byte {
	if v < 0 {
		buf = append(buf, '-')
		return JSONAppendUint(buf, uint64(-v))
	}
	return JSONAppendUint(buf, uint64(v))
}

func JSONAppendFloat(buf []byte, f float64) []byte {
	if f < 0 {
		buf = append(buf, '-')
		f = -f
	}
	whole := uint64(f)
	if float64(whole) == f && whole < 1000000000 {
		return JSONAppendUint(buf, whole)
	}
	scaled := uint64(f*1000000.0 + 0.5)
	w := scaled / 1000000
	fr := scaled % 1000000
	buf = JSONAppendUint(buf, w)
	if fr > 0 {
		buf = append(buf, '.')
		var tmp [6]byte
		for i := 5; i >= 0; i-- {
			tmp[i] = byte('0' + fr%10)
			fr /= 10
		}
		end := 6
		for end > 0 && tmp[end-1] == '0' {
			end--
		}
		buf = append(buf, tmp[:end]...)
	}
	return buf
}

func JSONAppendStr(buf []byte, s string) []byte {
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&' {
			continue
		}
		if start < i {
			buf = append(buf, s[start:i]...)
		}
		switch c {
		case '"':
			buf = append(buf, '\\', '"')
		case '\\':
			buf = append(buf, '\\', '\\')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default:
			const hex = "0123456789abcdef"
			buf = append(buf, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		}
		start = i + 1
	}
	if start < len(s) {
		buf = append(buf, s[start:]...)
	}
	return append(buf, '"')
}

func JSONSkipWS(data []byte, pos int) int {
	for pos < len(data) {
		c := data[pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			pos++
			continue
		}
		break
	}
	return pos
}

func JSONParseStr(data []byte, pos int) (string, int, error) {
	pos = JSONSkipWS(data, pos)
	if pos >= len(data) || data[pos] != '"' {
		return "", pos, JSONErr("expected string")
	}
	pos++
	start := pos
	hasEsc := false
	for pos < len(data) {
		c := data[pos]
		if c == '\\' {
			hasEsc = true
			pos += 2
			continue
		}
		if c == '"' {
			if !hasEsc {
				return string(data[start:pos]), pos + 1, nil
			}
			var out []byte
			for i := start; i < pos; i++ {
				if data[i] == '\\' && i+1 < pos {
					i++
					switch data[i] {
					case '"', '\\', '/':
						out = append(out, data[i])
					case 'n':
						out = append(out, '\n')
					case 'r':
						out = append(out, '\r')
					case 't':
						out = append(out, '\t')
					default:
						out = append(out, data[i])
					}
				} else {
					out = append(out, data[i])
				}
			}
			return string(out), pos + 1, nil
		}
		pos++
	}
	return "", pos, JSONErr("unterminated string")
}

func JSONParseBool(data []byte, pos int) (bool, int, error) {
	pos = JSONSkipWS(data, pos)
	if pos+4 <= len(data) && string(data[pos:pos+4]) == "true" {
		return true, pos + 4, nil
	}
	if pos+5 <= len(data) && string(data[pos:pos+5]) == "false" {
		return false, pos + 5, nil
	}
	return false, pos, JSONErr("expected bool")
}

func JSONParseInt(data []byte, pos int) (int64, int, error) {
	pos = JSONSkipWS(data, pos)
	if pos >= len(data) {
		return 0, pos, JSONErr("expected int")
	}
	neg := false
	if data[pos] == '-' {
		neg = true
		pos++
	}
	var n int64
	digits := 0
	for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
		n = n*10 + int64(data[pos]-'0')
		pos++
		digits++
	}
	if digits == 0 {
		return 0, pos, JSONErr("expected int digits")
	}
	if neg {
		n = -n
	}
	return n, pos, nil
}

func JSONParseFloat(data []byte, pos int) (float64, int, error) {
	pos = JSONSkipWS(data, pos)
	if pos >= len(data) {
		return 0, pos, JSONErr("expected float")
	}
	neg := false
	if data[pos] == '-' {
		neg = true
		pos++
	}
	var val float64
	digits := 0
	for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
		val = val*10 + float64(data[pos]-'0')
		pos++
		digits++
	}
	if pos < len(data) && data[pos] == '.' {
		pos++
		mul := 0.1
		for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' {
			val += float64(data[pos]-'0') * mul
			mul *= 0.1
			pos++
			digits++
		}
	}
	if digits == 0 {
		return 0, pos, JSONErr("expected float digits")
	}
	if neg {
		val = -val
	}
	return val, pos, nil
}

func JSONSkipVal(data []byte, pos int) (int, error) {
	pos = JSONSkipWS(data, pos)
	if pos >= len(data) {
		return pos, JSONErr("unexpected eof")
	}
	switch data[pos] {
	case '"':
		_, next, err := JSONParseStr(data, pos)
		return next, err
	case '{', '[':
		open := data[pos]
		closeB := byte('}')
		if open == '[' {
			closeB = ']'
		}
		depth := 0
		inStr := false
		for pos < len(data) {
			c := data[pos]
			if inStr {
				if c == '\\' {
					pos += 2
					continue
				}
				if c == '"' {
					inStr = false
				}
				pos++
				continue
			}
			if c == '"' {
				inStr = true
			} else if c == open {
				depth++
			} else if c == closeB {
				depth--
				if depth == 0 {
					return pos + 1, nil
				}
			}
			pos++
		}
		return pos, JSONErr("unterminated container")
	default:
		for pos < len(data) {
			c := data[pos]
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				break
			}
			pos++
		}
		return pos, nil
	}
}
`
