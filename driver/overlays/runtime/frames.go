//go:build llgo2

package runtime

// Func represents a Go function resolved from a program counter via dladdr.
type Func struct {
	name  string
	entry uintptr
}

func (f *Func) Name() string {
	if f == nil {
		return ""
	}
	return f.name
}

func (f *Func) Entry() uintptr {
	if f == nil {
		return 0
	}
	return f.entry
}

func (f *Func) FileLine(pc uintptr) (file string, line int) {
	if f == nil {
		return "", 0
	}
	return f.name, 1
}

func FuncForPC(pc uintptr) *Func {
	if pc == 0 {
		return nil
	}
	var buf [256]byte
	var entry uintptr
	n := rtDladdrName(pc, &buf[0], int64(len(buf)), &entry)
	if n <= 0 {
		return nil
	}
	s := make([]byte, n)
	for i := int64(0); i < n; i++ {
		s[i] = buf[i]
	}
	name := string(s)
	if len(name) > 6 && name[len(name)-6:] == "$thunk" {
		name = name[:len(name)-6]
	}
	return &Func{name: name, entry: entry}
}

type Frame struct {
	PC       uintptr
	Func     *Func
	Function string
	File     string
	Line     int
	Entry    uintptr
}

type Frames struct {
	pcs []uintptr
	idx int
}

func (ci *Frames) Next() (frame Frame, more bool) {
	if ci == nil || ci.idx >= len(ci.pcs) {
		return Frame{}, false
	}
	pc := ci.pcs[ci.idx]
	ci.idx++
	fn := FuncForPC(pc)
	name := ""
	var entry uintptr
	line := 0
	if fn != nil {
		name = fn.Name()
		entry = fn.Entry()
		line = 1
	}
	frame = Frame{
		PC:       pc,
		Func:     fn,
		Function: name,
		File:     name,
		Line:     line,
		Entry:    entry,
	}
	return frame, ci.idx < len(ci.pcs)
}

func Callers(skip int, pc []uintptr) int {
	if len(pc) == 0 {
		return 0
	}
	var raw [128]uintptr
	n := int(rtBacktrace(&raw[0], int64(len(raw))))
	// Account for __llgo2_backtrace (0) and runtime.Callers (1).
	start := skip + 1
	if start < 0 {
		start = 0
	}
	if start >= n {
		return 0
	}
	copied := 0
	for i := start; i < n && copied < len(pc); i++ {
		pc[copied] = raw[i]
		copied++
	}
	return copied
}

func CallersFrames(callers []uintptr) *Frames {
	return &Frames{pcs: callers}
}

func Caller(skip int) (pc uintptr, file string, line int, ok bool) {
	var pcs [1]uintptr
	if Callers(skip+2, pcs[:]) < 1 || pcs[0] == 0 {
		return 0, "", 0, false
	}
	fn := FuncForPC(pcs[0])
	if fn == nil {
		return pcs[0], "", 0, true
	}
	return pcs[0], fn.Name(), 1, true
}

func Stack(buf []byte, all bool) int {
	if len(buf) == 0 {
		return 0
	}
	var pcs [64]uintptr
	n := Callers(2, pcs[:])
	frames := CallersFrames(pcs[:n])
	pos := 0
	for {
		fr, more := frames.Next()
		line := fr.Function
		if line == "" {
			line = "unknown"
		}
		for i := 0; i < len(line) && pos < len(buf); i++ {
			buf[pos] = line[i]
			pos++
		}
		if pos < len(buf) {
			buf[pos] = '\n'
			pos++
		}
		if !more || pos >= len(buf) {
			break
		}
	}
	return pos
}
