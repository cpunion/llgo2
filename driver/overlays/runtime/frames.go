//go:build llgo2

package runtime

import "unsafe"

// Func represents a Go function resolved from a program counter via dladdr + pclntab.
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
	if f == nil || pc == 0 {
		return "", 0
	}
	var buf [512]byte
	var ln int64
	var ent uintptr
	n := rtPCFileLine(pc, &buf[0], int64(len(buf)), &ln, &ent)
	if n > 0 && ln > 0 {
		return string(buf[:n]), int(ln)
	}
	if f.entry != 0 && pc != f.entry {
		n = rtPCFileLine(f.entry, &buf[0], int64(len(buf)), &ln, &ent)
		if n > 0 && ln > 0 {
			return string(buf[:n]), int(ln)
		}
	}
	return f.name, 1
}

func cleanSymbolName(name string) string {
	if name == "__llgo2_gopanic_marker" || name == "___llgo2_gopanic_marker" {
		return "runtime.gopanic"
	}
	if len(name) > 6 && name[len(name)-6:] == "$thunk" {
		name = name[:len(name)-6]
	} else if len(name) > 8 && name[len(name)-8:] == "$rescoro" {
		name = name[:len(name)-8]
	} else if len(name) > 7 && name[len(name)-7:] == "$resume" {
		name = name[:len(name)-7]
	} else if len(name) > 5 && name[len(name)-5:] == "$coro" {
		name = name[:len(name)-5]
	}
	return name
}

func isCBottomFrameName(name string) bool {
	if name == "__llgo2_coro_call_resume" || name == "___llgo2_coro_call_resume" ||
		name == "__llgo2_coro_call_resume2" || name == "___llgo2_coro_call_resume2" {
		return true
	}
	if len(name) > 0 && name[0] == '_' {
		name = name[1:]
	}
	switch name {
	case "worker_exec_coro", "bg_worker_entry",
		"llgo2_run_coro_chain", "llgo2_m_schedule_loop", "gmp_worker_entry",
		"llgo2_sjlj_run_coro_step", "llgo2_win_thread_tramp",
		"sched_worker_loop", "sched_pthread_entry", "pthread_start",
		"_pthread_start", "thread_start", "main", "start",
		"runtime.main", "runtime.goexit":
		return true
	}
	return false
}

func isSchedTrampolineName(name string) bool {
	switch name {
	case "__llgo2_coro_call_resume", "___llgo2_coro_call_resume",
		"__llgo2_coro_call_resume2", "___llgo2_coro_call_resume2",
		"llgo2_m_schedule_loop", "_llgo2_m_schedule_loop",
		"llgo2_run_coro_chain", "_llgo2_run_coro_chain",
		"llgo2_sjlj_run_coro_step", "_llgo2_sjlj_run_coro_step",
		"llgo2_win_thread_tramp", "_llgo2_win_thread_tramp",
		"__llgo2_sched_run", "___llgo2_sched_run",
		"worker_exec_coro", "_worker_exec_coro",
		"gmp_worker_entry", "_gmp_worker_entry",
		"bg_worker_entry", "_bg_worker_entry":
		return true
	}
	return false
}

func isSpawnWrapperName(name string) bool {
	if name == "" {
		return true
	}
	if (len(name) >= 8 && name[:8] == "__llgo2_") ||
		(len(name) >= 9 && name[:9] == "___llgo2_") ||
		(len(name) >= 6 && name[:6] == "llgo2_") ||
		(len(name) >= 7 && name[:7] == "_llgo2_") {
		return true
	}
	if (len(name) >= 6 && name[len(name)-6:] == "$spawn") ||
		(len(name) >= 7 && (name[len(name)-7:] == "$gspawn" || name[len(name)-7:] == "$gentry")) {
		return true
	}
	for i := 0; i+4 <= len(name); i++ {
		if name[i] == '.' && name[i+1] == 'g' && name[i+2] == 'o' && name[i+3] == '$' {
			return true
		}
	}
	return false
}

func waitReasonName(code uintptr) string {
	switch code {
	case 1:
		return "chan receive"
	case 2:
		return "chan send"
	case 3:
		return "select"
	case 4:
		return "semacquire"
	case 5:
		return "sleep"
	case 6:
		return "runnable"
	case 7:
		return "IO wait"
	default:
		return "running"
	}
}

func FuncForPC(pc uintptr) *Func {
	if pc == 0 {
		return nil
	}
	var buf [512]byte
	var entry uintptr
	n := rtDladdrName(pc, &buf[0], int64(len(buf)), &entry)
	var pEntry uintptr
	var ln int64
	var fbuf [8]byte
	_ = rtPCFileLine(pc, &fbuf[0], int64(len(fbuf)), &ln, &pEntry)
	if pEntry != 0 {
		entry = pEntry
	}
	if n <= 0 {
		if entry == 0 {
			return nil
		}
		return &Func{name: "unknown", entry: entry}
	}
	name := cleanSymbolName(string(buf[:n]))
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
	rawPC := ci.pcs[ci.idx]
	ci.idx++
	if rawPC == 0 {
		return Frame{}, ci.idx < len(ci.pcs)
	}
	// Callers records return PCs; adjust by -1 to point inside the call instruction.
	callPC := rawPC - 1
	fn := FuncForPC(callPC)
	name := ""
	var entry uintptr
	file := ""
	line := 0
	if fn != nil {
		name = fn.Name()
		entry = fn.Entry()
		if rawPC == entry {
			callPC = rawPC
		}
		file, line = fn.FileLine(callPC)
	}
	frame = Frame{
		PC:       callPC,
		Func:     fn,
		Function: name,
		File:     file,
		Line:     line,
		Entry:    entry,
	}
	return frame, ci.idx < len(ci.pcs)
}

//go:noinline
func Callers(skip int, pc []uintptr) int {
	if len(pc) == 0 {
		return 0
	}
	start := skip
	if start < 0 {
		start = 0
	}
	need := start + len(pc) + 16
	var rawBuf [128]uintptr
	var raw []uintptr
	if need <= len(rawBuf) {
		raw = rawBuf[:need]
	} else {
		raw = make([]uintptr, need)
	}
	n := int(rtBacktrace(&raw[0], int64(len(raw))))
	var nbuf [128]byte
	var ent uintptr
	kept := 0
	for i := 0; i < n; i++ {
		rawPC := raw[i]
		if rawPC == 0 {
			continue
		}
		nl := rtDladdrName(rawPC-1, &nbuf[0], int64(len(nbuf)), &ent)
		if nl > 0 && isSchedTrampolineName(unsafe.String(&nbuf[0], int(nl))) {
			continue
		}
		raw[kept] = rawPC
		kept++
	}
	if start >= kept {
		return 0
	}
	copied := 0
	for i := start; i < kept && copied < len(pc); i++ {
		pc[copied] = raw[i]
		copied++
	}
	return copied
}

func CallersFrames(callers []uintptr) *Frames {
	return &Frames{pcs: callers}
}

//go:noinline
func Caller(skip int) (pc uintptr, file string, line int, ok bool) {
	var pcs [1]uintptr
	if Callers(skip+2, pcs[:]) < 1 || pcs[0] == 0 {
		return 0, "", 0, false
	}
	fr, _ := CallersFrames(pcs[:1]).Next()
	return fr.PC, fr.File, fr.Line, true
}

func appendStackStr(buf []byte, pos *int, s string) {
	p := *pos
	for i := 0; i < len(s) && p < len(buf); i++ {
		buf[p] = s[i]
		p++
	}
	*pos = p
}

func appendStackUint(buf []byte, pos *int, v uint64) {
	var tmp [24]byte
	i := len(tmp)
	if v == 0 {
		i--
		tmp[i] = '0'
	} else {
		for v > 0 {
			i--
			tmp[i] = byte('0' + v%10)
			v /= 10
		}
	}
	appendStackStr(buf, pos, string(tmp[i:]))
}

func appendStackHex(buf []byte, pos *int, v uint64) {
	const hex = "0123456789abcdef"
	var tmp [20]byte
	i := len(tmp)
	if v == 0 {
		i--
		tmp[i] = '0'
	} else {
		for v > 0 {
			i--
			tmp[i] = hex[v&0xf]
			v >>= 4
		}
	}
	appendStackStr(buf, pos, string(tmp[i:]))
}

func formatFrameToBuf(buf []byte, pos *int, rawPC uintptr) {
	if *pos >= len(buf) || rawPC == 0 {
		return
	}
	callPC := rawPC - 1
	fn := FuncForPC(callPC)
	name := "unknown"
	file := ""
	line := 0
	var entry uintptr
	if fn != nil {
		name = fn.Name()
		entry = fn.Entry()
		if rawPC == entry {
			callPC = rawPC
		}
		file, line = fn.FileLine(callPC)
	}
	appendStackStr(buf, pos, name)
	appendStackStr(buf, pos, "()\n\t")
	if file != "" {
		appendStackStr(buf, pos, file)
		appendStackStr(buf, pos, ":")
		appendStackUint(buf, pos, uint64(line))
	} else {
		appendStackStr(buf, pos, "<unknown>:0")
	}
	if entry != 0 && rawPC >= entry {
		appendStackStr(buf, pos, " +0x")
		appendStackHex(buf, pos, uint64(rawPC-entry))
	}
	appendStackStr(buf, pos, "\n")
}

func formatPCsWithElision(buf []byte, pos *int, pcs []uintptr) {
	n := len(pcs)
	if n <= 100 {
		for i := 0; i < n && *pos < len(buf); i++ {
			formatFrameToBuf(buf, pos, pcs[i])
		}
		return
	}
	for i := 0; i < 50 && *pos < len(buf); i++ {
		formatFrameToBuf(buf, pos, pcs[i])
	}
	appendStackStr(buf, pos, "...")
	appendStackUint(buf, pos, uint64(n-100))
	appendStackStr(buf, pos, " frames elided...\n")
	for i := n - 50; i < n && *pos < len(buf); i++ {
		formatFrameToBuf(buf, pos, pcs[i])
	}
}

func trimGoroutinePCs(pcs []uintptr) []uintptr {
	n := len(pcs)
	var nbuf [128]byte
	for i := 0; i < n; i++ {
		rawPC := pcs[i]
		if rawPC == 0 {
			continue
		}
		var ent uintptr
		nl := rtDladdrName(rawPC-1, &nbuf[0], int64(len(nbuf)), &ent)
		if nl > 0 && isCBottomFrameName(unsafe.String(&nbuf[0], int(nl))) {
			return pcs[:i]
		}
	}
	for n > 0 && pcs[n-1] == 0 {
		n--
	}
	return pcs[:n]
}

func formatCreatorToBuf(buf []byte, pos *int, creatorGID uint64, cpcs [3]uintptr) {
	if creatorGID == 0 || *pos >= len(buf) {
		return
	}
	var cpc uintptr
	for i := 0; i < 3; i++ {
		if cpcs[i] == 0 {
			break
		}
		var nbuf [256]byte
		var ent uintptr
		nl := rtDladdrName(cpcs[i]-1, &nbuf[0], int64(len(nbuf)), &ent)
		if nl > 0 && !isSpawnWrapperName(unsafe.String(&nbuf[0], int(nl))) {
			cpc = cpcs[i]
			break
		}
	}
	if cpc == 0 {
		return
	}
	callPC := cpc - 1
	fn := FuncForPC(callPC)
	name := "unknown"
	file := ""
	line := 0
	var entry uintptr
	if fn != nil {
		name = fn.Name()
		entry = fn.Entry()
		if cpc == entry {
			callPC = cpc
		}
		file, line = fn.FileLine(callPC)
	}
	appendStackStr(buf, pos, "created by ")
	appendStackStr(buf, pos, name)
	appendStackStr(buf, pos, " in goroutine ")
	appendStackUint(buf, pos, creatorGID)
	appendStackStr(buf, pos, "\n\t")
	if file != "" {
		appendStackStr(buf, pos, file)
		appendStackStr(buf, pos, ":")
		appendStackUint(buf, pos, uint64(line))
	} else {
		appendStackStr(buf, pos, "<unknown>:0")
	}
	if entry != 0 && cpc >= entry {
		appendStackStr(buf, pos, " +0x")
		appendStackHex(buf, pos, uint64(cpc-entry))
	}
	appendStackStr(buf, pos, "\n")
}

func formatGoroutineToBuf(buf []byte, pos *int, gid uint64, state string, pcs []uintptr, creatorGID uint64, cpcs [3]uintptr) {
	if *pos >= len(buf) {
		return
	}
	appendStackStr(buf, pos, "goroutine ")
	appendStackUint(buf, pos, gid)
	appendStackStr(buf, pos, " [")
	appendStackStr(buf, pos, state)
	appendStackStr(buf, pos, "]:\n")
	formatPCsWithElision(buf, pos, trimGoroutinePCs(pcs))
	formatCreatorToBuf(buf, pos, creatorGID, cpcs)
}

func hasStrPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

func hasStrSuffix(s, suf string) bool {
	return len(s) >= len(suf) && s[len(s)-len(suf):] == suf
}

func showSystemGoroutines() bool {
	n := rtEnvCount()
	for i := int64(0); i < n; i++ {
		var l int64
		p := rtEnvPtr(i, &l)
		if p == nil || l <= 12 {
			continue
		}
		s := unsafe.String(p, int(l))
		if len(s) >= 12 && s[:12] == "GOTRACEBACK=" {
			v := s[12:]
			return v == "system" || v == "crash"
		}
	}
	return false
}

func hasStrDot(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			return true
		}
	}
	return false
}

func isSystemGoroutine(pcs []uintptr, cpcs [3]uintptr) bool {
	for _, rawPC := range pcs {
		if rawPC == 0 {
			continue
		}
		fn := FuncForPC(rawPC - 1)
		if fn == nil {
			continue
		}
		name := fn.Name()
		if name == "" || name == "unknown" || hasStrPrefix(name, "__llgo2_") || hasStrSuffix(name, "$gentry") || !hasStrDot(name) {
			continue
		}
		if !hasStrPrefix(name, "runtime.") {
			return false
		}
		if hasStrPrefix(name, "runtime.ensureCleanupWorker.func1") ||
			hasStrPrefix(name, "runtime.runTimerManager") {
			return true
		}
	}
	for _, cpc := range cpcs {
		if cpc == 0 {
			continue
		}
		fn := FuncForPC(cpc - 1)
		if fn == nil {
			continue
		}
		name := fn.Name()
		if hasStrPrefix(name, "runtime.ensureCleanupWorker") ||
			hasStrPrefix(name, "runtime.ensureTimerManager") {
			return true
		}
	}
	return false
}

//go:noinline
func Stack(buf []byte, all bool) int {
	if len(buf) == 0 {
		return 0
	}
	if all {
		rawCap := 8192
		var raw []uintptr
		var total int
		for attempt := 0; attempt < 3; attempt++ {
			raw = make([]uintptr, rawCap)
			n := int(rtStackAllCapture(&raw[0], int64(len(raw))))
			if n >= 0 {
				total = n
				break
			}
			rawCap = -n + 1024
		}
		if total > 0 {
			pos := 0
			idx := 0
			first := true
			showSys := showSystemGoroutines()
			for idx+7 <= total && pos < len(buf) {
				gid := uint64(raw[idx+0])
				state := waitReasonName(raw[idx+1])
				cgid := uint64(raw[idx+2])
				cpcs := [3]uintptr{raw[idx+3], raw[idx+4], raw[idx+5]}
				npc := int(raw[idx+6])
				idx += 7
				if npc < 0 || idx+npc > total {
					break
				}
				gpcs := raw[idx : idx+npc]
				idx += npc
				if !first && !showSys && isSystemGoroutine(gpcs, cpcs) {
					continue
				}
				if !first {
					appendStackStr(buf, &pos, "\n")
				}
				first = false
				formatGoroutineToBuf(buf, &pos, gid, state, gpcs, cgid, cpcs)
			}
			return pos
		}
	}
	// Capture full live stack (growing dynamically if > 256 frames).
	capN := 256
	var pcs []uintptr
	for {
		pcs = make([]uintptr, capN)
		n := Callers(2, pcs)
		if n < capN || capN >= 16384 {
			pcs = pcs[:n]
			break
		}
		capN *= 2
	}
	var gid, cgid uint64
	var cpcs [3]uintptr
	rtCurGoroutineInfo(&gid, &cgid, &cpcs[0])
	if gid == 0 {
		gid = 1
	}
	pos := 0
	formatGoroutineToBuf(buf, &pos, gid, "running", pcs, cgid, cpcs)
	return pos
}
