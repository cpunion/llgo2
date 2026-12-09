"""LLGo2 unified GDB & LLDB pretty-printer and runtime inspection plugin.

Formats LLGo2 Go runtime values in both GNU GDB (>= 12) and LLDB (>= 18 / Apple LLDB):
  - Go strings (`string`, `llgo2_string`, `llgo2_wasm_str`)
  - Go slices (`[]T`, `llgo2_slice`, `llgo2_wasm_slice`) with synthetic element indexing
  - Go interfaces (`any`, `interface {}`, `llgo2_iface`) with 48-byte `llgo2_rtype_meta` RTTI lookup
  - Go maps (Go 1.24-1.27 SwissMap `internal/runtime/maps.Map` and freestanding `llgo2_wasm_map`)
  - Active stackless goroutines (`llgo2-goroutines` command traversing `g_main_coro`,
    `g_coro_chunks`, and freestanding `g_all_coros`)
"""

import struct

LLGO2_RTYPE_MAGIC = 0x4C4C474F32525459
MAX_PREVIEW_BYTES = 160
MAX_SLICE_CHILDREN = 64
MAX_MAP_CHILDREN = 64
LLGO2_CORO_CHUNK_CAP = 256

WAIT_REASON_NAMES = {
    0: "running",
    1: "chan receive",
    2: "chan send",
    3: "select",
    4: "semacquire",
    5: "sleep",
    6: "runnable",
    7: "IO wait",
}


def format_wait_reason(code):
    """Map LLGO2_WAIT_* enum value to a human-readable goroutine status."""
    return WAIT_REASON_NAMES.get(int(code), f"waiting({code})")


def format_go_string_bytes(raw_bytes, total_len):
    """Format raw UTF-8 bytes of a Go string as a quoted Go string literal."""
    if total_len < 0:
        return f"<invalid string len={total_len}>"
    truncated = len(raw_bytes) < total_len
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        text = repr(raw_bytes)
    escaped = (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    if truncated:
        return f'"{escaped}"... (len={total_len})'
    return f'"{escaped}"'


def swissmap_occupied_slots(ctrl_word):
    """Return occupied slot indices (0..7) from a Go SwissMap 64-bit control word.

    In SwissMap, each byte of the 8-byte ctrl word has MSB=0 for occupied slots
    (H2 hash 0x00..0x7f) and MSB=1 for empty (0x80) or deleted (0xfe).
    """
    occupied = []
    for i in range(8):
        b = (ctrl_word >> (i * 8)) & 0xFF
        if (b & 0x80) == 0:
            occupied.append(i)
    return occupied


def classify_struct_fields(field_names):
    """Identify LLGo2 ABI runtime struct shapes from DWARF field names."""
    names = tuple(field_names)
    if names == ("data", "len") or names == ("str", "len"):
        return "string"
    if names == ("data", "len", "cap") or names == ("array", "len", "cap"):
        return "slice"
    if names in (("vtable", "data"), ("tab", "data"), ("_type", "data")):
        return "iface"
    if "used" in names and "dirPtr" in names and "dirLen" in names:
        return "swissmap"
    if "used" in names and "cap" in names and "keys" in names and "vals" in names and "states" in names:
        return "wasm_map"
    return ""


# ---------------------------------------------------------------------------
# GNU GDB Adapter
# ---------------------------------------------------------------------------

try:
    import gdb  # type: ignore
except ImportError:
    gdb = None


if gdb is not None:
    class _GDBStringPrinter:
        def __init__(self, val):
            self.val = val

        def to_string(self):
            try:
                length = int(self.val["len"])
                if length == 0:
                    return '""'
                if length < 0 or length > (1 << 30):
                    return f"<invalid string len={length}>"
                ptr_field = "data" if "data" in [f.name for f in self.val.type.fields()] else "str"
                addr = int(self.val[ptr_field])
                if addr == 0:
                    return '""'
                n = min(length, MAX_PREVIEW_BYTES)
                mem = gdb.selected_inferior().read_memory(addr, n).tobytes()
                return format_go_string_bytes(mem, length)
            except Exception as exc:
                return f"<string error: {exc}>"

        def display_hint(self):
            return "string"

    class _GDBSlicePrinter:
        def __init__(self, val):
            self.val = val

        def to_string(self):
            try:
                length = int(self.val["len"])
                cap = int(self.val["cap"])
                ptr_field = "data" if "data" in [f.name for f in self.val.type.fields()] else "array"
                addr = int(self.val[ptr_field])
                if addr == 0 and length == 0 and cap == 0:
                    return "[] (nil)"
                return f"[] (len={length}, cap={cap})"
            except Exception as exc:
                return f"<slice error: {exc}>"

        def children(self):
            try:
                length = int(self.val["len"])
                ptr_field = "data" if "data" in [f.name for f in self.val.type.fields()] else "array"
                ptr = self.val[ptr_field]
                if int(ptr) == 0 or length <= 0:
                    return
                limit = min(length, MAX_SLICE_CHILDREN)
                for idx in range(limit):
                    yield f"[{idx}]", (ptr + idx).dereference()
            except Exception:
                return

        def display_hint(self):
            return "array"

    class _GDBIfacePrinter:
        def __init__(self, val):
            self.val = val

        def to_string(self):
            try:
                fields = [f.name for f in self.val.type.fields()]
                tfield = "vtable" if "vtable" in fields else ("tab" if "tab" in fields else "_type")
                tptr = int(self.val[tfield])
                dptr = int(self.val["data"])
                if tptr == 0 and dptr == 0:
                    return "<nil>"
                tname = _gdb_resolve_rtype_name(tptr)
                if tname:
                    return f"({tname}) 0x{dptr:x}"
                return f"interface{{tab=0x{tptr:x}, data=0x{dptr:x}}}"
            except Exception as exc:
                return f"<iface error: {exc}>"

    class _GDBSwissMapPrinter:
        def __init__(self, val):
            self.val = val

        def to_string(self):
            try:
                used = int(self.val["used"])
                dir_len = int(self.val["dirLen"])
                dir_ptr = int(self.val["dirPtr"])
                if dir_ptr == 0 and used == 0:
                    return "map[] (empty)"
                tables = max(1, dir_len)
                return f"map (len={used}, tables={tables})"
            except Exception as exc:
                return f"<map error: {exc}>"

        def children(self):
            try:
                yield "len", self.val["used"]
                dir_ptr = int(self.val["dirPtr"])
                dir_len = int(self.val["dirLen"])
                if dir_ptr == 0:
                    return
                inf = gdb.selected_inferior()
                if dir_len <= 0:
                    # Single-group fast path: first 8 bytes at dirPtr are SwissMap ctrl word.
                    ctrl = struct.unpack("<Q", inf.read_memory(dir_ptr, 8).tobytes())[0]
                    slots = swissmap_occupied_slots(ctrl)
                    yield "occupied_slots", len(slots)
                else:
                    yield "dir_len", dir_len
            except Exception:
                return

    class _GDBWasmMapPrinter:
        def __init__(self, val):
            self.val = val

        def to_string(self):
            try:
                used = int(self.val["used"])
                cap = int(self.val["cap"])
                return f"map (len={used}, cap={cap})"
            except Exception as exc:
                return f"<wasm_map error: {exc}>"

        def children(self):
            try:
                cap = int(self.val["cap"])
                states_ptr = int(self.val["states"])
                keys_ptr = int(self.val["keys"])
                vals_ptr = int(self.val["vals"])
                ks = int(self.val["key_size"])
                vs = int(self.val["val_size"])
                if cap <= 0 or states_ptr == 0:
                    return
                inf = gdb.selected_inferior()
                states = inf.read_memory(states_ptr, min(cap, 4096)).tobytes()
                emitted = 0
                for idx, st in enumerate(states):
                    if st == 1:
                        kaddr = keys_ptr + idx * ks
                        vaddr = vals_ptr + idx * vs
                        yield f"[{emitted}]", f"key@0x{kaddr:x} -> val@0x{vaddr:x}"
                        emitted += 1
                        if emitted >= MAX_MAP_CHILDREN:
                            break
            except Exception:
                return

    def _gdb_resolve_rtype_name(rtype_addr):
        """Read llgo2_rtype_meta (48 bytes preceding llgo2_rtype) when magic matches."""
        if rtype_addr < 48:
            return ""
        try:
            inf = gdb.selected_inferior()
            meta_addr = rtype_addr - 48
            raw = inf.read_memory(meta_addr, 48).tobytes()
            magic, _hash, name_ptr, name_len, _methods, _nmethods = struct.unpack("<QqQqQq", raw)
            if magic != LLGO2_RTYPE_MAGIC:
                return ""
            if name_len < 0:
                rel_off = struct.unpack("<i", raw[16:20])[0]
                str_addr = meta_addr + rel_off
                slen = -name_len
            else:
                str_addr = name_ptr
                slen = name_len
            if str_addr == 0 or slen <= 0 or slen > 512:
                return ""
            return inf.read_memory(str_addr, slen).tobytes().decode("utf-8", errors="replace")
        except Exception:
            return ""

    def _gdb_symbol_name(addr):
        if addr == 0:
            return "<nil>"
        try:
            info = gdb.execute(f"info symbol 0x{addr:x}", to_string=True).strip()
            if info and not info.startswith("No symbol"):
                return info.split(" in section ")[0]
        except Exception:
            pass
        return f"0x{addr:x}"

    def _gdb_lookup_printer(val):
        t = val.type.strip_typedefs()
        if t.code != gdb.TYPE_CODE_STRUCT:
            return None
        tname = (t.name or t.tag or "").strip()
        if tname in ("string", "llgo2_string", "llgo2_wasm_str"):
            return _GDBStringPrinter(val)
        if tname in ("llgo2_slice", "llgo2_wasm_slice") or tname.startswith("[]"):
            return _GDBSlicePrinter(val)
        if tname in ("llgo2_iface", "llgo2_wasm_iface", "interface {}", "any"):
            return _GDBIfacePrinter(val)
        if tname in ("llgo2_wasm_map",):
            return _GDBWasmMapPrinter(val)
        if tname.endswith("maps.Map") or tname == "Map":
            return _GDBSwissMapPrinter(val)
        kind = classify_struct_fields([f.name for f in t.fields() if f.name])
        if kind == "string":
            return _GDBStringPrinter(val)
        if kind == "slice":
            return _GDBSlicePrinter(val)
        if kind == "iface":
            return _GDBIfacePrinter(val)
        if kind == "swissmap":
            return _GDBSwissMapPrinter(val)
        if kind == "wasm_map":
            return _GDBWasmMapPrinter(val)
        return None

    class _GDBLLGo2InfoCmd(gdb.Command):
        """Inspect LLGo2 runtime plugin status (usage: llgo2-info)."""

        def __init__(self):
            super().__init__("llgo2-info", gdb.COMMAND_DATA)

        def invoke(self, _arg, _from_tty):
            gdb.write("LLGo2 GDB plugin active (string/slice/iface/map pretty-printers + llgo2-goroutines)\n")

    class _GDBLLGo2GoroutinesCmd(gdb.Command):
        """List active LLGo2 stackless goroutines (usage: llgo2-goroutines)."""

        def __init__(self):
            super().__init__("llgo2-goroutines", gdb.COMMAND_STACK)

        def invoke(self, _arg, _from_tty):
            count = 0
            try:
                main_g = gdb.parse_and_eval("g_main_coro")
                if int(main_g["done"]) == 0:
                    gid = int(main_g["gid"])
                    reason = format_wait_reason(int(main_g["wait_reason"]))
                    entry = _gdb_symbol_name(int(main_g["entry_fn"]))
                    gdb.write(f"goroutine {gid} [{reason}]: main ({entry})\n")
                    count += 1
            except Exception:
                pass
            try:
                ch = gdb.parse_and_eval("g_coro_chunks")
                while int(ch) != 0:
                    slots = ch.dereference()["slots"]
                    for i in range(LLGO2_CORO_CHUNK_CAP):
                        c = slots[i]
                        if int(c["done"]) == 0 and int(c["gid"]) != 0:
                            gid = int(c["gid"])
                            creator = int(c["creator_gid"])
                            reason = format_wait_reason(int(c["wait_reason"]))
                            entry = _gdb_symbol_name(int(c["entry_fn"]))
                            gdb.write(f"goroutine {gid} [{reason}]: {entry} (created by g{creator})\n")
                            count += 1
                    ch = ch.dereference()["next"]
            except Exception:
                pass
            if count == 0:
                try:
                    c = gdb.parse_and_eval("g_all_coros")
                    idx = 1
                    while int(c) != 0:
                        cv = c.dereference()
                        if int(cv["done"]) == 0:
                            entry = _gdb_symbol_name(int(cv["entry_fn"]))
                            gdb.write(f"goroutine {idx} [active]: {entry}\n")
                            count += 1
                        idx += 1
                        c = cv["all_next"]
                except Exception:
                    pass
            gdb.write(f"total active goroutines: {count}\n")

    def _register_gdb():
        gdb.pretty_printers.append(_gdb_lookup_printer)
        _GDBLLGo2InfoCmd()
        _GDBLLGo2GoroutinesCmd()

    _register_gdb()


# ---------------------------------------------------------------------------
# LLDB Adapter
# ---------------------------------------------------------------------------

try:
    import lldb  # type: ignore
except ImportError:
    lldb = None


if lldb is not None:
    def _lldb_read_rtype_name(process, rtype_addr):
        if not process or rtype_addr < 48:
            return ""
        try:
            err = lldb.SBError()
            meta_addr = rtype_addr - 48
            raw = process.ReadMemory(meta_addr, 48, err)
            if not err.Success() or len(raw) < 48:
                return ""
            magic, _hash, name_ptr, name_len, _methods, _nmethods = struct.unpack("<QqQqQq", raw)
            if magic != LLGO2_RTYPE_MAGIC:
                return ""
            if name_len < 0:
                rel_off = struct.unpack("<i", raw[16:20])[0]
                str_addr = meta_addr + rel_off
                slen = -name_len
            else:
                str_addr = name_ptr
                slen = name_len
            if str_addr == 0 or slen <= 0 or slen > 512:
                return ""
            sraw = process.ReadMemory(str_addr, slen, err)
            if not err.Success():
                return ""
            return sraw.decode("utf-8", errors="replace")
        except Exception:
            return ""

    def _lldb_symbol_name(target, addr):
        if not target or addr == 0:
            return "<nil>"
        try:
            sb_addr = target.ResolveLoadAddress(addr)
            sym = sb_addr.GetSymbol()
            if sym and sym.IsValid() and sym.GetName():
                return sym.GetName()
        except Exception:
            pass
        return f"0x{addr:x}"

    def llgo2_string_summary(valobj, _internal_dict):
        try:
            v = valobj.GetNonSyntheticValue()
            len_child = v.GetChildMemberWithName("len")
            ptr_child = v.GetChildMemberWithName("data")
            if not ptr_child.IsValid():
                ptr_child = v.GetChildMemberWithName("str")
            if not len_child.IsValid() or not ptr_child.IsValid():
                return ""
            length = len_child.GetValueAsSigned(0)
            if length == 0:
                return '""'
            if length < 0 or length > (1 << 30):
                return f"<invalid string len={length}>"
            addr = ptr_child.GetValueAsUnsigned(0)
            if addr == 0:
                return '""'
            proc = v.GetProcess()
            if not proc or not proc.IsValid():
                return f"<string len={length}>"
            err = lldb.SBError()
            raw = proc.ReadMemory(addr, min(length, MAX_PREVIEW_BYTES), err)
            if not err.Success():
                return f"<string len={length} unreadable>"
            return format_go_string_bytes(raw, length)
        except Exception as exc:
            return f"<string error: {exc}>"

    def llgo2_slice_summary(valobj, _internal_dict):
        try:
            v = valobj.GetNonSyntheticValue()
            length = v.GetChildMemberWithName("len").GetValueAsSigned(0)
            cap = v.GetChildMemberWithName("cap").GetValueAsSigned(0)
            ptr = v.GetChildMemberWithName("data")
            if not ptr.IsValid():
                ptr = v.GetChildMemberWithName("array")
            addr = ptr.GetValueAsUnsigned(0) if ptr.IsValid() else 0
            if addr == 0 and length == 0 and cap == 0:
                return "[] (nil)"
            return f"[] (len={length}, cap={cap})"
        except Exception as exc:
            return f"<slice error: {exc}>"

    def llgo2_iface_summary(valobj, _internal_dict):
        try:
            v = valobj.GetNonSyntheticValue()
            tchild = v.GetChildMemberWithName("vtable")
            if not tchild.IsValid():
                tchild = v.GetChildMemberWithName("tab")
            if not tchild.IsValid():
                tchild = v.GetChildMemberWithName("_type")
            dchild = v.GetChildMemberWithName("data")
            tptr = tchild.GetValueAsUnsigned(0) if tchild.IsValid() else 0
            dptr = dchild.GetValueAsUnsigned(0) if dchild.IsValid() else 0
            if tptr == 0 and dptr == 0:
                return "<nil>"
            tname = _lldb_read_rtype_name(v.GetProcess(), tptr)
            if tname:
                return f"({tname}) 0x{dptr:x}"
            return f"interface{{tab=0x{tptr:x}, data=0x{dptr:x}}}"
        except Exception as exc:
            return f"<iface error: {exc}>"

    def llgo2_map_summary(valobj, _internal_dict):
        try:
            v = valobj.GetNonSyntheticValue()
            used_child = v.GetChildMemberWithName("used")
            if not used_child.IsValid():
                return ""
            used = used_child.GetValueAsUnsigned(0)
            dir_len = v.GetChildMemberWithName("dirLen")
            if dir_len.IsValid():
                dl = dir_len.GetValueAsSigned(0)
                return f"map (len={used}, tables={max(1, dl)})"
            cap_child = v.GetChildMemberWithName("cap")
            if cap_child.IsValid():
                cap = cap_child.GetValueAsUnsigned(0)
                return f"map (len={used}, cap={cap})"
            return f"map (len={used})"
        except Exception as exc:
            return f"<map error: {exc}>"

    def llgo2_goroutines_cmd(debugger, _command, result, _internal_dict):
        """LLDB command `llgo2-goroutines` listing active stackless goroutines."""
        target = debugger.GetSelectedTarget()
        if not target or not target.IsValid():
            result.PutCString("no active target")
            return
        count = 0
        main_g = target.FindFirstGlobalVariable("g_main_coro")
        if main_g and main_g.IsValid():
            if main_g.GetChildMemberWithName("done").GetValueAsUnsigned(1) == 0:
                gid = main_g.GetChildMemberWithName("gid").GetValueAsUnsigned(1)
                reason = format_wait_reason(main_g.GetChildMemberWithName("wait_reason").GetValueAsUnsigned(0))
                entry = _lldb_symbol_name(target, main_g.GetChildMemberWithName("entry_fn").GetValueAsUnsigned(0))
                result.PutCString(f"goroutine {gid} [{reason}]: main ({entry})")
                count += 1
        chunks = target.FindFirstGlobalVariable("g_coro_chunks")
        if chunks and chunks.IsValid():
            ch = chunks
            while ch and ch.IsValid() and ch.GetValueAsUnsigned(0) != 0:
                d = ch.Dereference()
                slots = d.GetChildMemberWithName("slots")
                for i in range(LLGO2_CORO_CHUNK_CAP):
                    c = slots.GetChildAtIndex(i)
                    if not c or not c.IsValid():
                        break
                    if c.GetChildMemberWithName("done").GetValueAsUnsigned(1) == 0:
                        gid = c.GetChildMemberWithName("gid").GetValueAsUnsigned(0)
                        if gid != 0:
                            creator = c.GetChildMemberWithName("creator_gid").GetValueAsUnsigned(0)
                            reason = format_wait_reason(c.GetChildMemberWithName("wait_reason").GetValueAsUnsigned(0))
                            entry = _lldb_symbol_name(target, c.GetChildMemberWithName("entry_fn").GetValueAsUnsigned(0))
                            result.PutCString(f"goroutine {gid} [{reason}]: {entry} (created by g{creator})")
                            count += 1
                ch = d.GetChildMemberWithName("next")
        result.PutCString(f"total active goroutines: {count}")

    def configure_target(debugger):
        """Apply LLGo2 target/type-summary configuration to an LLDB debugger instance."""
        if debugger is None:
            return
        cat = debugger.GetCategory("llgo2")
        if not cat.IsValid():
            cat = debugger.CreateCategory("llgo2")
        cat.SetEnabled(True)

        str_sum = lldb.SBTypeSummary.CreateWithFunctionName(f"{__name__}.llgo2_string_summary")
        slice_sum = lldb.SBTypeSummary.CreateWithFunctionName(f"{__name__}.llgo2_slice_summary")
        iface_sum = lldb.SBTypeSummary.CreateWithFunctionName(f"{__name__}.llgo2_iface_summary")
        map_sum = lldb.SBTypeSummary.CreateWithFunctionName(f"{__name__}.llgo2_map_summary")

        for name in ("string", "llgo2_string", "llgo2_wasm_str"):
            cat.AddTypeSummary(lldb.SBTypeNameSpecifier(name, False), str_sum)
        for name in ("llgo2_slice", "llgo2_wasm_slice"):
            cat.AddTypeSummary(lldb.SBTypeNameSpecifier(name, False), slice_sum)
        cat.AddTypeSummary(lldb.SBTypeNameSpecifier(r"^\[\].*", True), slice_sum)
        for name in ("llgo2_iface", "llgo2_wasm_iface", "interface {}", "any"):
            cat.AddTypeSummary(lldb.SBTypeNameSpecifier(name, False), iface_sum)
        for name in ("llgo2_wasm_map", "internal/runtime/maps.Map"):
            cat.AddTypeSummary(lldb.SBTypeNameSpecifier(name, False), map_sum)
        cat.AddTypeSummary(lldb.SBTypeNameSpecifier(r"^map\[.*", True), map_sum)

        debugger.HandleCommand(
            f"command script add -f {__name__}.llgo2_goroutines_cmd llgo2-goroutines"
        )

    def __lldb_init_module(debugger, _internal_dict):
        configure_target(debugger)
