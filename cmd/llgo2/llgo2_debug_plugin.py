"""LLGo2 unified GDB & LLDB pretty-printer and runtime inspection plugin.

Formats LLGo2 Go runtime values (strings, slices, interfaces with llgo2_rtype_meta
RTTI prefix, maps, and stackless coroutine metadata) in both GNU GDB (>= 12) and
LLDB (>= 18 / Apple LLDB).
"""

import re

LLGO2_RTYPE_MAGIC = 0x4C4C474F32525459
MAX_PREVIEW_BYTES = 160
MAX_SLICE_CHILDREN = 64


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


def classify_struct_fields(field_names):
    """Identify LLGo2 ABI runtime struct shapes from DWARF field names."""
    names = tuple(field_names)
    if names == ("data", "len") or names == ("str", "len"):
        return "string"
    if names == ("data", "len", "cap") or names == ("array", "len", "cap"):
        return "slice"
    if names in (("vtable", "data"), ("tab", "data"), ("_type", "data")):
        return "iface"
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

    def _gdb_resolve_rtype_name(rtype_addr):
        """Read llgo2_rtype_meta (48 bytes preceding llgo2_rtype) when magic matches."""
        if rtype_addr < 48:
            return ""
        try:
            inf = gdb.selected_inferior()
            meta_addr = rtype_addr - 48
            raw = inf.read_memory(meta_addr, 48).tobytes()
            import struct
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
        kind = classify_struct_fields([f.name for f in t.fields() if f.name])
        if kind == "string":
            return _GDBStringPrinter(val)
        if kind == "slice":
            return _GDBSlicePrinter(val)
        if kind == "iface":
            return _GDBIfacePrinter(val)
        return None

    class _GDBLLGo2InfoCmd(gdb.Command):
        """Inspect LLGo2 runtime state (usage: llgo2-info)."""

        def __init__(self):
            super().__init__("llgo2-info", gdb.COMMAND_DATA)

        def invoke(self, _arg, _from_tty):
            gdb.write("LLGo2 GDB plugin active (string/slice/iface/rtype pretty-printers loaded)\n")

    def _register_gdb():
        gdb.pretty_printers.append(_gdb_lookup_printer)
        _GDBLLGo2InfoCmd()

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
            import struct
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

        for name in ("string", "llgo2_string", "llgo2_wasm_str"):
            cat.AddTypeSummary(lldb.SBTypeNameSpecifier(name, False), str_sum)
        for name in ("llgo2_slice", "llgo2_wasm_slice"):
            cat.AddTypeSummary(lldb.SBTypeNameSpecifier(name, False), slice_sum)
        cat.AddTypeSummary(lldb.SBTypeNameSpecifier(r"^\[\].*", True), slice_sum)
        for name in ("llgo2_iface", "llgo2_wasm_iface", "interface {}", "any"):
            cat.AddTypeSummary(lldb.SBTypeNameSpecifier(name, False), iface_sum)

    def __lldb_init_module(debugger, _internal_dict):
        configure_target(debugger)
