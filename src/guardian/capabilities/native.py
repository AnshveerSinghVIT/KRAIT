"""Instruction-level analysis of x64 kernel drivers, without Ghidra.

Three things the import table cannot show, and the Ghidra stage recovers only
partly:

* CPU-instruction sinks. MSR access, port I/O and control-register writes are
  compiler intrinsics (``rdmsr``, ``in``, ``out``, ``mov cr0``), so they never
  appear as imports.
* Dispatch handlers. ``DriverObject->MajorFunction[i] = Handler`` compiles to a
  RIP-relative ``lea`` followed by a store at a fixed DRIVER_OBJECT offset, which
  is recoverable from the bytes alone.
* Reachability. A bounded walk of direct calls from those handlers to the
  catalogued sinks, collecting the access-control APIs seen on the way.

Functions come from the PE exception directory (.pdata), so disassembly starts
at real function boundaries instead of sweeping data embedded in code. Output
uses the same path shape as the Ghidra stage so the engine treats both alike.
"""
from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field, asdict
from typing import Optional

NATIVE_VERSION = "3"

# DRIVER_OBJECT.MajorFunction[] starts at +0x70 on x64, eight bytes per entry.
MAJOR_BASE = 0x70
IRP_SLOTS = {
    0: "CREATE", 2: "CLOSE", 3: "READ", 4: "WRITE", 13: "FILE_SYSTEM_CONTROL",
    14: "DEVICE_CONTROL", 15: "INTERNAL_DEVICE_CONTROL",
}
# Slots reachable by an unprivileged caller through a device handle.
USER_SLOTS = frozenset({0, 3, 4, 13, 14, 15})

# Mnemonic -> catalog category for CPU-instruction sinks.
INSN_CATEGORY = {
    "rdmsr": "model_specific_registers", "wrmsr": "model_specific_registers",
    "in": "io_port_access", "out": "io_port_access",
    "insb": "io_port_access", "insw": "io_port_access", "insd": "io_port_access",
    "outsb": "io_port_access", "outsw": "io_port_access", "outsd": "io_port_access",
}

MAX_INSNS = 1_500_000
TIME_BUDGET_S = 45.0
MAX_DEPTH = 10
MAX_SITES = 400

_RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")
_STORE = re.compile(r"^(?:qword ptr )?\[(\w+) \+ (0x[0-9a-f]+|\d+)\], (\w+)$")
_LOAD_DRVEXT = re.compile(r"^(\w+), qword ptr \[\w+ \+ 0x30\]$")
_CR_WRITE = re.compile(r"^(cr[0-9]+), \w+$")
_VOLATILE = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")


@dataclass
class _Func:
    start: int
    end: int
    calls: list = field(default_factory=list)      # (site, ("f", va) | ("i", api))
    taken: list = field(default_factory=list)      # function VAs whose address is taken here
    stores: list = field(default_factory=list)     # (slot, handler_va)
    sinks: list = field(default_factory=list)      # (site, mnemonic, category)


@dataclass
class NativeResult:
    ok: bool = False
    reason: Optional[str] = None
    functions: int = 0
    instructions: int = 0
    truncated: bool = False
    handlers: list = field(default_factory=list)   # {va, slot, name, strong}
    dispatch_resolved: bool = False
    dispatch_kind: str = "none"                    # irp | wdf_or_indirect | none
    registered_slots: list = field(default_factory=list)
    pnp_bound: bool = False                        # registers DriverExtension->AddDevice: a hardware function driver
    asm_sites: list = field(default_factory=list)  # {mnemonic, category, va, function}
    paths: list = field(default_factory=list)
    internal_sinks: list = field(default_factory=list)  # sink sites present anywhere in the image

    def as_dict(self) -> dict:
        return asdict(self)


def _hex(v: int) -> str:
    return f"{v:#x}"


def _fname(va: int) -> str:
    return f"FUN_{va:x}"


def analyze_native(path, catalog_apis: dict, checks: dict, dispatch_apis=()) -> NativeResult:
    """Analyze one driver.

    ``catalog_apis`` maps lower-case API name -> category; ``checks`` maps
    lower-case API name -> protection name.
    """
    import capstone
    import pefile

    res = NativeResult()
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except Exception as e:
        res.reason = f"PE parse failed: {e}"
        return res
    try:
        if pe.FILE_HEADER.Machine != 0x8664:
            res.reason = "not an x64 image"
            return res
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
        ])
        base = pe.OPTIONAL_HEADER.ImageBase
        iat: dict[int, str] = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for imp in entry.imports or []:
                if imp.name and imp.address:
                    iat[imp.address] = imp.name.decode("latin-1", "replace")

        rts = list(getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", []) or [])
        if not rts:
            res.reason = "no exception directory (.pdata); function boundaries unavailable"
            return res
        ranges = sorted({(r.struct.BeginAddress, r.struct.EndAddress) for r in rts})
        starts = {base + s for s, _ in ranges}
        entry_va = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.skipdata = False
        funcs: dict[int, _Func] = {}
        deadline = time.monotonic() + TIME_BUDGET_S
        total = 0
        for s, e in ranges:
            if total > MAX_INSNS or time.monotonic() > deadline:
                res.truncated = True
                break
            try:
                code = pe.get_data(s, e - s)
            except Exception:
                continue
            fn = _Func(base + s, base + e)
            funcs[fn.start] = fn
            regs: dict[str, tuple[int, int]] = {}   # reg -> (function VA, age)
            drvext: dict[str, int] = {}             # regs holding DriverObject->DriverExtension
            n = 0
            for ins in md.disasm(code, base + s):
                n += 1
                m, ops = ins.mnemonic, ins.op_str
                # age out tracked lea values so they cannot leak across unrelated code
                if drvext:
                    drvext = {r: a + 1 for r, a in drvext.items() if a < 16}
                if regs:
                    regs = {r: (v, a + 1) for r, (v, a) in regs.items() if a < 24}
                if m == "call" or m == "jmp":
                    if ops.startswith("0x"):
                        tgt = int(ops, 16)
                        if m == "call" or tgt < fn.start or tgt >= fn.end:
                            fn.calls.append((ins.address, ("f", tgt)))
                    else:
                        mm = _RIP.search(ops)
                        if mm:
                            slot = ins.address + ins.size + (int(mm.group(2), 16) * (1 if mm.group(1) == "+" else -1))
                            name = iat.get(slot)
                            if name:
                                fn.calls.append((ins.address, ("i", name)))
                    if m == "call":
                        for r in _VOLATILE:
                            regs.pop(r, None)
                elif m == "lea":
                    dst, _, src = ops.partition(", ")
                    mm = _RIP.search(src)
                    if mm:
                        tgt = ins.address + ins.size + (int(mm.group(2), 16) * (1 if mm.group(1) == "+" else -1))
                        if tgt in starts:
                            fn.taken.append(tgt)
                            regs[dst] = (tgt, 0)
                        else:
                            regs.pop(dst, None)
                    else:
                        regs.pop(dst, None)
                elif m == "mov":
                    ms = _STORE.match(ops)
                    if ms:
                        base_reg, off, src = ms.group(1), int(ms.group(2), 0), ms.group(3)
                        if off == 8 and src in regs and base_reg in drvext:
                            fn.stores.append((-1, regs[src][0]))      # DriverExtension->AddDevice
                        if src in regs and MAJOR_BASE <= off <= MAJOR_BASE + 8 * 27 \
                                and (off - MAJOR_BASE) % 8 == 0:
                            fn.stores.append(((off - MAJOR_BASE) // 8, regs[src][0]))
                    else:
                        dst, _, src = ops.partition(", ")
                        if _LOAD_DRVEXT.match(ops):
                            drvext[dst] = 0
                        elif dst in drvext:
                            drvext.pop(dst)
                        if src in regs:
                            regs[dst] = (regs[src][0], 0)
                        else:
                            regs.pop(dst, None)
                            cw = _CR_WRITE.match(ops)
                            if cw:
                                fn.sinks.append((ins.address, "mov " + cw.group(1), "control_register_access"))
                elif m in INSN_CATEGORY:
                    fn.sinks.append((ins.address, m, INSN_CATEGORY[m]))
            total += n
        res.functions = len(funcs)
        res.instructions = total

        # --- sinks anywhere in the image -------------------------------------
        for fn in funcs.values():
            for site, mnem, cat in fn.sinks:
                if len(res.asm_sites) < MAX_SITES:
                    res.asm_sites.append({"mnemonic": mnem, "category": cat,
                                          "va": _hex(site), "function": _fname(fn.start)})

        # --- handler recovery ------------------------------------------------
        handlers: dict[int, dict] = {}
        all_slots: set = set()
        add_device = False
        for fn in funcs.values():
            for slot, hva in fn.stores:
                all_slots.add(slot)
                if slot == -1:
                    add_device = True
                    continue
                if hva not in funcs or slot not in USER_SLOTS:
                    continue
                handlers[hva] = {"va": hva, "slot": slot, "name": IRP_SLOTS[slot], "strong": True}
        res.registered_slots = sorted(x for x in all_slots if x >= 0)
        # A hardware function driver registers DriverExtension->AddDevice; tiny
        # software-only drivers may register PnP/power stubs but never AddDevice.
        res.pnp_bound = add_device or 27 in all_slots   # AddDevice, or an IRP_MJ_PNP handler
        strong = {va: h for va, h in handlers.items() if h["strong"]}
        entries: dict[int, dict] = dict(strong)
        if strong:
            res.dispatch_kind = "irp"
        else:
            # WDF/indirect registration: callbacks are stored into a config
            # struct on the stack, not into MajorFunction. Over-approximate with
            # every function whose address is taken in the DriverEntry subtree.
            seen, q = set(), deque([(entry_va, 0)])
            while q:
                va, d = q.popleft()
                f = funcs.get(va)
                if f is None or va in seen or d > 6:
                    continue
                seen.add(va)
                for t in f.taken:
                    entries.setdefault(t, {"va": t, "slot": None, "name": "callback", "strong": False})
                    q.append((t, d + 1))        # callbacks register further callbacks (e.g. EvtDeviceAdd)
                for _, tgt in f.calls:
                    if tgt[0] == "f":
                        q.append((tgt[1], d + 1))
            entries.pop(entry_va, None)
            if entries:
                res.dispatch_kind = "wdf_or_indirect"
        res.dispatch_resolved = bool(entries)
        res.handlers = [{"va": _hex(h["va"]), "slot": h["slot"], "name": h["name"],
                         "strong": h["strong"]} for h in entries.values()][:64]

        # --- reachability ------------------------------------------------------
        cat_for = catalog_apis
        paths: list[dict] = []
        seen_keys: set = set()
        for hva in entries:
            visited: set = set()
            q = deque([(hva, 0, frozenset())])
            while q:
                va, depth, onpath = q.popleft()
                f = funcs.get(va)
                if f is None or va in visited or depth > MAX_DEPTH:
                    continue
                visited.add(va)
                here = set(onpath)
                for _, tgt in f.calls:
                    if tgt[0] == "i":
                        c = checks.get(tgt[1].lower())
                        if c:
                            here.add(c)
                for site, tgt in f.calls:
                    if tgt[0] == "i":
                        cat = cat_for.get(tgt[1].lower())
                        if cat:
                            key = (cat, tgt[1], site)
                            if key not in seen_keys:
                                seen_keys.add(key)
                                paths.append({"category": cat, "api": tgt[1], "function": _fname(f.start),
                                              "call_site": _hex(site), "from_dispatch": True,
                                              "depth": depth, "checks": sorted(here),
                                              "origin": "native", "entry": _hex(hva)})
                for site, mnem, cat in f.sinks:
                    key = (cat, mnem, site)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        paths.append({"category": cat, "api": mnem, "function": _fname(f.start),
                                      "call_site": _hex(site), "from_dispatch": True,
                                      "depth": depth, "checks": sorted(here),
                                      "origin": "native", "entry": _hex(hva)})
                for _, tgt in f.calls:
                    if tgt[0] == "f" and tgt[1] in funcs:
                        q.append((tgt[1], depth + 1, frozenset(here)))
            if len(paths) > 2000:
                break
        res.paths = paths
        res.ok = True
        return res
    except Exception as e:  # never let analysis of one binary break a scan
        res.reason = f"{type(e).__name__}: {e}"
        return res
    finally:
        pe.close()
