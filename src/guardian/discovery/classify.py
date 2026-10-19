"""Cheap relevance classification: is this a driver, another PE, a container,
package metadata, or something we skip (and why)?

Kernel drivers are identified by *content*, not extension: native subsystem
plus imports from kernel-mode modules. Native-subsystem user-mode programs
(smss.exe, autochk.exe) import ntdll.dll only and are not drivers.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..identification import FileKind, Identification

KERNEL_MODULES = {
    "ntoskrnl.exe", "ntkrnlpa.exe", "ntkrnlmp.exe", "ntkrpamp.exe", "hal.dll",
    "ndis.sys", "wdfldr.sys", "fltmgr.sys", "ks.sys", "portcls.sys", "storport.sys",
    "scsiport.sys", "videoprt.sys", "wmilib.sys", "tdi.sys", "netio.sys", "fwpkclnt.sys",
    "usbd.sys", "hidclass.sys", "hidparse.sys", "ataport.sys", "classpnp.sys",
    "cng.sys", "ksecdd.sys", "clfs.sys", "msrpc.sys", "wpprecorder.sys", "pshed.dll",
    "bootvid.dll", "kdcom.dll", "ci.dll", "win32k.sys", "dxgkrnl.sys", "dxgmms2.sys",
    "volmgr.sys", "partmgr.sys", "acpi.sys", "pci.sys", "usbport.sys", "wdmsec.sys",
    "ext-ms-win-ntos-ksecurity-l1-1-0.dll", "hidport.sys", "watchdog.sys", "tbs.sys",
}


@dataclass
class Relevance:
    label: str        # driver | efi_driver | pe | container | package_metadata | skipped
    reason: str
    priority: int     # lower = analyse sooner
    imports: tuple = ()


def _import_dlls(path: Path) -> tuple[str, ...]:
    try:
        import pefile
        pe = pefile.PE(str(path), fast_load=True)
        try:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ])
            names = []
            for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
                for entry in getattr(pe, attr, []) or []:
                    if entry.dll:
                        names.append(entry.dll.decode("latin-1", "replace").lower())
            return tuple(names)
        finally:
            pe.close()
    except Exception:
        return ()


def classify(path: Path, ident: Identification, from_carve: bool = False) -> Relevance:
    k = ident.kind
    if k == FileKind.PE and ident.pe is not None:
        pe = ident.pe
        if pe.subsystem in (11, 12):
            return Relevance("efi_driver", f"EFI driver (subsystem {pe.subsystem}, {pe.machine})", 1)
        if pe.subsystem == 1:
            dlls = _import_dlls(path)
            kernel = sorted(d for d in set(dlls)
                            if d in KERNEL_MODULES or d.endswith((".sys", ".exe")) and d != "ntdll.dll")
            # Native user-mode programs (smss.exe, autochk.exe) link ntdll.dll
            # and nothing kernel-side. Everything else native is a driver, even
            # if it only imports a module missing from KERNEL_MODULES.
            user_native = "ntdll.dll" in dlls and not kernel
            if not user_native:
                shown = kernel or [d for d in dlls if d != "ntdll.dll"]
                why = (f"native-subsystem PE ({pe.machine}) importing {', '.join(shown[:3])}"
                       if shown else f"native-subsystem PE ({pe.machine}) with no imports")
                if from_carve:
                    why += "; recovered by carving"
                if ident.extension_mismatch or not ident.extension:
                    why += "; extension does not indicate a driver"
                return Relevance("driver", why, 0, dlls)
            return Relevance("pe", f"native user-mode program (imports {', '.join(dlls[:3])}); not a driver", 3, dlls)
        role = "DLL" if pe.is_dll else "executable"
        return Relevance("pe", f"user-mode {role} ({pe.machine}); inventoried, not deep-analyzed", 3)
    if k == FileKind.PE_INVALID:
        return Relevance("skipped", ident.description, 9)
    if ident.is_container:
        return Relevance("container", f"{ident.description}; extracted recursively", 2)
    if k in (FileKind.INF, FileKind.CAT):
        return Relevance("package_metadata", f"{ident.description}; driver package metadata", 5)
    if k == FileKind.EMPTY:
        return Relevance("skipped", "empty file", 9)
    return Relevance("skipped", f"{ident.description}; not a PE or supported container", 9)