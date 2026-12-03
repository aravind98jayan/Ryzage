"""
PE Header & Structure Analyzer

Inspects Windows PE (.exe/.dll) files for structural red flags associated with
malicious or packed binaries.

Design notes
------------
* Every suspicious API carries a *family* and a *weight*. scoring.py groups
  evidence by family so the same behaviour seen via imports, strings and YARA
  is corroboration, not triple-counted.
* Many Win32 APIs exist as ANSI (A) and wide (W) variants. Modern binaries use
  the W forms, so both are matched.
* "Signature present" only means a certificate table exists. It does NOT mean
  the signature is valid or trusted (verify with sigcheck / osslsigncode).
"""

import os
import re

try:
    import pefile
except ImportError:  # handled at runtime so the rest of the tool still works
    pefile = None

from .entropy import analyze_pe_section_entropy

MAX_PARSE_BYTES = 256 * 1024 * 1024


def load_pe(path, module=None):
    """Parse a PE from bytes, never from a memory-mapped file.

    pefile's file mapping crashed the whole app with a native access violation (inside mmap close during garbage
    collection) on Windows. Reading the bytes avoids the mapping altogether."""
    if os.path.getsize(path) > MAX_PARSE_BYTES:
        raise ValueError("file is too large to parse as a PE ({} MB limit)".format(MAX_PARSE_BYTES // (1024 * 1024)))
    with open(path, "rb") as fh:
        data = fh.read()
    return (module or pefile).PE(data=data, fast_load=True)

# (api names, family, weight, reason). Names ending in "*" expand to A and W.
_API_SPECS = [
    # --- process injection / hollowing
    (("VirtualAllocEx",), "injection", 3, "Allocates memory in another process"),
    (("WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"), "injection", 3,
     "Writes to another process's memory"),
    (("CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread"), "injection", 3,
     "Starts a thread in another process"),
    (("QueueUserAPC", "NtQueueApcThread"), "injection", 2, "APC-based code injection"),
    (("SetThreadContext", "NtSetContextThread"), "injection", 2,
     "Thread hijacking / process hollowing"),
    (("NtMapViewOfSection",), "injection", 2, "Section mapping (injection technique)"),
    (("NtAllocateVirtualMemory", "ZwAllocateVirtualMemory"), "injection", 2,
     "Direct native memory allocation"),
    (("NtUnmapViewOfSection", "ZwUnmapViewOfSection"), "injection", 3, "Process hollowing"),
    (("VirtualProtect", "VirtualProtectEx"), "injection", 1,
     "Changes memory permissions (often before shellcode execution)"),
    # --- input capture
    (("SetWindowsHookEx*",), "keylogging", 2, "Global hook (keylogging / input capture)"),
    (("GetAsyncKeyState",), "keylogging", 2, "Keystroke capture"),
    (("GetKeyboardState", "RegisterRawInputDevices"), "keylogging", 1, "Keyboard input capture"),
    # --- anti-analysis (IsDebuggerPresent alone is in most MSVC CRTs, so low weight)
    (("IsDebuggerPresent",), "anti_analysis", 1, "Anti-debugging check"),
    (("CheckRemoteDebuggerPresent",), "anti_analysis", 2, "Anti-debugging check"),
    (("NtQueryInformationProcess",), "anti_analysis", 1, "Debugger/process inspection"),
    (("NtSetInformationThread",), "anti_analysis", 2, "Hides thread from debugger"),
    # --- download / network
    (("URLDownloadToFile*", "URLDownloadToCacheFile*"), "download", 4, "Downloads a file from the network"),
    (("InternetOpen*", "InternetOpenUrl*", "InternetConnect*", "HttpSendRequest*",
      "InternetReadFile", "WinHttpOpen", "WinHttpConnect"), "network_api", 1, "Network communication"),
    # --- execution / recon
    (("WinExec",), "execution", 2, "Command execution"),
    (("ShellExecute*", "ShellExecuteEx*"), "execution", 1, "Launches programs / shell commands"),
    (("CreateToolhelp32Snapshot",), "recon", 1, "Process enumeration (finding AV/targets)"),
]


def _expand(name):
    return (name[:-1] + "A", name[:-1] + "W") if name.endswith("*") else (name,)


SUSPICIOUS_IMPORTS = {}
for _names, _family, _weight, _reason in _API_SPECS:
    for _n in _names:
        for _variant in _expand(_n):
            SUSPICIOUS_IMPORTS[_variant] = {"family": _family, "weight": _weight, "reason": _reason}

# Section-name patterns of common packers/protectors. Names are compared
# lower-cased with the leading dot removed (UPX sections are "UPX0", not ".upx0").
PACKER_SECTION_PATTERNS = [
    (re.compile(r"^upx[0-9!]*$"), "UPX"),
    (re.compile(r"^(aspack|adata)$"), "ASPack"),
    (re.compile(r"^petite$"), "Petite"),
    (re.compile(r"^themida$"), "Themida"),
    (re.compile(r"^vmp[0-9]+$"), "VMProtect"),
    (re.compile(r"^mpress[0-9]+$"), "MPRESS"),
    (re.compile(r"^nsp[0-9]+$"), "NsPack"),
    (re.compile(r"^pec[0-9a-z]*$"), "PECompact"),
    (re.compile(r"^enigma[0-9]+$"), "Enigma Protector"),
    (re.compile(r"^(fsg!?|mew[0-9]*)$"), "FSG/MEW"),
]


def _identify_packer(section_name):
    normalized = section_name.lstrip(".").lower()
    for pattern, packer in PACKER_SECTION_PATTERNS:
        if pattern.match(normalized):
            return packer
    return None


def analyze_pe(filepath):
    """Returns a dict of findings, or an error dict if not a valid PE."""
    result = {
        "valid_pe": False,
        "is_dll": False,
        "signature_present": False,
        "is_signed": False,  # alias of signature_present (kept for compatibility)
        "suspicious_imports": [],
        "import_count": 0,
        "ordinal_import_count": 0,
        "suspicious_sections": [],
        "packers": [],
        "sections": [],
        "num_sections": 0,
        "compile_timestamp": None,
        "errors": [],
        "warnings": [],
    }

    if not os.path.exists(filepath):
        result["errors"].append("File not found")
        return result
    if pefile is None:
        result["errors"].append("pefile is not installed (pip install pefile)")
        return result

    try:
        pe = load_pe(filepath, pefile)
    except pefile.PEFormatError as exc:
        result["errors"].append("Not a valid PE file: {}".format(exc))
        return result
    except Exception as exc:
        result["errors"].append("Could not parse PE: {}".format(exc))
        return result

    try:
        try:
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            ])
        except Exception as exc:
            result["warnings"].append("Import directory parsing issue: {}".format(exc))
        result["valid_pe"] = True

        try:
            result["is_dll"] = bool(pe.is_dll())
        except Exception:
            pass

        # Signature table presence (NOT validity).
        try:
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            ]
            present = sec_dir.VirtualAddress != 0 and sec_dir.Size != 0
            result["signature_present"] = present
            result["is_signed"] = present
        except Exception:
            pass

        try:
            result["compile_timestamp"] = pe.FILE_HEADER.TimeDateStamp
        except Exception:
            pass

        # Sections: names, packer signatures, per-section entropy
        result["num_sections"] = len(pe.sections)
        result["sections"] = analyze_pe_section_entropy(pe)
        seen_packers = []
        for section in pe.sections:
            raw_name = section.Name.decode(errors="ignore").strip("\x00")
            packer = _identify_packer(raw_name)
            if packer:
                result["suspicious_sections"].append("{} ({})".format(raw_name.lower(), packer))
                if packer not in seen_packers:
                    seen_packers.append(packer)
            if not raw_name or not re.fullmatch(r"[\x21-\x7e]+", raw_name):
                result["warnings"].append("Section with empty or non-printable name")
        result["packers"] = seen_packers

        # Imports
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                total = ordinals = 0
                found = set()
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode(errors="ignore") if entry.dll else ""
                    for imp in entry.imports:
                        total += 1
                        if not imp.name:
                            ordinals += 1
                            continue
                        fname = imp.name.decode(errors="ignore")
                        spec = SUSPICIOUS_IMPORTS.get(fname)
                        if spec and fname not in found:
                            found.add(fname)
                            result["suspicious_imports"].append({
                                "function": fname,
                                "dll": dll,
                                "reason": spec["reason"],
                                "family": spec["family"],
                                "weight": spec["weight"],
                            })
                result["import_count"] = total
                result["ordinal_import_count"] = ordinals
                if total and ordinals / total > 0.5:
                    result["warnings"].append(
                        "Most imports are by ordinal ({}/{}): can hide API usage".format(ordinals, total)
                    )
            else:
                result["warnings"].append("No import table found (unusual for legitimate PE files)")
        except Exception as exc:
            result["warnings"].append("Import parsing issue: {}".format(exc))

        if result["num_sections"] == 0:
            result["warnings"].append("No sections found - highly unusual")
    finally:
        try:
            pe.close()
        except Exception:
            pass

    return result
