"""Additional PE structural indicators commonly used in static triage.

Complements analyzers/pe_analyzer.py. Everything here is a heuristic signal,
not proof: legitimate packers, installers and protectors trip several of these.

Indicators
----------
- rwx_sections          sections that are both writable and executable
- ep_suspicious         entry point outside any section, in a non-executable
                        section, or in a non-code last section (classic packer layout)
- few_imports           almost no imports in a native (non-.NET, non-DLL) binary
- section_size_anomalies executable sections with no/tiny raw data but a large
                        virtual size (unpacking stub reserves space to decompress into)
- overlay_*             large data appended after the last section (certificate
                        table excluded, since signed files legitimately have one)
- timestamp_future      compile timestamp in the future (forged/tampered)
- tls_callbacks         TLS callbacks present (run before the entry point; used
                        for anti-debugging)
- imphash               import hash for clustering/lookup in threat-intel tools
"""

import os
import time

try:
    import pefile
except ImportError:  # handled at runtime
    pefile = None

from .pe_analyzer import load_pe

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

CODE_SECTION_NAMES = {".text", "text", "code", ".code"}
FEW_IMPORTS_THRESHOLD = 10
OVERLAY_MIN_BYTES = 100 * 1024
OVERLAY_MIN_RATIO = 0.30


def _empty_result():
    return {
        "available": False,
        "imphash": None,
        "import_count": 0,
        "is_dotnet": False,
        "is_dll": False,
        "rwx_sections": [],
        "entry_point_section": None,
        "ep_suspicious": False,
        "few_imports": False,
        "section_size_anomalies": [],
        "overlay_size": 0,
        "overlay_suspicious": False,
        "has_certificate_table": False,
        "timestamp_future": False,
        "timestamp_zero": False,
        "tls_callbacks": False,
        "findings": [],
        "errors": [],
    }


def _section_name(section):
    raw = section.Name
    if isinstance(raw, bytes):
        raw = raw.rstrip(b"\x00").decode("latin-1", errors="replace")
    return raw or "<unnamed>"


def _data_dir(pe, index):
    try:
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        return dirs[index] if index < len(dirs) else None
    except AttributeError:
        return None


def analyze_pe_extra(path):
    """Return extra structural indicators for a PE file (see module docstring)."""
    result = _empty_result()
    if pefile is None:
        result["errors"].append("pefile is not installed")
        return result

    try:
        pe = load_pe(path, pefile)
    except Exception as exc:  # pefile raises PEFormatError and others
        result["errors"].append("Could not parse PE: {}".format(exc))
        return result

    try:
        wanted = [
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        ]
        try:
            pe.parse_data_directories(directories=wanted)
        except Exception as exc:
            result["errors"].append("Data directory parsing failed: {}".format(exc))

        result["available"] = True
        file_size = os.path.getsize(path)
        findings = result["findings"]

        result["is_dll"] = bool(pe.is_dll())
        com_dir = _data_dir(pe, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"])
        result["is_dotnet"] = bool(com_dir and com_dir.VirtualAddress and com_dir.Size)

        # -- imports / imphash
        count = 0
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            count += len(entry.imports)
        result["import_count"] = count
        try:
            result["imphash"] = pe.get_imphash() or None
        except Exception:
            result["imphash"] = None

        if count <= FEW_IMPORTS_THRESHOLD and not result["is_dotnet"] and not result["is_dll"]:
            result["few_imports"] = True
            findings.append("Only {} imported function(s): typical of packed/loader binaries".format(count))

        # -- sections
        sections = list(pe.sections)
        for sec in sections:
            name = _section_name(sec)
            chars = sec.Characteristics
            executable = bool(chars & IMAGE_SCN_MEM_EXECUTE)
            writable = bool(chars & IMAGE_SCN_MEM_WRITE)
            if executable and writable:
                result["rwx_sections"].append(name)
            raw, virt = sec.SizeOfRawData, sec.Misc_VirtualSize
            if executable and ((raw == 0 and virt > 0x1000) or (raw > 0 and virt >= raw * 10 and virt > 0x10000)):
                result["section_size_anomalies"].append(
                    "{} (raw={}, virtual={})".format(name, raw, virt)
                )
        if result["rwx_sections"]:
            findings.append(
                "Writable+executable section(s): {}".format(", ".join(result["rwx_sections"]))
            )
        if result["section_size_anomalies"]:
            findings.append(
                "Executable section(s) with raw/virtual size mismatch: {}".format(
                    "; ".join(result["section_size_anomalies"])
                )
            )

        # -- entry point
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep and sections:
            ep_index = None
            for idx, sec in enumerate(sections):
                start = sec.VirtualAddress
                size = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
                if start <= ep < start + size:
                    ep_index = idx
                    break
            if ep_index is None:
                result["ep_suspicious"] = True
                findings.append("Entry point 0x{:x} is outside every section".format(ep))
            else:
                ep_sec = sections[ep_index]
                ep_name = _section_name(ep_sec)
                result["entry_point_section"] = ep_name
                if not ep_sec.Characteristics & IMAGE_SCN_MEM_EXECUTE:
                    result["ep_suspicious"] = True
                    findings.append("Entry point is in non-executable section {}".format(ep_name))
                elif (
                    ep_index == len(sections) - 1
                    and len(sections) > 1
                    and ep_name.lower() not in CODE_SECTION_NAMES
                ):
                    result["ep_suspicious"] = True
                    findings.append(
                        "Entry point is in the last section ({}): common packer layout".format(ep_name)
                    )

        # -- overlay (certificate table excluded)
        try:
            overlay_start = pe.get_overlay_data_start_offset()
        except Exception:
            overlay_start = None
        cert_dir = _data_dir(pe, pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"])
        cert_size = cert_dir.Size if cert_dir else 0
        result["has_certificate_table"] = bool(cert_dir and cert_dir.VirtualAddress and cert_size)
        if overlay_start is not None:
            overlay = file_size - overlay_start
            if result["has_certificate_table"] and cert_dir.VirtualAddress >= overlay_start:
                overlay -= cert_size
            result["overlay_size"] = max(overlay, 0)
            if (
                result["overlay_size"] >= OVERLAY_MIN_BYTES
                and result["overlay_size"] / max(file_size, 1) >= OVERLAY_MIN_RATIO
            ):
                result["overlay_suspicious"] = True
                findings.append(
                    "Large overlay: {:,} bytes appended after the last section "
                    "(embedded payload or installer data)".format(result["overlay_size"])
                )

        # -- timestamp
        ts = pe.FILE_HEADER.TimeDateStamp
        result["timestamp_zero"] = ts == 0
        if ts > time.time() + 86400:
            result["timestamp_future"] = True
            # Modern reproducible builds set this field to a content hash, which is often "in the future".
            # Keep the fact visible, but do not call it forgery: nearly every current Microsoft binary has it.
            findings.append("Compile timestamp is ahead of the system clock (common in reproducible builds)")

        # -- TLS callbacks
        try:
            tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
            if tls is not None and tls.struct.AddressOfCallBacks:
                result["tls_callbacks"] = True
                findings.append("TLS callbacks present (run before entry point; possible anti-debug)")
        except Exception:
            pass
    except Exception as exc:
        result["errors"].append("PE indicator analysis failed: {}".format(exc))
    finally:
        try:
            pe.close()
        except Exception:
            pass

    return result
