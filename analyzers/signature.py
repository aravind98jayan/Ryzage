"""
Authenticode signature inspection for PE files.

What this module does, and does not do
--------------------------------------
Reads the certificate table of a PE file with a small built-in DER parser (no
crypto library, no pefile needed) and reports:

* who signed it (subject / issuer), the certificate validity dates, whether the
  certificate is self-signed, whether a timestamp countersignature is present;
* whether the digest stored in the signature still matches the file (the
  Authenticode hash). A mismatch means the file was changed after it was signed.

It does NOT validate the certificate chain, revocation or the signature maths.
A forged signature naming "Microsoft Corporation" parses exactly like a real one,
so on its own this is evidence, not trust. Trust comes from the operating
system: on Windows `check_os_trust` asks Get-AuthenticodeSignature (which also
understands catalog-signed system files). Elsewhere trust is reported as
"not checked" and nothing here raises a score reduction.
"""

import datetime
import hashlib
import ntpath
import os
import shutil
import struct
import subprocess
import threading

MAX_CERT_TABLE = 4 * 1024 * 1024       # larger tables are not read (hostile or corrupt)
MAX_DER_DEPTH_CHILDREN = 4096          # bound on children per constructed value
CHUNK = 1024 * 1024

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_COUNTERSIGNATURE = "1.2.840.113549.1.9.6"
OID_MS_RFC3161_TIMESTAMP = "1.3.6.1.4.1.311.3.3.1"
OID_MS_NESTED_SIGNATURE = "1.3.6.1.4.1.311.2.4.1"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"

DIGEST_OIDS = {
    "1.2.840.113549.2.5": "md5",
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
NAME_OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST"}

# Windows trust checking (see check_os_trust). Switchable by the GUI and the CLI.
OS_TRUST_ENABLED = True
TRUST_CHECK_MIN_SCORE = 20      # only ask Windows when the file looks suspicious enough for the answer to matter
TRUST_TIMEOUT_SECONDS = 20


class DerError(ValueError):
    """The signature blob is not parseable DER/BER."""


# --------------------------------------------------------------------------
# Minimal DER / BER reader
# --------------------------------------------------------------------------
def _read_tlv(buf, pos, end):
    """Return (tag, content_start, content_end, next_pos) for the value at `pos`."""
    if pos + 2 > end:
        raise DerError("truncated value")
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise DerError("multi-byte tags are not supported")
    first = buf[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    elif first == 0x80:                          # BER indefinite length: ends at a 00 00 marker
        if not tag & 0x20:
            raise DerError("indefinite length on a primitive value")
        cursor = pos
        for _ in range(MAX_DER_DEPTH_CHILDREN):
            if cursor + 2 > end:
                raise DerError("unterminated indefinite-length value")
            if buf[cursor] == 0 and buf[cursor + 1] == 0:
                return tag, pos, cursor, cursor + 2
            cursor = _read_tlv(buf, cursor, end)[3]
        raise DerError("too many children")
    else:
        count = first & 0x7F
        if count > 4 or pos + count > end:
            raise DerError("bad length encoding")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    if pos + length > end:
        raise DerError("value runs past the end of the data")
    return tag, pos, pos + length, pos + length


def _children(buf, start, end):
    """[(tag, content_start, content_end, value_start, value_end)] of a constructed value."""
    items, pos = [], start
    while pos < end:
        if len(items) >= MAX_DER_DEPTH_CHILDREN:
            raise DerError("too many children")
        tag, cs, ce, nxt = _read_tlv(buf, pos, end)
        items.append((tag, cs, ce, pos, nxt))
        pos = nxt
    return items


def _decode_oid(buf, cs, ce):
    data = buf[cs:ce]
    if not data:
        raise DerError("empty OID")
    parts, value = [], 0
    for byte in data:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    first = parts[0]
    head = [first // 40, first % 40] if first < 80 else [2, first - 80]
    return ".".join(str(p) for p in head + parts[1:])


def _decode_string(tag, data):
    try:
        if tag == 0x1E:
            return data.decode("utf-16-be")
        if tag in (0x0C, 0x13, 0x16, 0x12):
            return data.decode("utf-8", errors="replace")
        return data.decode("latin-1")
    except UnicodeDecodeError:
        return ""


def _decode_time(tag, data):
    text = data.decode("ascii", errors="ignore")
    try:
        if tag == 0x17:                          # UTCTime YYMMDDHHMMSSZ
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            rest = text[2:12]
        elif tag == 0x18:                        # GeneralizedTime YYYYMMDDHHMMSSZ
            year, rest = int(text[0:4]), text[4:14]
        else:
            return None
        return datetime.datetime(year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8]),
                                 int(rest[8:10]) if len(rest) >= 10 else 0, tzinfo=datetime.timezone.utc)
    except (ValueError, IndexError):
        return None


def _parse_name(buf, vs, ve):
    """Distinguished name SEQUENCE -> ({"CN": ..., "O": ...}, readable string)."""
    fields, order = {}, []
    tag, cs, ce, _ = _read_tlv(buf, vs, ve)
    for _t, rcs, rce, _a, _b in _children(buf, cs, ce):            # RDN (SET)
        for _t2, acs, ace, _c, _d in _children(buf, rcs, rce):     # AttributeTypeAndValue
            parts = _children(buf, acs, ace)
            if len(parts) < 2:
                continue
            key = NAME_OIDS.get(_decode_oid(buf, parts[0][1], parts[0][2]))
            if key:
                value = _decode_string(parts[1][0], buf[parts[1][1]:parts[1][2]])
                fields.setdefault(key, value)
                order.append("{}={}".format(key, value))
    return fields, ", ".join(order)


def _parse_certificate(buf, cs, ce):
    tbs_tag, tcs, tce, _ = _read_tlv(buf, cs, ce)
    items = _children(buf, tcs, tce)
    index = 1 if items and items[0][0] == 0xA0 else 0              # optional [0] version
    serial = buf[items[index][1]:items[index][2]].lstrip(b"\x00")
    issuer_item, validity_item, subject_item = items[index + 2], items[index + 3], items[index + 4]
    validity = _children(buf, validity_item[1], validity_item[2])
    not_before = _decode_time(validity[0][0], buf[validity[0][1]:validity[0][2]])
    not_after = _decode_time(validity[1][0], buf[validity[1][1]:validity[1][2]])
    issuer_fields, issuer_text = _parse_name(buf, issuer_item[3], issuer_item[4])
    subject_fields, subject_text = _parse_name(buf, subject_item[3], subject_item[4])
    return {
        "serial": serial, "issuer_der": bytes(buf[issuer_item[3]:issuer_item[4]]),
        "subject_der": bytes(buf[subject_item[3]:subject_item[4]]),
        "issuer": issuer_fields, "issuer_text": issuer_text, "subject": subject_fields, "subject_text": subject_text,
        "not_before": not_before, "not_after": not_after,
    }


def parse_pkcs7(blob):
    """Parse an Authenticode PKCS#7 SignedData blob. Raises DerError if it is not one."""
    end = len(blob)
    tag, cs, ce, _ = _read_tlv(blob, 0, end)
    if tag != 0x30:
        raise DerError("not a SEQUENCE")
    top = _children(blob, cs, ce)
    if len(top) < 2 or _decode_oid(blob, top[0][1], top[0][2]) != OID_SIGNED_DATA:
        raise DerError("not PKCS#7 SignedData")
    _t, ecs, ece, _a, _b = top[1]                                   # [0] EXPLICIT
    signed = _children(blob, *_read_tlv(blob, ecs, ece)[1:3])        # SignedData SEQUENCE

    sets = [item for item in signed if item[0] == 0x31]
    encap = next((item for item in signed if item[0] == 0x30), None)
    certs_item = next((item for item in signed if item[0] == 0xA0), None)
    if encap is None or len(sets) < 2:
        raise DerError("incomplete SignedData")

    # digest stored in SpcIndirectDataContent
    parts = _children(blob, encap[1], encap[2])
    if len(parts) < 2 or _decode_oid(blob, parts[0][1], parts[0][2]) != OID_SPC_INDIRECT_DATA:
        raise DerError("not an Authenticode signature")
    content = _read_tlv(blob, parts[1][1], parts[1][2])
    spc = _children(blob, content[1], content[2])
    if len(spc) < 2:
        raise DerError("no message digest")
    digest_info = _children(blob, spc[1][1], spc[1][2])
    algorithm_oid = _decode_oid(blob, *_children(blob, digest_info[0][1], digest_info[0][2])[0][1:3])
    signed_digest = bytes(blob[digest_info[1][1]:digest_info[1][2]])

    certificates = []
    if certs_item is not None:
        for c_tag, c_cs, c_ce, _a, _b in _children(blob, certs_item[1], certs_item[2]):
            if c_tag == 0x30:
                try:
                    certificates.append(_parse_certificate(blob, c_cs, c_ce))
                except (DerError, IndexError):
                    continue                                          # one odd certificate must not hide the rest

    signer = {"issuer_der": None, "serial": None, "countersigned": False, "dual_signed": False, "signing_time": None}
    signer_infos = _children(blob, sets[-1][1], sets[-1][2])
    if signer_infos:
        info = _children(blob, signer_infos[0][1], signer_infos[0][2])
        if len(info) >= 2 and info[1][0] == 0x30:
            ias = _children(blob, info[1][1], info[1][2])
            if len(ias) >= 2:
                signer["issuer_der"] = bytes(blob[ias[0][3]:ias[0][4]])
                signer["serial"] = bytes(blob[ias[1][1]:ias[1][2]]).lstrip(b"\x00")
        for item in info:
            if item[0] == 0xA1:                                       # unauthenticated attributes
                for attr in _children(blob, item[1], item[2]):
                    kids = _children(blob, attr[1], attr[2])
                    if not kids:
                        continue
                    oid = _decode_oid(blob, kids[0][1], kids[0][2])
                    if oid in (OID_COUNTERSIGNATURE, OID_MS_RFC3161_TIMESTAMP):
                        signer["countersigned"] = True
                    elif oid == OID_MS_NESTED_SIGNATURE:
                        signer["dual_signed"] = True
            elif item[0] == 0xA0:                                     # authenticated attributes
                for attr in _children(blob, item[1], item[2]):
                    kids = _children(blob, attr[1], attr[2])
                    if len(kids) >= 2 and _decode_oid(blob, kids[0][1], kids[0][2]) == OID_SIGNING_TIME:
                        values = _children(blob, kids[1][1], kids[1][2])
                        if values:
                            signer["signing_time"] = _decode_time(values[0][0], blob[values[0][1]:values[0][2]])

    return {"algorithm_oid": algorithm_oid, "signed_digest": signed_digest, "certificates": certificates,
            "signer": signer}


# --------------------------------------------------------------------------
# PE layout and the Authenticode hash
# --------------------------------------------------------------------------
def _pe_layout(fh, size):
    """Offsets needed for the Authenticode hash, or None if this is not a PE file."""
    fh.seek(0)
    head = fh.read(0x40)
    if len(head) < 0x40 or head[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > size:
        return None
    fh.seek(e_lfanew)
    nt = fh.read(24 + 240)
    if len(nt) < 24 + 96 or nt[:4] != b"PE\x00\x00":
        return None
    sections_count, = struct.unpack_from("<H", nt, 6)
    opt_size, = struct.unpack_from("<H", nt, 20)
    magic, = struct.unpack_from("<H", nt, 24)
    if magic == 0x10B:
        dir_off = 96
    elif magic == 0x20B:
        dir_off = 112
    else:
        return None
    opt = e_lfanew + 24
    if len(nt) < 24 + dir_off + 40:
        return None
    size_of_headers, = struct.unpack_from("<I", nt, 24 + 60)
    cert_va, cert_size = struct.unpack_from("<II", nt, 24 + dir_off + 32)
    table_off = opt + opt_size
    fh.seek(table_off)
    raw = fh.read(40 * min(sections_count, 96))
    sections = []
    for i in range(len(raw) // 40):
        raw_size, raw_ptr = struct.unpack_from("<II", raw, i * 40 + 16)
        sections.append((raw_ptr, raw_size))
    return {"checksum_off": opt + 64, "cert_entry_off": opt + dir_off + 32, "cert_va": cert_va,
            "cert_size": cert_size, "size_of_headers": size_of_headers, "sections": sections}


def authenticode_digest(fh, size, layout, algorithm):
    """Hash of the file as Authenticode defines it: everything except the checksum field, the
    certificate-table directory entry and the certificate table itself. Returns hex or None."""
    try:
        digest = hashlib.new(algorithm)
    except ValueError:
        return None
    ck, entry, headers = layout["checksum_off"], layout["cert_entry_off"], layout["size_of_headers"]
    if not (0 < ck < entry < headers <= size):
        return None

    def feed(start, stop):
        fh.seek(start)
        left = stop - start
        while left > 0:
            chunk = fh.read(min(CHUNK, left))
            if not chunk:
                break
            digest.update(chunk)
            left -= len(chunk)

    feed(0, ck)
    feed(ck + 4, entry)
    feed(entry + 8, headers)
    hashed = headers
    for raw_ptr, raw_size in sorted(layout["sections"]):
        if raw_size:
            feed(raw_ptr, min(raw_ptr + raw_size, size))
            hashed += raw_size
    if size > hashed:
        extra = size - hashed - (layout["cert_size"] if layout["cert_va"] else 0)
        if extra > 0:
            feed(hashed, hashed + extra)
    return digest.hexdigest()


def _read_pkcs7(fh, size, layout):
    """First PKCS#7 blob from the certificate table, or (None, reason)."""
    va, table_size = layout["cert_va"], layout["cert_size"]
    if not va or not table_size:
        return None, None
    if table_size > MAX_CERT_TABLE or va + table_size > size or va < layout["size_of_headers"]:
        return None, "certificate table points outside the file or is implausibly large"
    fh.seek(va)
    table = fh.read(table_size)
    pos = 0
    while pos + 8 <= len(table):
        length, _revision, cert_type = struct.unpack_from("<IHH", table, pos)
        if length < 8 or pos + length > len(table):
            return None, "malformed certificate table entry"
        if cert_type == 0x0002:
            return table[pos + 8:pos + length], None
        pos += (length + 7) & ~7
    return None, "no PKCS#7 signature in the certificate table"


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
def empty_result(applicable=False):
    return {
        "applicable": applicable, "present": False, "parsed": False, "error": None,
        "status": "unsigned" if applicable else "not_applicable",
        "signer": None, "expired": False, "not_yet_valid": False, "self_signed": False,
        "countersigned": False, "dual_signed": False, "cert_count": 0,
        "digest_algorithm": None, "signed_digest": None, "computed_digest": None, "digest_match": None,
        "os_trust": {"checked": False, "status": None, "message": "", "reason": "not requested"},
        "summary": "Not a PE file: signature checks do not apply." if not applicable else "Not digitally signed.",
    }


def _iso(moment):
    return moment.strftime("%Y-%m-%d") if moment else None


def analyze_signature(filepath, now=None):
    """Inspect the embedded Authenticode signature of a PE file (see the module docstring)."""
    result = empty_result()
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        size = os.path.getsize(filepath)
        with open(filepath, "rb") as fh:
            layout = _pe_layout(fh, size)
            if layout is None:
                return empty_result(applicable=False)
            result["applicable"] = True
            blob, problem = _read_pkcs7(fh, size, layout)
            if layout["cert_va"] and layout["cert_size"]:
                result["present"] = True
            if blob is None:
                if result["present"]:
                    result["error"] = problem
                    _finish(result)
                else:
                    _finish(result)
                return result
            try:
                parsed = parse_pkcs7(blob)
            except (DerError, IndexError, struct.error) as exc:
                result["error"] = "signature data could not be read ({})".format(exc)
                _finish(result)
                return result
            result["parsed"] = True
            algorithm = DIGEST_OIDS.get(parsed["algorithm_oid"])
            result["digest_algorithm"] = algorithm
            result["signed_digest"] = parsed["signed_digest"].hex()
            if algorithm:
                computed = authenticode_digest(fh, size, layout, algorithm)
                result["computed_digest"] = computed
                if computed is not None:
                    result["digest_match"] = computed == result["signed_digest"]
    except OSError as exc:
        result["error"] = "file could not be read ({})".format(exc)
        return result

    certs, signer_ref = parsed["certificates"], parsed["signer"]
    result["cert_count"] = len(certs)
    signer_cert = next((c for c in certs if c["serial"] == signer_ref["serial"] and c["issuer_der"] == signer_ref["issuer_der"]),
                       None)
    if signer_cert is None and certs:
        signer_cert = certs[0]
    if signer_cert is not None:
        subject, issuer = signer_cert["subject"], signer_cert["issuer"]
        result["signer"] = {
            "subject": signer_cert["subject_text"], "common_name": subject.get("CN") or subject.get("O") or "",
            "organization": subject.get("O", ""), "issuer": signer_cert["issuer_text"],
            "issuer_name": issuer.get("CN") or issuer.get("O") or "", "serial": signer_cert["serial"].hex(),
            "not_before": _iso(signer_cert["not_before"]), "not_after": _iso(signer_cert["not_after"]),
        }
        result["self_signed"] = signer_cert["subject_der"] == signer_cert["issuer_der"]
        result["expired"] = bool(signer_cert["not_after"] and signer_cert["not_after"] < now)
        result["not_yet_valid"] = bool(signer_cert["not_before"] and signer_cert["not_before"] > now)
    result["countersigned"] = signer_ref["countersigned"]
    result["dual_signed"] = signer_ref["dual_signed"]
    _finish(result)
    return result


def _name(result):
    signer = result.get("signer") or {}
    return signer.get("common_name") or signer.get("subject") or "an unknown signer"


def _finish(result):
    """Derive `status` and a one-sentence `summary` from the facts collected so far."""
    os_trust = result.get("os_trust") or {}
    if not result["applicable"]:
        result["status"], result["summary"] = "not_applicable", "Not a PE file: signature checks do not apply."
        return
    if not result["present"]:
        if os_trust.get("checked") and os_trust.get("status") == "Valid":
            result["status"] = "trusted"
            result["summary"] = "No embedded signature, but Windows verifies it as catalog-signed ({}).".format(
                os_trust.get("subject") or "Microsoft")
        else:
            result["status"], result["summary"] = ("unsigned",
                                              "No embedded signature (Windows catalog signatures were not checked).")
        return
    if not result["parsed"]:
        result["status"] = "unreadable"
        result["summary"] = "A signature is present but its details could not be read: {}.".format(
            result.get("error") or "unknown format")
        return
    name = _name(result)
    if result["digest_match"] is False or os_trust.get("status") == "HashMismatch":
        result["status"] = "modified"
        result["summary"] = "Signed by {}, but the file no longer matches what was signed (modified after signing).".format(name)
    elif os_trust.get("checked") and os_trust.get("status") == "Valid":
        result["status"] = "trusted"
        result["summary"] = "Valid signature by {}, verified by Windows.".format(name)
    elif os_trust.get("checked") and os_trust.get("status") not in (None, "Valid"):
        result["status"] = "untrusted"
        result["summary"] = "Signed by {}, but Windows does not trust the signature ({}).".format(
            name, os_trust.get("message") or os_trust.get("status"))
    elif result["self_signed"]:
        result["status"] = "self_signed"
        result["summary"] = "Signed with a self-signed certificate ({}); no outside party vouches for it.".format(name)
    else:
        result["status"] = "signed"
        suffix = " The signed hash matches the file." if result["digest_match"] else ""
        result["summary"] = "Signed by {} (certificate chain not verified).{}".format(name, suffix)


# --------------------------------------------------------------------------
# Operating-system trust (Windows)
# --------------------------------------------------------------------------
_trust_cache = {}
_trust_lock = threading.Lock()
_trust_slots = threading.Semaphore(2)       # at most two PowerShell processes at a time, however many workers scan

_PS_SCRIPT = (
    "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "$s=Get-AuthenticodeSignature -LiteralPath $env:SG_SIGCHECK_PATH;"
    "[pscustomobject]@{Status=[string]$s.Status;Message=[string]$s.StatusMessage;"
    "Subject=$(if($s.SignerCertificate){[string]$s.SignerCertificate.Subject}else{''});"
    "Timestamped=[bool]$s.TimeStamperCertificate}|ConvertTo-Json -Compress"
)


def _powershell():
    if os.name != "nt":
        return None
    return shutil.which("powershell") or shutil.which("pwsh")


def os_trust_available():
    return OS_TRUST_ENABLED and _powershell() is not None


def _unavailable(reason):
    return {"checked": False, "status": None, "message": "", "reason": reason}


def _prepare_powershell_env(env):
    """Put Windows' built-in modules first so embedded launch environments can import them."""
    system_root = env.get("SystemRoot") or env.get("WINDIR")
    if not system_root:
        return env
    modules = ntpath.join(system_root, "System32", "WindowsPowerShell", "v1.0", "Modules")
    current = env.get("PSModulePath", "")
    target = ntpath.normcase(ntpath.normpath(modules))
    other_paths = [path for path in current.split(";") if path and
                   ntpath.normcase(ntpath.normpath(path)) != target]
    env["PSModulePath"] = modules + ((";" + ";".join(other_paths)) if other_paths else "")
    return env


def check_os_trust(filepath, timeout=None):
    """Ask Windows whether it trusts the file's signature (embedded or catalog). Never raises.
    Returns {"checked", "status", "message", "subject", "timestamped", "reason"}."""
    import json
    if not OS_TRUST_ENABLED:
        return _unavailable("turned off in settings")
    exe = _powershell()
    if exe is None:
        return _unavailable("trust-chain checks need Windows")
    try:
        stat = os.stat(filepath)
        key = (os.path.abspath(filepath), stat.st_size, stat.st_mtime_ns)
    except OSError as exc:
        return _unavailable("file could not be read ({})".format(exc))
    with _trust_lock:
        if key in _trust_cache:
            return dict(_trust_cache[key])
    env = dict(os.environ, SG_SIGCHECK_PATH=os.path.abspath(filepath))
    if os.name == "nt":
        _prepare_powershell_env(env)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        with _trust_slots:
            done = subprocess.run(
                [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _PS_SCRIPT],
                capture_output=True, timeout=timeout or TRUST_TIMEOUT_SECONDS, env=env, creationflags=flags)
        text = done.stdout.decode("utf-8", errors="replace").strip()
        if done.returncode != 0 or not text:
            return _unavailable("Windows could not check the signature")
        data = json.loads(text.splitlines()[-1])
        outcome = {"checked": True, "status": str(data.get("Status") or "UnknownError"),
                   "message": str(data.get("Message") or ""), "subject": str(data.get("Subject") or ""),
                   "timestamped": bool(data.get("Timestamped")), "reason": ""}
    except subprocess.TimeoutExpired:
        return _unavailable("Windows took too long to check the signature")
    except (OSError, ValueError, TypeError):
        return _unavailable("Windows could not check the signature")
    with _trust_lock:
        if len(_trust_cache) > 500:
            _trust_cache.pop(next(iter(_trust_cache)))
        _trust_cache[key] = dict(outcome)
    return outcome


def apply_os_trust(result, trust):
    """Fold a check_os_trust() outcome into an analyze_signature() result."""
    result["os_trust"] = trust
    _finish(result)
    return result


def should_check_trust(result, score):
    """Ask the OS only when it can change the outcome: a PE that already looks suspicious."""
    return bool(os_trust_available() and result.get("applicable") and score >= TRUST_CHECK_MIN_SCORE)


def is_trusted(result):
    """True when the OS vouches for the signature and the file still matches it."""
    return bool(result) and result.get("status") == "trusted" and result.get("digest_match") is not False
