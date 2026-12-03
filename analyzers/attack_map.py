"""
MITRE ATT&CK mapping from static evidence.

Techniques come from three places, each recorded as a *source* so the analyst can see why:

    yara       the ``attack`` id a matched rule declares
    imports    specific Windows APIs found in the import table
    strings    specific command lines / keywords found in the file
    structure  packing indicators from the PE layout

The mapping is deliberately conservative. A technique is only reported when the behaviour family
it belongs to carries real weight in the score (MIN_FAMILY_POINTS), and generic APIs that appear in
almost every program (ShellExecute, CreateToolhelp32Snapshot, plain network calls) map to nothing.
"Present in the file" is not "performed at run time": these are capabilities, not observations.
"""

MIN_FAMILY_POINTS = 3

# id -> (name, tactics)
TECHNIQUES = {
    "T1003.001": ("OS credential dumping: LSASS memory", ["Credential Access"]),
    "T1027": ("Obfuscated files or information", ["Defense Evasion"]),
    "T1027.002": ("Software packing", ["Defense Evasion"]),
    "T1053.005": ("Scheduled task", ["Execution", "Persistence", "Privilege Escalation"]),
    "T1055": ("Process injection", ["Defense Evasion", "Privilege Escalation"]),
    "T1055.003": ("Thread execution hijacking", ["Defense Evasion", "Privilege Escalation"]),
    "T1055.004": ("Asynchronous procedure call", ["Defense Evasion", "Privilege Escalation"]),
    "T1055.012": ("Process hollowing", ["Defense Evasion", "Privilege Escalation"]),
    "T1056.001": ("Keylogging", ["Collection", "Credential Access"]),
    "T1059.001": ("PowerShell", ["Execution"]),
    "T1059.003": ("Windows command shell", ["Execution"]),
    "T1070.001": ("Clear Windows event logs", ["Defense Evasion"]),
    "T1071.001": ("Web protocols (C2)", ["Command and Control"]),
    "T1090.003": ("Multi-hop proxy (Tor)", ["Command and Control"]),
    "T1105": ("Ingress tool transfer", ["Command and Control"]),
    "T1140": ("Deobfuscate / decode files or information", ["Defense Evasion"]),
    "T1197": ("BITS jobs", ["Defense Evasion", "Persistence"]),
    "T1218.005": ("System binary proxy execution: Mshta", ["Defense Evasion"]),
    "T1218.011": ("System binary proxy execution: Rundll32", ["Defense Evasion"]),
    "T1486": ("Data encrypted for impact (ransomware)", ["Impact"]),
    "T1490": ("Inhibit system recovery", ["Impact"]),
    "T1497": ("Virtualization / sandbox evasion", ["Defense Evasion", "Discovery"]),
    "T1547.001": ("Registry run keys / startup folder", ["Persistence", "Privilege Escalation"]),
    "T1562.001": ("Impair defenses: disable or modify tools", ["Defense Evasion"]),
    "T1622": ("Debugger evasion", ["Defense Evasion", "Discovery"]),
}

# keyword (lower case, as stored in keyword_hits) -> (technique, family that must carry weight)
KEYWORD_MAP = {
    "powershell": ("T1059.001", "powershell"),
    "-encodedcommand": ("T1059.001", "powershell"),
    "invoke-expression": ("T1059.001", "powershell"),
    "iex(": ("T1059.001", "powershell"),
    "frombase64string": ("T1140", "powershell"),
    "downloadstring": ("T1105", "powershell"),
    "downloadfile": ("T1105", "download"),
    "certutil -urlcache": ("T1105", "download"),
    "certutil -decode": ("T1140", "download"),
    "bitsadmin": ("T1197", "download"),
    "cmd.exe": ("T1059.003", "execution"),
    "mshta": ("T1218.005", "execution"),
    "rundll32": ("T1218.011", "execution"),
    "schtasks": ("T1053.005", "persistence"),
    "vssadmin delete shadows": ("T1490", "defense_evasion"),
    "wmic shadowcopy delete": ("T1490", "defense_evasion"),
    "bcdedit": ("T1490", "defense_evasion"),
    "add-mppreference -exclusion": ("T1562.001", "defense_evasion"),
    "disablerealtimemonitoring": ("T1562.001", "defense_evasion"),
    "wevtutil cl": ("T1070.001", "defense_evasion"),
    "your files have been encrypted": ("T1486", "ransomware"),
    "decrypt your files": ("T1486", "ransomware"),
    "pay the ransom": ("T1486", "ransomware"),
    ".onion": ("T1090.003", "c2"),
    "mimikatz": ("T1003.001", "credential_theft"),
    "sekurlsa::": ("T1003.001", "credential_theft"),
    "lsadump::": ("T1003.001", "credential_theft"),
    "lsass": ("T1003.001", "credential_theft"),
}

_APC = {"QueueUserAPC", "NtQueueApcThread"}
_HIJACK = {"SetThreadContext", "NtSetContextThread"}
_HOLLOW = {"NtUnmapViewOfSection", "ZwUnmapViewOfSection"}
_INJECT_REMOTE = {"WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory", "CreateRemoteThread",
                  "NtCreateThreadEx", "RtlCreateUserThread", "VirtualAllocEx"}
_KEYLOG = ("SetWindowsHookEx", "GetAsyncKeyState", "RegisterRawInputDevices")


def technique_info(technique_id):
    name, tactics = TECHNIQUES.get(technique_id, ("Unlisted technique", []))
    return name, list(tactics)


class _Collector:
    def __init__(self):
        self.items = {}

    def add(self, tid, source, evidence):
        entry = self.items.setdefault(tid, {"sources": [], "evidence": []})
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if evidence and evidence not in entry["evidence"]:
            entry["evidence"].append(evidence)

    def result(self):
        out = []
        for tid, entry in sorted(self.items.items()):
            name, tactics = technique_info(tid)
            out.append({"id": tid, "name": name, "tactics": tactics, "sources": sorted(entry["sources"]),
                        "evidence": "; ".join(entry["evidence"][:3])})
        return out


def _family_points(risk):
    return {item["family"]: item["points"] for item in (risk or {}).get("evidence", []) or []}


def derive(pe_result, string_result, yara_result, pe_extra=None, risk=None):
    """Return a list of {"id", "name", "tactics", "sources", "evidence"} ordered by technique id."""
    col = _Collector()
    weight = _family_points(risk)

    def strong(family):
        return weight.get(family, 0) >= MIN_FAMILY_POINTS

    for match in (yara_result or {}).get("matches", []) or []:
        tid = match.get("attack")
        if isinstance(tid, str) and tid:
            col.add(tid, "yara", "YARA rule {}".format(match.get("rule", "?")))

    funcs = {}
    for imp in (pe_result or {}).get("suspicious_imports", []) or []:
        funcs[imp.get("function", "")] = imp.get("family")
    names = set(funcs)

    if strong("injection"):
        hollow = names & _HOLLOW and names & _HIJACK
        if hollow:
            col.add("T1055.012", "imports", "Imports: " + ", ".join(sorted(names & (_HOLLOW | _HIJACK))))
        if names & _APC:
            col.add("T1055.004", "imports", "Imports: " + ", ".join(sorted(names & _APC)))
        if names & _HIJACK and not hollow:
            col.add("T1055.003", "imports", "Imports: " + ", ".join(sorted(names & _HIJACK)))
        if names & _INJECT_REMOTE:
            col.add("T1055", "imports", "Imports: " + ", ".join(sorted(names & _INJECT_REMOTE)))
    if strong("keylogging"):
        hooks = sorted(n for n in names if n.startswith(_KEYLOG))
        if hooks:
            col.add("T1056.001", "imports", "Imports: " + ", ".join(hooks))
    if strong("anti_analysis"):
        dbg = sorted(n for n in names if funcs.get(n) == "anti_analysis")
        if dbg:
            col.add("T1622", "imports", "Imports: " + ", ".join(dbg))
    if strong("download"):
        dl = sorted(n for n in names if n.startswith(("URLDownloadToFile", "URLDownloadToCacheFile")))
        if dl:
            col.add("T1105", "imports", "Imports: " + ", ".join(dl))

    for hit in (string_result or {}).get("keyword_hits", []) or []:
        mapped = KEYWORD_MAP.get(str(hit.get("keyword", "")).lower())
        if mapped and strong(mapped[1]):
            col.add(mapped[0], "strings", "Strings: " + hit["keyword"])
    if (string_result or {}).get("persistence_keys") and strong("persistence"):
        col.add("T1547.001", "strings", "Autorun registry location: " + string_result["persistence_keys"][0])

    structure = []
    if (pe_result or {}).get("suspicious_sections"):
        structure.append("Packer section name(s): " + ", ".join(pe_result["suspicious_sections"][:3]))
    flagged = [s for s in (pe_result or {}).get("sections", []) or []
               if s.get("flagged") and str(s.get("name", "")).lower() != ".rsrc"]
    if flagged and pe_extra and (pe_extra.get("ep_suspicious") or pe_extra.get("rwx_sections")):
        structure.append("High-entropy code section with an entry point / RWX anomaly")
    if structure:
        col.add("T1027.002", "structure", structure[0])
    return col.result()
