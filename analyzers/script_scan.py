"""Script analysis (PowerShell, VBScript, JScript, batch, HTA/WSF). Text is read, never run."""

import re

MAX_READ = 2 * 1024 * 1024

# (family, points, label, pattern)
_RULES = [
    ("download", 8, "Downloads content from the internet",
     r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|start-bitstransfer|"
     r"msxml2\.(server)?xmlhttp|winhttp\.winhttprequest|certutil[^\n]{0,40}-urlcache|bitsadmin[^\n]{0,40}/transfer"),
    ("execution", 5, "Runs commands or code built at run time",
     r"invoke-expression|\biex\b\s*[\(\$]|add-type|\[reflection\.assembly\]::load|wscript\.shell|"
     r"\.exec\(|\beval\s*\(|new\s+function\(|activexobject|shell\.application|start-process"),
    ("powershell", 6, "Hidden or policy-bypassing PowerShell options",
     r"-w(indowstyle)?\s+hidden|-nop\b|-noprofile|-ep\s+bypass|executionpolicy\s+bypass|-noni\b"),
    ("obfuscation", 8, "Encoded payload (base64 command or very long base64 blob)",
     r"-e(nc|ncodedcommand)?\s+[a-za-z0-9+/=]{30,}|frombase64string|[a-za-z0-9+/]{300,}={0,2}"),
    ("defense_evasion", 10, "Tries to switch off or blind Windows security (AMSI / Defender)",
     r"amsiinitfailed|amsiutils|amsiscanbuffer|set-mppreference|add-mppreference|disablerealtimemonitoring|"
     r"disableantispyware"),
    ("persistence", 6, "Sets itself up to run again at logon or on a schedule",
     r"currentversion\\run|schtasks[^\n]{0,20}/create|register-scheduledtask|new-scheduledtask|"
     r"\\start menu\\programs\\startup"),
    ("ransomware", 10, "Deletes backups / shadow copies",
     r"vssadmin[^\n]{0,30}delete|wbadmin[^\n]{0,30}delete|wmic[^\n]{0,20}shadowcopy[^\n]{0,20}delete|"
     r"bcdedit[^\n]{0,40}recoveryenabled"),
]
_COMPILED = [(f, p, l, re.compile(rx, re.I)) for f, p, l, rx in _RULES]
_CHAR_BUILD = re.compile(r"chr\w?\(\s*\d+\s*\)|\[char\]\s*\d+|fromcharcode|\\x[0-9a-f]{2}", re.I)

# A reverse shell is a *chain*: something opens a network connection, then the same script hands a shell to it.
# Either half alone is common in harmless tools, so only the pair is reported.
_REVERSE_CONNECT = re.compile(
    r"socket\.socket\s*\(|socket\.create_connection\s*\(|\.connect\s*\(\s*\(|"
    r"new-object\s+system\.net\.sockets\.tcpclient|system\.net\.sockets\.tcpclient\b|"
    r"io::socket::inet|tcpsocket\.new\s*\(|\bnet\.connect\s*\(|fsockopen\s*\(|/dev/tcp/",
    re.I)
_SHELL_HANDOFF = re.compile(
    r"os\.dup2\s*\(|pty\.spawn\s*\(|"
    r"subprocess\.(?:popen|call|run|check_output)\s*\([^)\n]{0,300}(?:stdin|stdout|stderr)\s*=\s*\w|"
    r"/bin/(?:ba|da|k|z)?sh\b|\bcmd(?:\.exe)?\s+/[ck]\b|\b(?:bash|sh|zsh|ksh|dash)\s+-i\b|"
    r"\.standardinput|\.standardoutput|invoke-expression|\biex\b",
    re.I)


def decode_text(raw):
    for bom, enc in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"), (b"\xef\xbb\xbf", "utf-8")):
        if raw.startswith(bom):
            return raw[len(bom):].decode(enc, "replace")
    if raw[1:2] == b"\x00" and raw[3:4] == b"\x00":          # UTF-16 without a BOM
        return raw.decode("utf-16-le", "replace")
    return raw.decode("utf-8", "replace")


def analyze_text(text):
    findings = []
    for family, points, label, rx in _COMPILED:
        hit = rx.search(text)
        if hit:
            snippet = re.sub(r"\s+", " ", hit.group(0))[:60]
            findings.append({"family": family, "points": points, "label": "{}: {}".format(label, snippet)})
    builds = len(_CHAR_BUILD.findall(text))
    if builds >= 15:
        findings.append({"family": "obfuscation", "points": 7,
                         "label": "Text assembled from character codes ({} times)".format(builds)})
    connect = _REVERSE_CONNECT.search(text)
    if connect and _SHELL_HANDOFF.search(text):
        snippet = re.sub(r"\s+", " ", connect.group(0))[:60]
        findings.append({"family": "reverse_shell", "points": 45,
                         "label": "Reverse shell: opens a connection ({}) and hands it to a shell".format(snippet)})
    lines = text.splitlines() or [""]
    if len(text) > 3000 and max(len(l) for l in lines) > 4000:
        findings.append({"family": "obfuscation", "points": 3, "label": "Extremely long single line (packed script)"})
    return findings


def analyze(path):
    with open(path, "rb") as fh:
        raw = fh.read(MAX_READ)
    text = decode_text(raw)
    return {"findings": analyze_text(text), "facts": ["{:,} characters read".format(len(text))]}
