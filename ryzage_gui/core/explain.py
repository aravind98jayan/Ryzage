"""'Explain this finding': plain-language context for every signal that contributed to a score.

For each evidence family the knowledge base says what it is, why it matters, what innocent software also does it,
and how to check it yourself with real tools. The goal is to turn "a number went up" into something an analyst can
act on. Text only, no Qt, so it is unit-testable and reused by exports.
"""

KB = {
    "injection": {
        "what": "The file imports Windows APIs used to place code inside another running process (allocate memory, "
                "write to it, start a thread there) or to hollow out a process and replace its contents.",
        "why": "Injection lets malware hide inside a trusted process, dodge antivirus that watches the original file, "
               "and inherit that process's privileges. The full alloc + write + execute chain is the classic pattern.",
        "innocent": "Debuggers, game overlays, accessibility tools, anti-cheat and some security products inject on purpose.",
        "verify": ["Open the import table in PEStudio or CFF Explorer and confirm which of the three steps are present.",
                   "Run capa; it names the injection technique (classic, APC, hollowing) from the code itself.",
                   "In a sandbox, watch Procmon or Process Hacker for another process gaining new threads or memory."],
    },
    "keylogging": {
        "what": "Imports or strings for global keyboard hooks and keystroke polling (SetWindowsHookEx, GetAsyncKeyState).",
        "why": "These are how keyloggers and credential stealers read what you type in every application.",
        "innocent": "Hotkey managers, remote-desktop tools, macro recorders, games and accessibility software.",
        "verify": ["Check whether the hook type is WH_KEYBOARD_LL (global) in a disassembler such as Ghidra.",
                   "Look for code that writes captured keys to a file or sends them over the network."],
    },
    "anti_analysis": {
        "what": "Several APIs that check for a debugger or hide a thread from one.",
        "why": "Malware uses them to behave normally when it is being analysed, which slows down investigation.",
        "innocent": "Copy-protection, licensing code and some installers check for debuggers too. A single check is common.",
        "verify": ["Step through the checks in x64dbg with the ScyllaHide plugin and see what the program does differently.",
                   "Run capa to list the specific anti-debug techniques."],
    },
    "download": {
        "what": "Code or command lines that fetch a file from the internet and save it (URLDownloadToFile, bitsadmin, "
                "certutil -urlcache, DownloadFile).",
        "why": "A downloader is often the first stage: small and quiet, it pulls the real payload later.",
        "innocent": "Updaters and installers legitimately download. Check where it downloads from.",
        "verify": ["Read the URLs in the Strings & IOCs tab; do they point at the vendor or at a raw IP or paste site?",
                   "In a sandbox, capture traffic with Wireshark or fakenet-ng and see what is fetched."],
    },
    "reverse_shell": {
        "what": "The script opens a network connection and then hands that connection to a command shell: a socket "
                "plus dup2 or a subprocess with stdin/stdout/stderr, TcpClient plus Invoke-Expression, or pty.spawn.",
        "why": "This is the standard reverse shell: the machine connects out to the attacker, who then types commands "
               "as the logged-in user. Outgoing connections usually pass firewalls that block incoming ones.",
        "innocent": "Remote-admin scripts and test harnesses can do this on purpose. Check who wrote it and where it connects.",
        "verify": ["Read the host and port it connects to; a raw public IP or an unusual port is a strong sign.",
                   "Look at what is launched after the connection: /bin/sh -i, cmd.exe, PowerShell or pty.spawn.",
                   "In a sandbox, capture the traffic and see whether a shell prompt is returned."],
    },
    "network_api": {
        "what": "Generic internet APIs (WinINet, WinHTTP).",
        "why": "On its own this says only that the program can talk to the network.",
        "innocent": "Almost every modern application.",
        "verify": ["Look at which hosts it contacts (strings, or a sandbox capture)."],
    },
    "execution": {
        "what": "The file can start other programs or shell commands (WinExec, ShellExecute, cmd.exe, rundll32, mshta).",
        "why": "Malware uses system tools to run payloads because those tools are trusted and already installed.",
        "innocent": "Installers, launchers and admin tools run commands constantly.",
        "verify": ["Find the exact command strings in the Strings tab and judge whether they make sense for the program.",
                   "Look for mshta or rundll32 with a remote URL or a script argument; that is the suspicious form."],
    },
    "recon": {
        "what": "Process enumeration (CreateToolhelp32Snapshot).",
        "why": "Malware lists processes to find security tools or injection targets.",
        "innocent": "Task managers, updaters and monitoring agents.",
        "verify": ["Check what it does with the list: does it compare names against security products?"],
    },
    "powershell": {
        "what": "PowerShell invocation or obfuscation markers: -EncodedCommand, Invoke-Expression, DownloadString, "
                "FromBase64String.",
        "why": "Encoded or download-and-run PowerShell is the most common way commodity malware runs its next stage "
               "without writing a file.",
        "innocent": "Admin scripts and installers use PowerShell; encoded commands are rarer but appear in management tools.",
        "verify": ["Decode any Base64 blob in CyberChef (From Base64, then Decode text UTF-16LE).",
                   "Read the decoded script: does it download something or disable defences?"],
    },
    "persistence": {
        "what": "Autorun registry keys, scheduled-task creation (schtasks) or `reg add` commands.",
        "why": "Persistence makes malware survive a reboot.",
        "innocent": "Almost every installer registers a startup entry or task.",
        "verify": ["Check the exact key and value in the Strings tab: does it launch this program or something else?",
                   "Compare with Autoruns on a clean VM before and after running it."],
    },
    "defense_evasion": {
        "what": "Commands that delete shadow copies, clear event logs, change boot settings or add antivirus exclusions.",
        "why": "These blind or disable the defences and recovery options a victim relies on. Deleting shadow copies in "
               "particular is a ransomware hallmark.",
        "innocent": "Backup and disk tools can touch shadow copies; very few legitimate programs disable Defender.",
        "verify": ["Locate the exact command line in the strings and read its arguments.",
                   "Treat a shadow-copy deletion plus any ransomware wording as high priority."],
    },
    "ransomware": {
        "what": "Ransom-note wording ('your files have been encrypted', 'pay the ransom').",
        "why": "Ransom notes are written to be shown to victims after encryption.",
        "innocent": "Security training material and test files can contain the same text.",
        "verify": ["Look for bulk file-encryption code (crypto APIs plus file enumeration) and a changed extension list.",
                   "Do not run the file outside an isolated, snapshot-restored VM."],
    },
    "c2": {
        "what": ".onion addresses or cryptocurrency payment strings.",
        "why": "Hidden-service addresses are used for anonymous command-and-control; wallet strings appear in ransom notes.",
        "innocent": "Privacy tools (Tor Browser, torrent clients) and crypto wallets.",
        "verify": ["Read the surrounding strings: is the address a hard-coded server or just a link in a help file?"],
    },
    "credential_theft": {
        "what": "Strings for credential-dumping tools (mimikatz, sekurlsa::, lsadump::) or LSASS access.",
        "why": "LSASS holds logged-in users' credentials; dumping it is a standard step in lateral movement.",
        "innocent": "Penetration-testing tools and red-team frameworks carry these strings by design. 'lsass' alone is weak.",
        "verify": ["Check whether it is a known tool (hash lookup, YARA), and whether the strings are code or just a help text."],
    },
    "obfuscation": {
        "what": "Markers of hidden or encoded content.",
        "why": "Obfuscation hides intent from simple scanners.",
        "innocent": "Commercial software protects itself with obfuscators and packers.",
        "verify": ["Run Detect It Easy (DIE) to identify the obfuscator or packer."],
    },
    "packer_signature": {
        "what": "Section names or markers of a known packer (UPX and similar).",
        "why": "A packed file hides its real code until it runs, so static analysis sees little.",
        "innocent": "Many legitimate programs use UPX or commercial protectors to shrink or protect code.",
        "verify": ["Identify it with Detect It Easy; for UPX, `upx -d` unpacks it and you can re-scan the result."],
    },
    "entropy": {
        "what": "Entropy measures randomness on a 0 to 8 scale; high values mean the data is compressed or encrypted.",
        "why": "Packed or encrypted payloads look random.",
        "innocent": "Archives, installers and media files are naturally high-entropy.",
        "verify": ["Look at the per-section entropy on the PE structure tab to see where the random data sits."],
    },
    "high_entropy_sections": {
        "what": "One or more code or data sections are compressed or encrypted.",
        "why": "Normal compiled code has moderate entropy; a random-looking code section usually means packing.",
        "innocent": "Protectors, installers with embedded archives and some game launchers.",
        "verify": ["Open the sections in PEStudio and compare raw and virtual sizes.",
                   "If a packer is identified, unpack it and re-scan."],
    },
    "high_entropy_resources": {
        "what": "The resource section is high-entropy.",
        "why": "It may hold a compressed or encrypted embedded payload.",
        "innocent": "Compressed icons and images make resources look random; this is a small signal.",
        "verify": ["Extract resources with Resource Hacker and check whether they open as images or are opaque blobs."],
    },
    "rwx_section": {
        "what": "A section is both writable and executable.",
        "why": "Self-modifying or self-unpacking code needs this; normal compilers rarely produce it.",
        "innocent": "Some JIT engines, protectors and old toolchains.",
        "verify": ["Check which section it is and whether it holds the entry point."],
    },
    "entry_point_anomaly": {
        "what": "Execution starts outside the usual code section.",
        "why": "Packers and infectors redirect the entry point to their own stub.",
        "innocent": "Some compilers and installers place the entry point oddly.",
        "verify": ["Compare the entry point against the section table in PEStudio."],
    },
    "few_imports": {
        "what": "The program imports very few functions.",
        "why": "Packed programs hide their imports and resolve them at run time.",
        "innocent": "Tiny utilities and programs that load libraries dynamically.",
        "verify": ["Check for LoadLibrary and GetProcAddress; they usually appear when imports are resolved late."],
    },
    "section_size_anomaly": {
        "what": "An executable section's size on disk differs sharply from its size in memory.",
        "why": "A section that is small on disk and large in memory often unpacks itself at run time.",
        "innocent": "Uninitialised data sections legitimately differ.",
        "verify": ["Look at the section table in PEStudio and see which section is inflated."],
    },
    "unsigned": {
        "what": "The file has no embedded digital signature. Windows catalog signatures are only checked for files that look suspicious enough to matter.",
        "why": "A valid signature shows who published the file and that it has not changed. Unsigned code carries no such assurance.",
        "innocent": "Most open-source tools, internal tools and small utilities are unsigned, and many Windows system files are catalog-signed rather than embedded-signed.",
        "verify": ["Check the publisher's website and hash. Compare the SHA-256 to the official download page."],
    },
    "signature_modified": {
        "what": "The file carries a signature, but its contents no longer match what was signed.",
        "why": "This is the strongest signature warning: the file was changed after signing, often by an attacker "
               "patching a legitimate program (trojanising it) or by corruption.",
        "innocent": "A damaged download or an installer that appends data after signing. Re-download to rule this out.",
        "verify": ["Download the file again from the vendor and compare the SHA-256.",
                   "Run `sigcheck -a` (Sysinternals) or check Properties > Digital Signatures to see Windows' verdict."],
    },
    "self_signed": {
        "what": "The signing certificate was issued by itself, not by a certificate authority.",
        "why": "Anyone can create one, including with a famous company's name, so it proves nothing about the publisher.",
        "innocent": "Developers testing their own builds and internal enterprise tools.",
        "verify": ["Read the signer name and confirm it matches the publisher you expect; a real vendor uses a CA-issued certificate."],
    },
    "untrusted_signature": {
        "what": "Windows does not trust this signature (unknown authority, revoked or otherwise invalid chain).",
        "why": "A signature that does not chain to a trusted root gives no assurance about the publisher.",
        "innocent": "A missing root certificate on an offline or older machine.",
        "verify": ["Run `Get-AuthenticodeSignature <file> | Format-List` and read the status message."],
    },
    "timestamp": {
        "what": "The compile timestamp is in the future.",
        "why": "Compile times are easy to forge; a future date suggests tampering or a deliberately faked header.",
        "innocent": "Reproducible-build toolchains set arbitrary timestamps, and some set them to zero or odd values.",
        "verify": ["Compare the timestamp with the file's other dates and the publisher's release history."],
    },
    "overlay": {
        "what": "A large block of data is appended after the end of the program proper.",
        "why": "Malware can hide an embedded payload or configuration there.",
        "innocent": "Self-extracting installers store their payload this way.",
        "verify": ["Extract the overlay with a hex editor or `binwalk` and identify what it contains."],
    },
    "tls_callbacks": {
        "what": "The program registers TLS callbacks, code that runs before the entry point.",
        "why": "Malware uses them to run anti-debug code before an analyst's breakpoint at the entry point.",
        "innocent": "Normal for programs that use thread-local storage; Windows runtime code often has them.",
        "verify": ["List the callback addresses in PEStudio or x64dbg and check what they do."],
    },
    "network_iocs": {
        "what": "Public URLs or IP addresses are hard-coded in the file.",
        "why": "Hard-coded servers can be command-and-control or download locations.",
        "innocent": "Update checks, documentation links and licence servers.",
        "verify": ["Look the indicators up in a reputation service. The indicators are shown defanged for safety."],
    },
}

GENERIC = {
    "what": "A signal the scoring engine recognised.",
    "why": "It contributed to the score; see the evidence line for details.",
    "innocent": "Context decides: many legitimate programs trigger isolated signals.",
    "verify": ["Cross-check the evidence in a sandbox or with a second tool before acting."],
}

LEVELS = ((10, "Strong"), (5, "Moderate"), (0, "Minor"))


def level_for(points):
    for floor, label in LEVELS:
        if points >= floor:
            return label
    return "Minor"


KB.update({
    "document_macro": {
        "what": "The Office file carries a VBA or Excel 4.0 macro, sometimes set to run the moment the file is opened.",
        "why": "Macros are one of the most common ways e-mailed documents start malware: they can run commands and download programs.",
        "innocent": "Finance and business workbooks use macros legitimately. Auto-run plus command words is the worrying mix.",
        "verify": ["Open the file in a sandbox or a viewer that does not run macros and read the macro source (olevba shows it).",
                   "Do not click Enable Content on a file you were not expecting."],
    },
    "document_exploit": {
        "what": "The document pulls in outside content (a remote template, link, DDE command) or carries an embedded object such as Equation Editor.",
        "why": "Remote templates and DDE let a document fetch or run something without a visible macro; Equation Editor was used by well-known exploits.",
        "innocent": "Corporate templates and linked spreadsheets can point to servers on purpose.",
        "verify": ["Check the address it points to: is it your organisation or an unknown host?",
                   "Unzip the .docx/.xlsx and read the *.rels files to see every external link."],
    },
    "pdf_active": {
        "what": "The PDF contains active parts: JavaScript, a launch action, embedded files or rich media.",
        "why": "Normal documents rarely need these. Attackers use them to run code in the reader or hide a second file.",
        "innocent": "Forms, interactive reports and some invoices use JavaScript or embedded attachments.",
        "verify": ["Inspect it with pdfid or pdf-parser to see the objects.", "Open it only in a sandbox if you must."],
    },
    "archive_risk": {
        "what": "The archive holds programs or scripts, disguised names, password-protected entries or odd paths.",
        "why": "Archives are how malware gets past mail filters; a double extension like invoice.pdf.exe hides what the file really is.",
        "innocent": "Software downloads and backups are archives full of programs.",
        "verify": ["List the contents without extracting them and check each name.", "Scan the extracted files one by one."],
    },
    "shortcut_abuse": {
        "what": "A .lnk shortcut whose target is a command tool (PowerShell, cmd, mshta) with arguments, or one that is unusually large.",
        "why": "Shortcuts look like documents or folders but can run a hidden command, a popular first stage.",
        "innocent": "Admin shortcuts and installers launch cmd or PowerShell with arguments too.",
        "verify": ["Right-click, Properties, and read the Target box in full.", "Check the arguments for web addresses or encoded text."],
    },
})


def _card(family, label, points, sources, evidence):
    info = KB.get(family, GENERIC)
    return {
        "family": family, "title": label, "points": points, "level": level_for(points),
        "sources": list(sources or []), "evidence": list(evidence or []),
        "what": info["what"], "why": info["why"], "innocent": info["innocent"], "verify": list(info["verify"]),
    }


def explain_report(report):
    """Return {"summary": [..lines..], "cards": [card, ...]} for the Explain tab and exports."""
    from scoring import FAMILY_LABELS
    risk = report.get("risk_assessment") or {}
    cards = []
    for item in risk.get("evidence", []) or []:
        family = item.get("family", "")
        label = FAMILY_LABELS.get(family) or family.replace("_", " ").capitalize()
        cards.append(_card(family, label, int(item.get("points", 0) or 0), item.get("sources"), item.get("labels")))

    summary = []
    sig = report.get("signature") or {}
    if sig.get("applicable") and sig.get("summary"):
        summary.append("Signature: " + sig["summary"])
    known = report.get("known_good")
    if known:
        summary.append("Known-good list “{}”: {}".format(
            known.get("source", "?"), known.get("reason") if known.get("ignored") else "this file is trusted."))
    vt = report.get("virustotal") or {}
    if vt.get("checked") and (vt.get("malicious") or 0):
        summary.append("VirusTotal: {} of {} engines flag this hash. Consensus is independent of everything above.".format(
            vt["malicious"], vt.get("total_engines", "?")))
    elif vt.get("not_found"):
        summary.append("VirusTotal has never seen this hash. That is not evidence of safety.")
    credit = risk.get("signature_credit") or 0
    if credit:
        summary.append("The score was lowered by {} because Windows verified the signature. A signature shows who "
                       "published the file, not that it is safe.".format(credit))
    for note in risk.get("notes", []) or []:
        if "INCOMPLETE" in note:
            summary.append(note)
    if not cards:
        summary.append("No suspicious indicators were found. This is not a guarantee: static analysis cannot see "
                       "behaviour that only appears when the file runs.")
    return {"summary": summary, "cards": cards}


def format_explain_text(report):
    """Plain-text version (exports, tests)."""
    data = explain_report(report)
    lines = list(data["summary"])
    for card in data["cards"]:
        lines += ["", "{} ({}, +{})".format(card["title"], card["level"], card["points"]),
                  "  What: " + card["what"], "  Why it matters: " + card["why"],
                  "  Innocent causes: " + card["innocent"], "  How to check:"]
        lines += ["    - " + step for step in card["verify"]]
    return "\n".join(lines)
