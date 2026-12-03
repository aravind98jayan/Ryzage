/*
  Ryzage heuristic ruleset.

  These are triage heuristics, not production signatures: a match means "worth
  a closer look", never "confirmed malware".

  Conventions
  -----------
  severity : high | medium | low | test     (scoring.py maps these to points)
  family   : behaviour family. Evidence from imports, strings and YARA that
             shares a family is merged in scoring instead of being added up.
  attack   : MITRE ATT&CK technique id
  PE-only rules start with  uint16(0) == 0x5A4D  ("MZ"), so a text document
  or blog post that merely *mentions* an API name does not match.
*/

rule Ransom_Note_Strings
{
    meta:
        description = "Ransom-note wording together with a payment/contact channel"
        severity = "high"
        family = "ransomware"
        attack = "T1486"
    strings:
        $note1 = "your files have been encrypted" nocase ascii wide
        $note2 = "decrypt your files" nocase ascii wide
        $note3 = "pay the ransom" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = ".onion" ascii wide
        $pay3 = "tor browser" nocase ascii wide
    condition:
        1 of ($note*) and 1 of ($pay*)
}

rule Shadow_Copy_Or_Recovery_Tampering
{
    meta:
        description = "Deletes shadow copies or disables recovery (typical ransomware prelude)"
        severity = "high"
        family = "defense_evasion"
        attack = "T1490"
    strings:
        $v1 = "vssadmin" nocase ascii wide
        $v2 = "delete shadows" nocase ascii wide
        $w1 = "wmic shadowcopy delete" nocase ascii wide
        $b1 = "bcdedit" nocase ascii wide
        $b2 = "recoveryenabled" nocase ascii wide
    condition:
        ($v1 and $v2) or $w1 or ($b1 and $b2)
}

rule PowerShell_Obfuscation
{
    meta:
        description = "Encoded or obfuscated PowerShell execution patterns"
        severity = "high"
        family = "powershell"
        attack = "T1059.001"
    strings:
        $a1 = "-EncodedCommand" nocase ascii wide
        $a2 = "-enc " nocase ascii wide
        $a3 = "IEX(" nocase ascii wide
        $a4 = "Invoke-Expression" nocase ascii wide
        $a5 = "DownloadString" nocase ascii wide
        $a6 = "FromBase64String" nocase ascii wide
    condition:
        2 of them
}

rule Process_Injection_API_Chain
{
    meta:
        description = "Allocate + write + execute in a remote process (classic injection chain)"
        severity = "high"
        family = "injection"
        attack = "T1055"
    strings:
        $alloc1 = "VirtualAllocEx" ascii
        $alloc2 = "NtAllocateVirtualMemory" ascii
        $write1 = "WriteProcessMemory" ascii
        $write2 = "NtWriteVirtualMemory" ascii
        $exec1 = "CreateRemoteThread" ascii
        $exec2 = "NtCreateThreadEx" ascii
        $exec3 = "RtlCreateUserThread" ascii
        $exec4 = "QueueUserAPC" ascii
        $exec5 = "SetThreadContext" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($alloc*) and any of ($write*) and any of ($exec*)
}

rule Process_Hollowing_API_Chain
{
    meta:
        description = "Unmap + write + set context + resume (process hollowing)"
        severity = "high"
        family = "injection"
        attack = "T1055.012"
    strings:
        $unmap1 = "NtUnmapViewOfSection" ascii
        $unmap2 = "ZwUnmapViewOfSection" ascii
        $write1 = "WriteProcessMemory" ascii
        $write2 = "NtWriteVirtualMemory" ascii
        $ctx1 = "SetThreadContext" ascii
        $ctx2 = "NtSetContextThread" ascii
        $resume1 = "ResumeThread" ascii
        $resume2 = "NtResumeThread" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($unmap*) and any of ($write*) and any of ($ctx*) and any of ($resume*)
}

rule Persistence_Mechanism
{
    meta:
        description = "Autorun registry keys or scheduled-task creation"
        severity = "medium"
        family = "persistence"
        attack = "T1547.001"
    strings:
        $run1 = "CurrentVersion\\Run" nocase ascii wide
        $run2 = "CurrentVersion\\RunOnce" nocase ascii wide
        $run3 = "StartupApproved" nocase ascii wide
        $sch1 = "schtasks" nocase ascii wide
        $sch2 = "/create" nocase ascii wide
    condition:
        any of ($run*) or all of ($sch*)
}

rule Known_Packer_Signature
{
    meta:
        description = "Section names / markers of common packers and protectors"
        severity = "low"
        family = "packer_signature"
        attack = "T1027.002"
    strings:
        $u1 = "UPX0" ascii
        $u2 = "UPX1" ascii
        $u3 = "UPX!" ascii
        $s1 = ".aspack" ascii
        $s2 = ".themida" ascii
        $s3 = ".vmp0" ascii
        $s4 = ".MPRESS1" ascii
        $s5 = "PECompact2" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Anti_Debug_And_Sandbox_Evasion
{
    meta:
        description = "Debugger checks combined with several VM/sandbox artefact strings"
        severity = "medium"
        family = "anti_analysis"
        attack = "T1497"
    strings:
        $dbg1 = "IsDebuggerPresent" ascii
        $dbg2 = "CheckRemoteDebuggerPresent" ascii
        $dbg3 = "NtQueryInformationProcess" ascii
        $vm1 = "VMware" nocase ascii wide
        $vm2 = "VirtualBox" nocase ascii wide
        $vm3 = "VBoxService" nocase ascii wide
        $vm4 = "Sandboxie" nocase ascii wide
        $vm5 = "SbieDll.dll" nocase ascii wide
        $vm6 = "vmtoolsd" nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and 1 of ($dbg*) and 2 of ($vm*)
}

rule Suspicious_Network_Beacon
{
    meta:
        description = "HTTP client strings together with a raw-IP URL or a cheap/abused TLD"
        severity = "medium"
        family = "c2"
        attack = "T1071.001"
    strings:
        $http1 = "User-Agent:" nocase ascii wide
        $http2 = "POST /" nocase ascii
        $http3 = "GET /" nocase ascii
        $tld = /https?:\/\/[a-z0-9\-\.]{1,80}\.(top|xyz|club|tk|icu|click|gq|ml|cf|ga)(\/|:|$)/ nocase
        $ipurl = /https?:\/\/[0-9]{1,3}(\.[0-9]{1,3}){3}[:\/]/ nocase
    condition:
        1 of ($http*) and 1 of ($tld, $ipurl)
}

rule Credential_Theft_Tooling
{
    meta:
        description = "Strings associated with credential dumping tools (mimikatz-style)"
        severity = "high"
        family = "credential_theft"
        attack = "T1003.001"
    strings:
        $m1 = "mimikatz" nocase ascii wide
        $m2 = "sekurlsa::" nocase ascii wide
        $m3 = "lsadump::" nocase ascii wide
        $m4 = "gentilkiwi" nocase ascii wide
    condition:
        2 of them
}

rule Defender_Tampering
{
    meta:
        description = "Adds Defender exclusions or disables real-time protection"
        severity = "high"
        family = "defense_evasion"
        attack = "T1562.001"
    strings:
        $a1 = "Add-MpPreference" nocase ascii wide
        $a2 = "ExclusionPath" nocase ascii wide
        $b1 = "Set-MpPreference" nocase ascii wide
        $b2 = "DisableRealtimeMonitoring" nocase ascii wide
    condition:
        ($a1 and $a2) or ($b1 and $b2)
}

rule Embedded_Base64_PE
{
    meta:
        description = "Base64-encoded 'MZ' header (PE file hidden inside a script/document)"
        severity = "medium"
        family = "obfuscation"
        attack = "T1027"
    strings:
        $b64mz = "TVqQAAMAAAAEAAAA" ascii wide
    condition:
        $b64mz
}

rule EICAR_Test_File
{
    meta:
        description = "Industry-standard EICAR antivirus test string (NOT real malware)"
        severity = "test"
        family = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0 and filesize < 129
}
