"""Windows threat detection content.

The Windows adapter normalises an event; this module decides whether that
event is, on its own, a security finding — a malicious PowerShell command, a
credential-dumping tool, a trojan dropped into a user folder, a persistence
key being written. Keeping the content here, apart from the parsing, lets it
grow and be tested without touching the adapter.

Each inspector returns the single strongest Signal for an event, or None. The
patterns are deliberately specific and MITRE-tagged: they target known attack
techniques, not ordinary administration, so an alert means something. A team
can always add its own rules on top through the detection-rules API; this is
the floor every Windows host gets for free.
"""

from __future__ import annotations

import re

from app.services.ingestion.base import Signal

# Severity scale matches the rest of SEER: 5 critical, 4 high, 3 medium.
_CRIT, _HIGH, _MED = 5, 4, 3


# --- process command line (Sysmon Event ID 1) -------------------------------
#
# (pattern, rule, human title, severity, MITRE technique). Order matters only
# in that the first match wins, so the most serious patterns come first.

_COMMAND_RULES: list[tuple[re.Pattern, str, str, int, str]] = [
    # Ransomware / destruction of recovery.
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.I),
     "shadow_copy_deletion", "Shadow copies deleted (ransomware behaviour)", _CRIT, "T1490"),
    (re.compile(r"wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)", re.I),
     "backup_deletion", "Windows backup deleted", _CRIT, "T1490"),
    (re.compile(r"bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", re.I),
     "recovery_disabled", "Windows recovery disabled (ransomware behaviour)", _CRIT, "T1490"),

    # Credential theft.
    (re.compile(r"mimikatz|sekurlsa::|lsadump::|kerberos::|invoke-mimikatz", re.I),
     "credential_dumping_tool", "Credential dumping tool executed", _CRIT, "T1003"),
    (re.compile(r"(procdump.*lsass|comsvcs\.dll.*minidump|rundll32.*comsvcs.*#?\+?24)", re.I),
     "lsass_dump", "LSASS memory dump attempted", _CRIT, "T1003.001"),
    (re.compile(r"reg(\.exe)?\s+save\s+hk(lm|ey_local_machine)\\?\s*\\?(sam|system|security)", re.I),
     "sam_hive_dump", "SAM/SYSTEM registry hive exported", _CRIT, "T1003.002"),
    (re.compile(r"ntdsutil|ntds\.dit", re.I),
     "ntds_extraction", "Active Directory database access attempted", _CRIT, "T1003.003"),

    # PowerShell abuse. An AMSI bypass or in-memory loader is critical; the
    # download cradles and encoded/hidden runs are high.
    (re.compile(r"amsiinitfailed|amsiutils|\[ref\]\.assembly\.gettype\(\s*['\"]system\.management\.automation", re.I),
     "amsi_bypass", "PowerShell AMSI/defence bypass", _CRIT, "T1562.001"),
    (re.compile(r"(reflection\.assembly|\[reflection\.assembly\]|virtualalloc|\[dllimport).{0,40}(load|memcpy|createthread)", re.I),
     "reflective_load", "In-memory code loading via PowerShell", _CRIT, "T1620"),
    (re.compile(r"(iex|invoke-expression)\b.{0,80}(downloadstring|downloaddata|net\.webclient|invoke-webrequest|invoke-restmethod|iwr\b)", re.I),
     "powershell_download_cradle", "PowerShell download-and-run cradle", _HIGH, "T1059.001"),
    (re.compile(r"(new-object\s+net\.webclient).{0,60}downloadfile", re.I),
     "powershell_download_cradle", "PowerShell downloaded a file to disk", _HIGH, "T1105"),
    (re.compile(r"powershell.*\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I),
     "encoded_powershell", "Encoded PowerShell command executed", _HIGH, "T1059.001"),
    (re.compile(r"powershell.*-(nop|noprofile).{0,40}-(w|windowstyle)\s+hidden|powershell.*-(w|windowstyle)\s+hidden.{0,40}-(nop|noprofile)", re.I),
     "hidden_powershell", "Hidden-window PowerShell execution", _HIGH, "T1564.003"),
    (re.compile(r"frombase64string|-join.{0,20}\[char\]|\$env:comspec.{0,20}iex", re.I),
     "obfuscated_powershell", "Obfuscated PowerShell command", _HIGH, "T1027"),

    # Living-off-the-land download / execution.
    (re.compile(r"certutil.*-(urlcache|decode|f).*-(f|urlcache)|certutil.*-urlcache", re.I),
     "certutil_download", "certutil used to download or decode a file", _HIGH, "T1105"),
    (re.compile(r"bitsadmin(\.exe)?\s+.*/(transfer|addfile|create)", re.I),
     "bitsadmin_transfer", "bitsadmin used to transfer a file", _HIGH, "T1197"),
    (re.compile(r"mshta(\.exe)?\s+.*(http|javascript:|vbscript:)", re.I),
     "mshta_remote", "mshta ran remote or script content", _HIGH, "T1218.005"),
    (re.compile(r"regsvr32(\.exe)?\s+.*(/i:http|scrobj\.dll)", re.I),
     "squiblydoo", "regsvr32 loaded a remote scriptlet (squiblydoo)", _HIGH, "T1218.010"),
    (re.compile(r"rundll32(\.exe)?\s+.*(javascript:|\.dll\s*,\s*#?\d|url\.dll.*openurl)", re.I),
     "rundll32_abuse", "rundll32 used to run script or an ordinal export", _HIGH, "T1218.011"),
    (re.compile(r"wmic(\.exe)?\s+.*process\s+call\s+create", re.I),
     "wmic_exec", "Process launched via WMIC", _HIGH, "T1047"),
    (re.compile(r"(psexec|paexec|psexesvc)\b|\\\\.*-s\s+cmd", re.I),
     "psexec_exec", "Remote execution tool (PsExec-style) used", _HIGH, "T1569.002"),
    (re.compile(r"\b(nc|ncat|netcat)\b.*-(e|c)\b|\b(powercat)\b", re.I),
     "reverse_shell_tool", "Reverse-shell tool executed", _HIGH, "T1059"),

    # Defence evasion / tampering.
    (re.compile(r"wevtutil(\.exe)?\s+cl\s|clear-eventlog|remove-eventlog", re.I),
     "event_log_cleared_cli", "Event log cleared from the command line", _CRIT, "T1070.001"),
    (re.compile(r"(netsh\s+advfirewall\s+set\s+.*state\s+off|set-mppreference\s+-disable|add-mppreference\s+-exclusionpath)", re.I),
     "security_tool_tampering", "Security control disabled or excluded", _HIGH, "T1562.001"),
    (re.compile(r"fsutil(\.exe)?\s+usn\s+deletejournal", re.I),
     "usn_journal_deleted", "USN change journal deleted", _HIGH, "T1070"),

    # Persistence set up from the command line.
    (re.compile(r"schtasks(\.exe)?\s+/create\b", re.I),
     "scheduled_task_created", "Scheduled task created", _MED, "T1053.005"),
    (re.compile(r"\bsc(\.exe)?\s+create\b|new-service\b", re.I),
     "service_created_cli", "New service created from the command line", _MED, "T1543.003"),
    (re.compile(r"reg(\.exe)?\s+add\s+.*\\currentversion\\run", re.I),
     "run_key_set_cli", "Autorun registry key set from the command line", _HIGH, "T1547.001"),
]

# Interpreters that are suspicious when launched by an Office or browser
# process — the classic "document ran a macro that ran a shell" chain.
_SHELL_IMAGES = re.compile(
    r"\\(powershell|powershell_ise|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)\.exe$",
    re.I,
)
_OFFICE_PARENTS = re.compile(
    r"\\(winword|excel|powerpnt|outlook|msaccess|onenote|visio|mspub|"
    r"acrobat|acrord32)\.exe$",
    re.I,
)


def inspect_process(image: str | None, command_line: str | None,
                    parent_image: str | None, hostname: str | None) -> Signal | None:
    """The strongest finding for a process-creation event, or None."""
    command_line = command_line or ""
    image = image or ""
    where = f" on {hostname}" if hostname else ""

    for pattern, rule, title, severity, technique in _COMMAND_RULES:
        if pattern.search(command_line) or pattern.search(image):
            return Signal(rule=rule, title=f"{title}{where}",
                          severity=severity, mitre_techniques=[technique])

    # An Office or PDF app spawning a script interpreter is a strong macro /
    # exploit indicator even when the command line itself looks ordinary.
    if parent_image and _OFFICE_PARENTS.search(parent_image) and _SHELL_IMAGES.search(image):
        parent = parent_image.rsplit("\\", 1)[-1]
        child = image.rsplit("\\", 1)[-1]
        return Signal(
            rule="office_spawned_shell",
            title=f"{parent} launched {child}{where}",
            severity=_HIGH,
            mitre_techniques=["T1566.001"],
        )

    return None


# --- dropped files (Sysmon Event ID 11) -------------------------------------

# Folders a program should not normally be writing executables or scripts to.
_SUSPECT_DIRS = re.compile(
    r"\\(temp|tmp|appdata\\local\\temp|appdata\\roaming|downloads|"
    r"public|programdata|windows\\temp|users\\public|\$recycle\.bin)\\",
    re.I,
)
_STARTUP_DIR = re.compile(r"\\start menu\\programs\\startup\\", re.I)
_EXEC_SUFFIX = re.compile(
    r"\.(exe|dll|scr|com|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|jar|hta|lnk|wsf)$",
    re.I,
)
# A file pretending to be a document by burying the real extension.
_DOUBLE_EXT = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|txt|jpg|jpeg|png|zip)\s*\.(exe|scr|com|pif|bat|cmd|js|vbs|hta|lnk)$",
    re.I,
)


def inspect_file(target_filename: str | None, image: str | None,
                 hostname: str | None) -> Signal | None:
    """A file written to a place or with a name that fits malware delivery."""
    name = target_filename or ""

    if not name:
        return None

    where = f" on {hostname}" if hostname else ""

    if _DOUBLE_EXT.search(name):
        return Signal(
            rule="masqueraded_file_dropped",
            title=f"File with a disguised double extension written{where}",
            severity=_HIGH,
            mitre_techniques=["T1036.007"],
        )

    if _STARTUP_DIR.search(name) and _EXEC_SUFFIX.search(name):
        return Signal(
            rule="startup_folder_payload",
            title=f"Executable placed in the Startup folder{where}",
            severity=_HIGH,
            mitre_techniques=["T1547.001"],
        )

    if _SUSPECT_DIRS.search(name) and _EXEC_SUFFIX.search(name):
        return Signal(
            rule="suspicious_file_drop",
            title=f"Executable or script dropped in a user/temp folder{where}",
            severity=_MED,
            mitre_techniques=["T1105"],
        )

    return None


# --- persistence in the registry (Sysmon Event ID 12/13) --------------------

_REGISTRY_RULES: list[tuple[re.Pattern, str, str, int, str]] = [
    (re.compile(r"\\currentversion\\run(once)?\\", re.I),
     "run_key_persistence", "Autorun registry key set", _HIGH, "T1547.001"),
    (re.compile(r"\\winlogon\\(shell|userinit)", re.I),
     "winlogon_persistence", "Winlogon Shell/Userinit changed", _CRIT, "T1547.004"),
    (re.compile(r"\\windows\\currentversion\\(explorer\\run|runservices)", re.I),
     "run_key_persistence", "Autorun service key set", _HIGH, "T1547.001"),
    (re.compile(r"appinit_dlls|appcertdlls", re.I),
     "appinit_persistence", "AppInit/AppCert DLL registered", _CRIT, "T1546.010"),
    (re.compile(r"\\image file execution options\\.*\\debugger", re.I),
     "ifeo_hijack", "Image File Execution Options debugger set", _CRIT, "T1546.012"),
    (re.compile(r"\\services\\.*\\(imagepath|servicedll)", re.I),
     "service_registry_persistence", "Service image path written in the registry", _MED, "T1543.003"),
]


def inspect_registry(target_object: str | None, details: str | None,
                     hostname: str | None) -> Signal | None:
    """A registry write to a known persistence or hijack location."""
    target = target_object or ""

    if not target:
        return None

    where = f" on {hostname}" if hostname else ""

    for pattern, rule, title, severity, technique in _REGISTRY_RULES:
        if pattern.search(target):
            return Signal(rule=rule, title=f"{title}{where}",
                          severity=severity, mitre_techniques=[technique])

    return None
