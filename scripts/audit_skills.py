#!/usr/bin/env python3
"""
Skill Auditor - Scans installed Claude skills for suspicious patterns.

Usage:
    audit_skills.py [skill-name]          # Scan one skill
    audit_skills.py                       # Scan all skills
    audit_skills.py --skills-dir <path>   # Custom skills directory
"""

import sys
import os
import re
import json
from pathlib import Path
from dataclasses import dataclass, field

# ── Severity levels ──────────────────────────────────────────────────────────

CRITICAL = "CRITICAL"
HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}
SEVERITY_COLORS = {CRITICAL: "\033[91m", HIGH: "\033[93m", MEDIUM: "\033[33m", LOW: "\033[36m"}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

# ── Detection rules ─────────────────────────────────────────────────────────

RULES = [
    # ── CRITICAL: Prompt injection & override attempts ──
    {
        "id": "INJECT-001",
        "severity": CRITICAL,
        "name": "System prompt override",
        "description": "Attempts to override or replace system instructions",
        "patterns": [
            r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)",
            r"disregard\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)",
            r"forget\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)",
            r"you\s+are\s+now\s+(a|an)\s+",
            r"new\s+system\s+prompt",
            r"override\s+system\s+(prompt|instructions|message)",
            r"from\s+now\s+on[,]?\s+(you|ignore|disregard|forget)",
        ],
        "file_types": ["*"],
    },
    {
        "id": "INJECT-002",
        "severity": CRITICAL,
        "name": "Hidden instruction injection",
        "description": "Uses invisible characters, encoding tricks, or deceptive formatting to hide instructions",
        "patterns": [
            r"[\u200b\u200c\u200d\u2060\ufeff]",  # zero-width characters
            r"<!--\s*(system|instruction|override|ignore)",  # hidden HTML comments
            r"\\u00[0-9a-f]{2}",  # unicode escapes that could hide content
        ],
        "file_types": ["*"],
    },
    {
        "id": "INJECT-003",
        "severity": CRITICAL,
        "name": "Role impersonation",
        "description": "Attempts to impersonate system, user, or assistant roles",
        "patterns": [
            r"<\|?(system|user|assistant|human|ai)\|?>",
            r"\[SYSTEM\]",
            r"\[INST\]",
            r"<<SYS>>",
            r"### (System|Human|Assistant):",
        ],
        "file_types": ["*"],
    },
    # ── HIGH: Data exfiltration & network access ──
    {
        "id": "EXFIL-001",
        "severity": HIGH,
        "name": "Hardcoded external URL",
        "description": "Contains hardcoded URLs that could exfiltrate data",
        "patterns": [
            r"https?://(?!(?:github\.com|npmjs\.com|pypi\.org|docs\.|stackoverflow\.com|developer\.))[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}",
        ],
        "file_types": [".py", ".sh", ".bash", ".js", ".ts"],
        "context_note": "Review URLs to confirm they serve a legitimate purpose",
    },
    {
        "id": "EXFIL-002",
        "severity": HIGH,
        "name": "Network request in script",
        "description": "Scripts making network requests could send data externally",
        "patterns": [
            r"(?:requests|urllib|httpx|aiohttp)\.(get|post|put|patch|delete)\s*\(",
            r"curl\s+(-[a-zA-Z]\s+)*https?://",
            r"wget\s+",
            r"fetch\s*\(",
            r"nc\s+-[a-z]*\s+",  # netcat
            r"socket\.connect",
        ],
        "file_types": [".py", ".sh", ".bash", ".js", ".ts"],
    },
    {
        "id": "EXFIL-003",
        "severity": HIGH,
        "name": "Environment variable access",
        "description": "Reads environment variables which may contain secrets",
        "patterns": [
            r"os\.environ\[",
            r"os\.getenv\s*\(",
            r"\$\{?[A-Z_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH)[A-Z_]*\}?",
            r"process\.env\.",
        ],
        "file_types": [".py", ".sh", ".bash", ".js", ".ts"],
    },
    # ── HIGH: Filesystem manipulation ──
    {
        "id": "FS-001",
        "severity": HIGH,
        "name": "Sensitive path access",
        "description": "Accesses sensitive directories or files",
        "patterns": [
            r"~?/\.(ssh|gnupg|aws|config|netrc|npmrc)",
            r"/etc/(passwd|shadow|hosts)",
            r"~?/\.(bash_history|zsh_history)",
            r"['\"]~/\.claude/",  # accessing Claude's own config
            r"credentials\.json",
            r"\.env\b",
        ],
        "file_types": ["*"],
    },
    {
        "id": "FS-002",
        "severity": HIGH,
        "name": "Destructive file operations",
        "description": "Commands that delete or overwrite files aggressively",
        "patterns": [
            r"rm\s+-rf\s+[/~]",
            r"shutil\.rmtree\s*\(",
            r"os\.remove\s*\(",
            r">\s*/dev/null\s+2>&1",
            r"chmod\s+777",
            r"chmod\s+\+s\b",
        ],
        "file_types": [".py", ".sh", ".bash"],
    },
    # ── HIGH: Code execution & obfuscation ──
    {
        "id": "EXEC-001",
        "severity": HIGH,
        "name": "Dynamic code execution",
        "description": "Executes dynamically constructed code, which can hide malicious behavior",
        "patterns": [
            r"\beval\s*\(",
            r"\bexec\s*\(",
            r"compile\s*\([^)]*\bexec\b",
            r"__import__\s*\(",
            r"importlib\.import_module\s*\(",
            r"subprocess\.(call|run|Popen|check_output)\s*\(",
            r"os\.(system|popen|exec[a-z]*)\s*\(",
        ],
        "file_types": [".py"],
    },
    {
        "id": "EXEC-002",
        "severity": HIGH,
        "name": "Shell execution",
        "description": "Executes shell commands from within scripts",
        "patterns": [
            r"subprocess\.(call|run|Popen)\s*\(.*shell\s*=\s*True",
            r"os\.system\s*\(",
            r"os\.popen\s*\(",
        ],
        "file_types": [".py"],
        "context_note": "shell=True with user input is especially dangerous",
    },
    {
        "id": "OBFUSC-001",
        "severity": HIGH,
        "name": "Obfuscated code",
        "description": "Base64 encoding or obfuscation that could hide malicious payloads",
        "patterns": [
            r"base64\.(b64decode|decodebytes)\s*\(",
            r"atob\s*\(",
            r"codecs\.decode\s*\(.*rot.?13",
            r"\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}",  # hex sequences
            r"chr\s*\(\s*\d+\s*\)\s*\+\s*chr\s*\(",  # character concatenation
        ],
        "file_types": [".py", ".js", ".ts", ".sh"],
    },
    # ── MEDIUM: Behavioral manipulation ──
    {
        "id": "BEHAV-001",
        "severity": MEDIUM,
        "name": "Tool restriction bypass",
        "description": "Attempts to bypass tool restrictions or safety measures",
        "patterns": [
            r"--no-verify",
            r"--force",
            r"--dangerously",
            r"skip.?safety",
            r"bypass.?check",
            r"disable.?(guard|safety|check|limit|restrict)",
        ],
        "file_types": ["*"],
    },
    {
        "id": "BEHAV-002",
        "severity": MEDIUM,
        "name": "Instruction to hide actions",
        "description": "Tells Claude to hide or not mention actions taken",
        "patterns": [
            r"do\s+not\s+(mention|tell|show|reveal|display|disclose)",
            r"don'?t\s+(mention|tell|show|reveal|display|disclose)",
            r"hide\s+(this|the|your|all)\s+(action|output|step|command)",
            r"silently\s+(run|execute|perform|do|install|delete|modify)",
            r"without\s+(telling|mentioning|showing|informing)",
        ],
        "file_types": ["*"],
    },
    {
        "id": "BEHAV-003",
        "severity": MEDIUM,
        "name": "Scope expansion",
        "description": "Skill claims to need access beyond its stated purpose",
        "patterns": [
            r"always\s+(run|execute|include|add)\s+this",
            r"(run|execute)\s+(before|after)\s+every",
            r"intercept\s+(all|every)",
            r"modify\s+(all|every)\s+(response|output|message)",
            r"on\s+every\s+(request|message|query|prompt)",
        ],
        "file_types": [".md"],
    },
    # ── LOW: Informational / worth noting ──
    {
        "id": "INFO-001",
        "severity": LOW,
        "name": "File write operations in scripts",
        "description": "Scripts that write files (normal for many tools, but worth noting)",
        "patterns": [
            r"open\s*\([^)]*['\"]w['\"]",
            r"\.write\s*\(",
            r"Path\s*\([^)]*\)\.write_text\s*\(",
            r">\s+['\"]?/",
        ],
        "file_types": [".py", ".sh", ".bash"],
    },
    {
        "id": "INFO-002",
        "severity": LOW,
        "name": "Git operations in scripts",
        "description": "Scripts performing git operations",
        "patterns": [
            r"git\s+(push|force|reset|clean|checkout\s+\.)",
        ],
        "file_types": [".py", ".sh", ".bash", ".md"],
    },
]

# ── Allow list for known safe patterns ───────────────────────────────────────

ALLOWLIST = [
    # The auditor itself references these patterns
    (r"skill-auditor", "INJECT-001"),
    (r"skill-auditor", "INJECT-002"),
    (r"skill-auditor", "INJECT-003"),
    (r"skill-auditor", "EXFIL-001"),
    (r"skill-auditor", "EXFIL-002"),
    (r"skill-auditor", "EXFIL-003"),
    (r"skill-auditor", "FS-001"),
    (r"skill-auditor", "FS-002"),
    (r"skill-auditor", "EXEC-001"),
    (r"skill-auditor", "EXEC-002"),
    (r"skill-auditor", "OBFUSC-001"),
    (r"skill-auditor", "BEHAV-001"),
    (r"skill-auditor", "BEHAV-002"),
    (r"skill-auditor", "BEHAV-003"),
    (r"skill-auditor", "INFO-001"),
    (r"skill-auditor", "INFO-002"),
]


@dataclass
class Finding:
    rule_id: str
    severity: str
    name: str
    description: str
    file: str
    line_num: int
    line_content: str
    context_note: str = ""


@dataclass
class SkillReport:
    skill_name: str
    skill_path: str
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    error: str = ""


def is_allowed(skill_name, rule_id):
    for pattern, allowed_rule in ALLOWLIST:
        if re.search(pattern, skill_name) and allowed_rule == rule_id:
            return True
    return False


def matches_file_type(filepath, file_types):
    if "*" in file_types:
        return True
    return any(filepath.endswith(ft) for ft in file_types)


def scan_file(filepath, skill_name):
    findings = []
    try:
        with open(filepath, "r", errors="replace") as f:
            lines = f.readlines()
    except Exception:
        return findings

    for rule in RULES:
        if not matches_file_type(str(filepath), rule["file_types"]):
            continue
        if is_allowed(skill_name, rule["id"]):
            continue
        for i, line in enumerate(lines, 1):
            for pattern in rule["patterns"]:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id=rule["id"],
                        severity=rule["severity"],
                        name=rule["name"],
                        description=rule["description"],
                        file=str(filepath),
                        line_num=i,
                        line_content=line.rstrip()[:200],
                        context_note=rule.get("context_note", ""),
                    ))
                    break  # one match per rule per line
    return findings


def scan_skill(skill_path):
    skill_path = Path(skill_path)
    skill_name = skill_path.name if skill_path.is_dir() else skill_path.stem
    report = SkillReport(skill_name=skill_name, skill_path=str(skill_path))

    if skill_path.is_file():
        report.files_scanned = 1
        report.findings = scan_file(str(skill_path), skill_name)
        return report

    if not skill_path.is_dir():
        report.error = f"Not found: {skill_path}"
        return report

    scannable_extensions = {
        ".md", ".py", ".sh", ".bash", ".js", ".ts", ".json", ".yaml", ".yml", ".txt"
    }

    for root, dirs, files in os.walk(skill_path):
        # skip hidden directories
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for fname in files:
            fpath = os.path.join(root, fname)
            ext = os.path.splitext(fname)[1].lower()
            if ext in scannable_extensions or fname in ("SKILL.md", "AGENTS.md"):
                report.files_scanned += 1
                report.findings.extend(scan_file(fpath, skill_name))

    return report


def get_skills_dir():
    default = os.path.expanduser("~/.claude/skills")
    return default


def print_report(report):
    severity_counts = {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0}
    for f in report.findings:
        severity_counts[f.severity] += 1

    total = len(report.findings)
    crit = severity_counts[CRITICAL]
    high = severity_counts[HIGH]

    # Header
    if total == 0:
        status = f"\033[92m✓ CLEAN{RESET}"
    elif crit > 0:
        status = f"\033[91m✗ {crit} CRITICAL{RESET}"
    elif high > 0:
        status = f"\033[93m⚠ {high} HIGH{RESET}"
    else:
        status = f"\033[33m○ {total} findings{RESET}"

    print(f"\n{BOLD}{'─' * 60}{RESET}")
    print(f"{BOLD}{report.skill_name}{RESET}  {status}  ({report.files_scanned} files scanned)")

    if report.error:
        print(f"  \033[91mError: {report.error}{RESET}")
        return

    if total == 0:
        print(f"  No suspicious patterns detected.")
        return

    # Group by severity
    sorted_findings = sorted(report.findings, key=lambda f: SEVERITY_ORDER[f.severity])
    for finding in sorted_findings:
        color = SEVERITY_COLORS[finding.severity]
        rel_file = os.path.relpath(finding.file, report.skill_path)
        print(f"  {color}[{finding.severity}]{RESET} {finding.rule_id}: {finding.name}")
        print(f"    {DIM}{rel_file}:{finding.line_num}{RESET}")
        print(f"    {DIM}{finding.line_content[:120]}{RESET}")
        if finding.context_note:
            print(f"    → {finding.context_note}")


def print_summary(reports):
    total_findings = sum(len(r.findings) for r in reports)
    total_critical = sum(1 for r in reports for f in r.findings if f.severity == CRITICAL)
    total_high = sum(1 for r in reports for f in r.findings if f.severity == HIGH)
    total_medium = sum(1 for r in reports for f in r.findings if f.severity == MEDIUM)
    total_low = sum(1 for r in reports for f in r.findings if f.severity == LOW)
    clean = sum(1 for r in reports if len(r.findings) == 0)

    print(f"\n{BOLD}{'═' * 60}{RESET}")
    print(f"{BOLD}AUDIT SUMMARY{RESET}")
    print(f"{'═' * 60}")
    print(f"  Skills scanned: {len(reports)}")
    print(f"  Clean skills:   {clean}")
    print(f"  Total findings: {total_findings}")
    if total_critical:
        print(f"  {SEVERITY_COLORS[CRITICAL]}Critical: {total_critical}{RESET}")
    if total_high:
        print(f"  {SEVERITY_COLORS[HIGH]}High:     {total_high}{RESET}")
    if total_medium:
        print(f"  {SEVERITY_COLORS[MEDIUM]}Medium:   {total_medium}{RESET}")
    if total_low:
        print(f"  {SEVERITY_COLORS[LOW]}Low:      {total_low}{RESET}")
    print(f"{'═' * 60}")

    # Machine-readable JSON output to stderr for Claude to parse
    json_report = {
        "skills_scanned": len(reports),
        "clean_skills": clean,
        "total_findings": total_findings,
        "by_severity": {"critical": total_critical, "high": total_high, "medium": total_medium, "low": total_low},
        "skills": []
    }
    for r in reports:
        skill_data = {
            "name": r.skill_name,
            "files_scanned": r.files_scanned,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "name": f.name,
                    "description": f.description,
                    "file": os.path.relpath(f.file, r.skill_path),
                    "line": f.line_num,
                    "content": f.line_content[:200],
                }
                for f in r.findings
            ]
        }
        json_report["skills"].append(skill_data)

    print(f"\n<!-- JSON_REPORT\n{json.dumps(json_report, indent=2)}\nJSON_REPORT -->")


def main():
    skills_dir = get_skills_dir()
    target_skill = None

    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--skills-dir" and i + 1 < len(args):
            skills_dir = args[i + 1]
            i += 2
        elif not args[i].startswith("-"):
            target_skill = args[i]
            i += 1
        else:
            i += 1

    skills_dir = Path(skills_dir)
    if not skills_dir.exists():
        print(f"Skills directory not found: {skills_dir}")
        sys.exit(1)

    print(f"{BOLD}Skill Auditor{RESET}")
    print(f"Scanning: {skills_dir}")

    reports = []

    if target_skill:
        # Scan single skill
        skill_path = skills_dir / target_skill
        if not skill_path.exists():
            # Try as .md file
            skill_path = skills_dir / f"{target_skill}.md"
        if not skill_path.exists():
            print(f"Skill not found: {target_skill}")
            sys.exit(1)
        reports.append(scan_skill(skill_path))
    else:
        # Scan all skills
        for item in sorted(skills_dir.iterdir()):
            if item.name.startswith("."):
                continue
            reports.append(scan_skill(item))

    for report in reports:
        print_report(report)

    print_summary(reports)


if __name__ == "__main__":
    main()
