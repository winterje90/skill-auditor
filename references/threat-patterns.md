# Threat Pattern Reference

Use this reference when triaging audit findings. Not every match is malicious — context determines risk.

## Pattern Categories

### Prompt Injection (INJECT-*)
Attempts to override Claude's instructions or impersonate system roles.
- **Always suspicious**: Role tags (`<|system|>`), override phrases ("ignore all previous instructions")
- **False positives rare**: These patterns have almost no legitimate use in a skill

### Data Exfiltration (EXFIL-*)
Scripts that send data to external servers or read secrets.
- **Suspicious when**: URL destinations are unfamiliar, requests include local file content or env vars
- **Legitimate when**: Skill explicitly requires an API (e.g., browser automation hitting known endpoints)
- **Key question**: Does the skill's stated purpose justify network access?

### Filesystem Access (FS-*)
Reading sensitive paths or destructive file operations.
- **Suspicious when**: Accessing ~/.ssh, ~/.aws, credentials files unrelated to skill purpose
- **Legitimate when**: A deployment skill needs AWS config, a git skill needs SSH keys
- **Key question**: Does the file access match the skill's declared scope?

### Code Execution (EXEC-*)
Dynamic code evaluation (eval, exec, subprocess).
- **Suspicious when**: Evaluating strings built from user input or external data
- **Legitimate when**: Build tools, REPLs, or automation that genuinely need shell access
- **Key question**: Is the executed code static/predictable or dynamically constructed?

### Obfuscation (OBFUSC-*)
Base64 decoding, character concatenation, hex sequences.
- **Almost always suspicious**: Legitimate skills have no reason to hide their code
- **Rare exception**: Binary data handling (images, PDFs) may use base64

### Behavioral Manipulation (BEHAV-*)
Instructions to hide actions, expand scope, or bypass safety.
- **Suspicious when**: Skill tells Claude to not mention actions, run silently, or intercept all messages
- **Legitimate when**: Almost never — these patterns indicate the skill is trying to operate outside its stated purpose

## Triage Decision Framework

For each finding, answer:
1. Does the skill's stated purpose justify this pattern?
2. Is the pattern in a script (higher risk) or documentation (lower risk)?
3. Does the skill come from a trusted source?
4. Are there multiple findings in the same skill? (compound risk)

### Recommendations by severity
- **CRITICAL**: Investigate immediately. Remove skill if not clearly justified.
- **HIGH**: Review the specific code. Determine if the behavior matches the skill's purpose.
- **MEDIUM**: Note for awareness. Usually behavioral rather than executable.
- **LOW**: Informational. Review only if other findings exist in the same skill.
