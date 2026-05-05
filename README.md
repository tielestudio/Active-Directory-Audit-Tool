<div align="center">

**Fast LDAP · DNS · BloodHound JSON correlation for AD security audits**

[![Python](https://img.shields.io/badge/Python-3.9%2B-0d1117?style=flat-square&logo=python&logoColor=4af626)](https://python.org)
[![LDAP](https://img.shields.io/badge/LDAP-NTLM_Auth-0d1117?style=flat-square&logoColor=4af626)](.)
[![DNS](https://img.shields.io/badge/DNS-Resolution_Checks-0d1117?style=flat-square&logoColor=4af626)](.)
[![BloodHound](https://img.shields.io/badge/BloodHound-JSON_Correlation-0d1117?style=flat-square&logoColor=red)](.)
[![License](https://img.shields.io/badge/License-MIT-0d1117?style=flat-square)](.)

</div>

---

## `>_ Overview`

`ad-audit.py` is a **single-file Python tool** that performs a security audit of Active Directory environments, generating one consolidated JSON report. It collects data via LDAP and DNS, optionally enriches findings with BloodHound JSON, and correlates everything into a structured output.

> **This tool does not replace BloodHound, Neo4j, or direct LDAP/DNS tooling.**
> It brings those data sources together into one actionable report.

```
LDAP collection
    └──▶ DNS validation
              └──▶ BloodHound JSON (existing or live)
                        └──▶  ad_audit_report.json
```

---

## `>_ Features`

| Capability | Description |
|---|---|
| **LDAP Collection** | Domain info, RootDSE, users, groups, computers, UAC flags, delegation, SPN |
| **DNS Validation** | Resolves computer objects against configured DNS |
| **BloodHound JSON (existing)** | Reads previously collected BH JSON files from disk |
| **BloodHound JSON (live)** | Runs `bloodhound-python` as a subprocess |
| **Finding Correlation** | Combines LDAP/DNS findings with BloodHound context |
| **ACL Analysis** | DCSync rights, dangerous ACEs, GPO write, shadow credentials |
| **JSON Reporting** | Single consolidated output file |

---

## `>_ Installation`

**Minimum**
```bash
pip install ldap3 dnspython pycryptodome
```

**With live BloodHound collection support**
```bash
pip install ldap3 dnspython pycryptodome bloodhound-python
```

**Recommended (virtual environment)**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install ldap3 dnspython pycryptodome bloodhound-python
```

> **Note:** `pycryptodome` is effectively required in most environments. Without it, NTLM bind may fail due to MD4-related errors.

### Dependencies

| Package | Purpose |
|---|---|
| `ldap3` | LDAP queries and NTLM bind |
| `dnspython` | DNS resolution checks |
| `pycryptodome` | NTLM/MD4 support for LDAP bind |
| `bloodhound-python` | *(Optional)* Live BloodHound collection |

---

## `>_ Quick Start`

```bash
git clone https://github.com/tielestudio/Active-Directory-Audit-Tool
cd Active-Directory-Audit-Tool
python3 -m venv .venv && source .venv/bin/activate
pip install ldap3 dnspython pycryptodome bloodhound-python

python3 tools/ad-audit.py \
  --server dc01.corp.local \
  --domain corp.local \
  --user 'CORP\jane.doe' \
  --password 'StrongPassword!' \
  --dns-server 10.0.0.10 \
  --output ./ad_audit_report.json
```

**Expected output:**
```
[+] Report written to: tools/ad_audit_report.json
[+] Users: 42 | Groups: 18 | Computers: 27
[+] Total findings: 6 (LDAP/DNS: 4, BH correlation: 2)
[+] BloodHound JSON files embedded into report and deleted from disk (2 files)
```

---

## `>_ Operating Modes`

### Mode 1 — LDAP + DNS only

Runs LDAP collection and DNS resolution checks. No BloodHound.

```bash
python3 tools/ad-audit.py \
  --server 10.0.0.10 \
  --domain corp.local \
  --user 'CORP\jane.doe' \
  --password 'StrongPassword!' \
  --dns-server 10.0.0.10 \
  --output tools/ad_audit_report.json
```

---

### Mode 2 — LDAP + DNS + existing BloodHound JSON

Reads previously collected BH JSON files from a directory and correlates them with LDAP/DNS findings.

```bash
python3 tools/ad-audit.py \
  --server dc01.corp.local \
  --domain corp.local \
  --user 'CORP\jane.doe' \
  --password 'StrongPassword!' \
  --bloodhound-dir ./bh-output \
  --keep-bh-files
```

The script looks for files matching: `*_users.json`, `*_computers.json`, `*_groups.json`, `*_domains.json`, `*_gpos.json`, `*_containers.json` — and selects the most recent compatible dataset automatically.

---

### Mode 3 — LDAP + DNS + live BloodHound collection

Runs `bloodhound-python`, reads the generated JSON files, embeds them into the report, and uses them for correlation.

```bash
python3 tools/ad-audit.py \
  --server dc01.corp.local \
  --domain corp.local \
  --user 'CORP\jane.doe' \
  --password 'StrongPassword!' \
  --run-bloodhound \
  --bh-dc dc01.corp.local \
  --bh-ns 10.0.0.10 \
  --bloodhound-dir ./bh-output \
  --output ./ad_audit_report.json
```

> By default, BloodHound JSON files are deleted after being loaded into the report.
> Use `--keep-bh-files` to retain them on disk.

---

## `>_ Findings Reference`

### AD Findings (LDAP/DNS)

| ID | Finding |
|---|---|
| `AD-001` | Privileged group membership exposure |
| `AD-002` | Kerberoastable users |
| `AD-003` | AS-REP roastable users |
| `AD-004` | Stale users |
| `AD-005` | Stale computers |
| `AD-006` | Computers not resolvable via DNS |
| `AD-007` | Machine Account Quota |
| `AD-008` | Password Never Expires |
| `AD-009` | AdminCount users |
| `AD-010` | AdminCount groups |
| `AD-011` | Unconstrained delegation — users |
| `AD-012` | Unconstrained delegation — computers |
| `AD-013` | Users that have never logged on |
| `AD-014` | Computers that have never logged on |
| `AD-015` | Legacy operating systems |
| `AD-016` | krbtgt password age |
| `AD-017` | Weak password / lockout policy |
| `AD-018` | Privileged users with Password Never Expires |
| `AD-019` | PASSWD_NOTREQD users |
| `AD-020` | Privileged SPN users |
| `AD-021` | LAPS status |

### BloodHound Correlation Findings

| ID | Finding |
|---|---|
| `BH-001` | Hosts unresolved during collection |
| `BH-002` | High-value objects with Password Never Expires |
| `BH-003` | High-value users with SPN |
| `BH-004` | Unconstrained delegation on high-value / critical systems |
| `BH-005` | Missing LAPS on critical systems |

### ACL Findings

| ID | Finding |
|---|---|
| `ACL-001` | Dangerous ACEs |
| `ACL-002` | DCSync rights |
| `ACL-003` | Shadow Credentials / AddKeyCredentialLink |
| `ACL-004` | GPO write permissions |
| `ACL-005` | DnsAdmins membership |
| `ACL-006` | Domain Controller local admin deviations |

---

## `>_ Command-Line Reference`

### Required

| Argument | Description |
|---|---|
| `--server` | LDAP / DC address |
| `--domain` | Domain name (e.g. `corp.local`) |
| `--user` | NTLM username (e.g. `CORP\jane.doe`) |
| `--password` | User password |

### LDAP / DNS Options

| Argument | Default | Description |
|---|---|---|
| `--dns-server` | — | Override DNS nameserver |
| `--days-user-stale` | `90` | Stale user threshold (days) |
| `--days-computer-stale` | `90` | Stale computer threshold (days) |
| `--min-never-used-age-days` | `30` | Minimum age for never-used accounts |
| `--krbtgt-warn-days` | `180` | krbtgt password age warning threshold |
| `--output` | `ad_audit_report.json` | Output path |
| `--debug` | `false` | Enable debug output |

### BloodHound Options

| Argument | Default | Description |
|---|---|---|
| `--run-bloodhound` | `false` | Run `bloodhound-python` as subprocess |
| `--bloodhound-binary` | `bloodhound-python` | BH binary name or path |
| `--bloodhound-dir` | `.` | Directory for reading/writing BH JSON files |
| `--bh-user` | — | Override BH collection username |
| `--bh-password` | — | Override BH collection password |
| `--bh-dc` | — | DC for BH collection |
| `--bh-ns` | — | Nameserver for BH collection |
| `--bh-dns-tcp` | `false` | Use TCP for BH DNS queries |
| `--bh-disable-autogc` | `false` | Disable BH auto-GC |
| `--bh-gc` | — | Override Global Catalog |
| `--keep-bh-files` | `false` | Keep BH JSON files on disk after loading |

---

## `>_ Architecture`

### Data Flow

```
┌─────────────────────────────────────────────────────────┐
│                                                         │
│   ┌──────────┐   ┌──────────┐   ┌────────────────────┐ │
│   │   LDAP   │──▶│   DNS    │──▶│  BloodHound JSON   │ │
│   └──────────┘   └──────────┘   └────────────────────┘ │
│         │               │                  │            │
│         └───────────────┴──────────────────┘            │
│                          │                              │
│                          ▼                              │
│              ┌───────────────────────┐                  │
│              │  ad_audit_report.json │                  │
│              └───────────────────────┘                  │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

### Internal Components

```
ad-audit.py
├── LDAP Layer
│   ├── ldap_connect / ldap_search
│   ├── get_domain_info / get_root_dse
│   ├── get_users / get_groups / get_computers
│   └── get_laps_attributes
│
├── DNS Layer
│   ├── build_resolver
│   └── resolve_host
│
├── BloodHound Layer
│   ├── build_bloodhound_command
│   ├── run_bloodhound_collection
│   ├── parse_bloodhound_log
│   ├── discover_bloodhound_prefix
│   └── load_bloodhound_json_bundle
│
├── Correlation Layer
│   ├── correlate_bloodhound_unresolved_with_ldap
│   ├── correlate_high_value_password_never_expires
│   ├── correlate_high_value_spn_users
│   ├── correlate_unconstrained_delegation_high_value_computers
│   └── correlate_laps_missing_on_critical_computers
│
└── ACL Analysis Layer
    ├── analyze_acl_dangerous_permissions
    ├── analyze_acl_dcsync_rights
    ├── analyze_acl_shadow_credentials
    ├── analyze_acl_gpo_write_permissions
    ├── analyze_dnsadmins_membership
    └── analyze_dc_local_admins
```

---

## `>_ Report Structure`

Default output: `ad_audit_report.json`

```json
{
  "assessment_name": "...",
  "generated_at": "2024-01-01T00:00:00Z",
  "target": { "domain": "corp.local", "server": "dc01.corp.local" },
  "summary": {
    "users": 42,
    "groups": 18,
    "computers": 27,
    "severity_summary": { "critical": 1, "high": 3, "medium": 2 }
  },
  "metadata": { "rootdse": {}, "bloodhound": {} },
  "bloodhound_collection": {},
  "findings": [
    { "id": "AD-002", "title": "Kerberoastable users", "severity": "high", "objects": [] }
  ]
}
```

| Field | Description |
|---|---|
| `assessment_name` | Name of the assessment |
| `generated_at` | Report generation timestamp |
| `target` | Domain and server info |
| `summary` | Counts, domain DN, MAQ, severity summary |
| `metadata` | RootDSE and BloodHound metadata |
| `bloodhound_collection` | Raw content of loaded BH JSON files |
| `findings` | All `AD-*`, `BH-*`, and `ACL-*` findings |

---

## `>_ Repository Structure`

```
.
├── tools/
│   └── ad-audit.py
├── examples/
│   └── ad_audit_report.json
├── README.md
└── requirements.txt
```

**`requirements.txt`**
```
ldap3
dnspython
pycryptodome
bloodhound-python
```

---

## `>_ Notes`

- The tool **does not** query Neo4j or the BloodHound graph database
- BloodHound data is consumed directly from JSON collection files
- `--run-bloodhound` is not required to use BloodHound data — existing JSON files under `--bloodhound-dir` are auto-loaded if found
- By default, loaded BloodHound JSON files are deleted from disk after being embedded in the report
- If LDAP bind fails, the script writes a JSON error to stdout and exits with code `2`

---

## `>_ Legal`

> This tool is intended **only** for authorized security assessments, internal audits, penetration tests, and Active Directory security reviews.
>
> **Ensure you have explicit written authorization before running this tool against any environment.**

---

<div align="center">

`ad-audit.py` · MIT License · LDAP · DNS · BloodHound JSON · ACL Analysis

</div>
