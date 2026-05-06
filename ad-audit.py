#!/usr/bin/env python3
"""
Quick AD Audit (LDAP + DNS + mandatory BloodHound correlation)

Ne yapar:
- LDAP/DNS tabanlı hızlı AD audit kontrollerini çalıştırır
- BloodHound collection log'unu parse eder
- BloodHound JSON'ları ile LDAP bulgularını korele eder
- Tek bir JSON rapor üretir

Gereksinimler:
    pip install ldap3 dnspython pycryptodome

Not:
- BloodHound graph/Neo4j sorgusu yapmaz; collection çıktıları ile audit bulgularını zenginleştirir.
- Entegrasyon, özellikle unresolved host'lar, high value object'ler ve privileged hygiene korelasyonu için faydalıdır.
- BloodHound collection başarısız olursa script hata ile sonlanır ve rapor üretmez.
"""

from __future__ import annotations

import argparse
import glob
import ipaddress
import json
import os
import re
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
from ldap3 import ALL, BASE, NTLM, Connection, Server, SUBTREE
from ldap3.core.exceptions import LDAPAttributeError, LDAPException

# -----------------------------
# Sabitler
# -----------------------------

ACCOUNTDISABLE = 0x0002
PASSWD_NOTREQD = 0x0020
DONT_EXPIRE_PASSWORD = 0x10000
TRUSTED_FOR_DELEGATION = 0x80000
DONT_REQ_PREAUTH = 0x400000

PRIVILEGED_GROUPS = {
    "DOMAIN ADMINS",
    "ENTERPRISE ADMINS",
    "ADMINISTRATORS",
    "ACCOUNT OPERATORS",
    "SERVER OPERATORS",
    "BACKUP OPERATORS",
    "PRINT OPERATORS",
    "SCHEMA ADMINS",
    "GROUP POLICY CREATOR OWNERS",
    "DOMAIN CONTROLLERS",
    "READ-ONLY DOMAIN CONTROLLERS",
    "CERT PUBLISHERS",
}

LEGACY_OS_PATTERNS = [
    r"Windows 7",
    r"Windows 8(?!\.1)",
    r"Windows XP",
    r"Windows Vista",
    r"Windows Server 2003",
    r"Windows Server 2008",
    r"Windows Server 2012(?! R2)",
]

BH_FILE_TYPES = ["users", "groups", "computers", "domains", "gpos", "ous", "containers"]
BH_FILE_RE = re.compile(r"^(?P<prefix>.+)_(?P<kind>users|groups|computers|domains|gpos|ous|containers)\.json$")

CRITICAL_COMPUTER_PATTERNS = [r"\bDC\b", r"DOMAIN", r"RDS", r"FTP", r"DB", r"DATABASE", r"SQL", r"FILE", r"BACKUP"]
DOMAIN_CONTROLLER_PATTERNS = [
    r"\bDC\d*\b",
    r"\bADC\d*\b",
    r"DOMAIN[\s_-]*CONTROLLER",
]
PRIVILEGED_TARGET_PATTERNS = (
    "DOMAIN ADMINS@",
    "ENTERPRISE ADMINS@",
    "ADMINISTRATORS@",
    "ADMINISTRATOR@",
    "KRBTGT@",
)

# -----------------------------
# Veri modelleri
# -----------------------------

@dataclass
class Finding:
    finding_id: str
    title: str
    severity: str
    category: str
    description: str
    evidence: List[Dict[str, Any]]
    recommendation: str
    confidence: str = "medium"
    affected_count: int = 0
    tags: Optional[List[str]] = None


# -----------------------------
# Yardımcılar
# -----------------------------

def make_finding(
    finding_id: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    evidence: List[Dict[str, Any]],
    recommendation: str,
    confidence: str = "medium",
    tags: Optional[List[str]] = None,
) -> Optional[Finding]:
    if not evidence:
        return None
    return Finding(
        finding_id=finding_id,
        title=title,
        severity=severity,
        category=category,
        description=description,
        evidence=evidence,
        recommendation=recommendation,
        confidence=confidence,
        affected_count=len(evidence),
        tags=tags or [],
    )


def filetime_to_dt(value: Any) -> Optional[datetime]:
    if value in (None, "", 0, "0"):
        return None

    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)

    try:
        ivalue = int(value)
        if ivalue <= 0:
            return None
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ivalue / 10)
    except Exception:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y%m%d%H%M%S.0Z",
    ):
        try:
            dt = datetime.strptime(str(value), fmt)
            return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
    return None


def days_since(dt: Optional[datetime]) -> Optional[int]:
    if not dt:
        return None
    return int((datetime.now(timezone.utc) - dt).total_seconds() // 86400)


def uac_has_flag(uac: Any, flag: int) -> bool:
    try:
        return (int(uac) & flag) == flag
    except Exception:
        return False


def build_base_dn(domain: str) -> str:
    return ",".join(f"DC={part}" for part in domain.split("."))


def normalize_attrs(entry) -> Dict[str, Any]:
    data = {}
    for attr in entry.entry_attributes:
        data[attr] = entry[attr].value
    return data


def to_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def is_enabled(entry: Dict[str, Any]) -> bool:
    return not uac_has_flag(entry.get("userAccountControl"), ACCOUNTDISABLE)


def get_name(entry: Dict[str, Any]) -> str:
    return (
        entry.get("sAMAccountName")
        or entry.get("dNSHostName")
        or entry.get("name")
        or entry.get("cn")
        or entry.get("distinguishedName")
        or "unknown"
    )


def normalize_name(value: Optional[str]) -> str:
    return (value or "").strip().lower()


def short_name(value: Optional[str]) -> str:
    name = normalize_name(value)
    return name.split("@")[0].split(".")[0] if name else ""


def user_match_keys(name: Optional[str]) -> set:
    """
    Bir kullanici adini eslestirme icin kullanilacak normalize edilmis anahtar kumesi.
    Ornek: 'user.name' -> {'user.name', 'user'}
           'USER.NAME@CORP.LOCAL' -> {'user.name@corp.local', 'user.name', 'user'}
    short_name SADECE son fallback; asil eslestirme norm_name ile yapilir.
    """
    if not name:
        return set()
    n = normalize_name(name)
    keys = {n}
    # @domain kismi cikar
    local = n.split("@")[0]
    keys.add(local)
    return keys


def build_bh_highvalue_index(bh_users: list) -> dict:
    """
    BH highvalue kullanicilari icin eslestirme indeksi olusturur.
    Key: normalize edilmis samaccountname (varsa) VEYA norm_name (local kisim).
    Deger: bh_user dict.
    NOT: short_name fallback kullanilmaz; bu collision'a yol acar
         (TEST.LAB ve test.user her ikisi de sn='test').
    """
    index = {}
    for u in bh_users:
        if not u.get("highvalue"):
            continue
        # Birincil anahtar: samaccountname (en kesin)
        sam = u.get("samaccountname")
        if sam:
            index[sam] = u
        # Ikincil: norm_name local kismi (USER.NAME@CORP.LOCAL -> user.name)
        local = u["norm_name"].split("@")[0]
        if local and local not in index:
            index[local] = u
    return index


def ldap_user_matches_bh_index(ldap_user_name: Optional[str], bh_index: dict) -> bool:
    """
    LDAP tarafindaki kullanici adini BH highvalue indeksiyle eslestirir.
    eslestirme sirasi: norm_name -> local -> samaccountname
    """
    if not ldap_user_name:
        return False
    n = normalize_name(ldap_user_name)
    if n in bh_index:
        return True
    local = n.split("@")[0]
    if local in bh_index:
        return True
    return False


def is_legacy_os(os_name: Optional[str]) -> bool:
    if not os_name:
        return False
    return any(re.search(pattern, os_name, re.IGNORECASE) for pattern in LEGACY_OS_PATTERNS)


def normalize_user_for_ntlm(user: str, domain: str) -> str:
    if "\\" in user or "@" in user:
        return user
    short_domain_name = domain.split(".")[0].upper()
    return f"{short_domain_name}\\{user}"


def extract_bh_username(user: str) -> str:
    if "\\" in user:
        return user.split("\\", 1)[1]
    if "@" in user:
        return user.split("@", 1)[0]
    return user


def is_critical_computer_name(name: Optional[str]) -> bool:
    if not name:
        return False
    return any(re.search(pattern, name, re.IGNORECASE) for pattern in CRITICAL_COMPUTER_PATTERNS)


def is_privileged_target_name(name: Optional[str]) -> bool:
    target = (name or "").upper()
    return any(pattern in target for pattern in PRIVILEGED_TARGET_PATTERNS)


def is_domain_controller_candidate(obj: Dict[str, Any]) -> bool:
    props = bh_obj_properties(obj)
    name = props.get("name", "")
    distinguished_name = normalize_name(
        bh_prop(obj, "distinguishedname", "distinguishedName", default="")
    )
    primary_group_id = str(bh_prop(obj, "primarygroupid", "primaryGroupID", default="") or "")
    is_dc_flag = bool(bh_prop(obj, "isdc", "isDC", default=False))

    return bool(
        is_dc_flag
        or primary_group_id == "516"
        or "ou=domain controllers" in distinguished_name
        or any(re.search(pattern, name, re.IGNORECASE) for pattern in DOMAIN_CONTROLLER_PATTERNS)
    )


def bh_obj_properties(obj: Dict[str, Any]) -> Dict[str, Any]:
    return obj.get("Properties") or obj.get("properties") or {}


def bh_prop(obj: Dict[str, Any], *names: str, default=None):
    props = bh_obj_properties(obj)
    for name in names:
        if name in props:
            return props[name]
        if name.lower() in props:
            return props[name.lower()]
    return default


# -----------------------------
# LDAP sorguları
# -----------------------------

def ldap_connect(server_host: str, user: str, password: str, domain: str) -> Connection:
    server = Server(server_host, get_info=ALL)
    normalized_user = normalize_user_for_ntlm(user, domain)
    return Connection(server, user=normalized_user, password=password, authentication=NTLM, auto_bind=True)


def ldap_search(conn: Connection, base_dn: str, ldap_filter: str, attributes: List[str]) -> List[Dict[str, Any]]:
    ok = conn.search(
        search_base=base_dn,
        search_filter=ldap_filter,
        search_scope=SUBTREE,
        attributes=attributes,
        paged_size=500,
    )
    if not ok:
        return []
    return [normalize_attrs(entry) for entry in conn.entries]


def get_domain_info(conn: Connection, base_dn: str) -> Dict[str, Any]:
    attrs = [
        "distinguishedName",
        "name",
        "objectSid",
        "whenCreated",
        "ms-DS-MachineAccountQuota",
        "minPwdLength",
        "lockoutThreshold",
        "lockoutDuration",
        "pwdHistoryLength",
        "maxPwdAge",
        "minPwdAge",
    ]
    results = ldap_search(conn, base_dn, "(objectClass=domainDNS)", attrs)
    return results[0] if results else {}


def get_root_dse(conn: Connection) -> Dict[str, Any]:
    try:
        ok = conn.search(
            search_base="",
            search_filter="(objectClass=*)",
            search_scope=BASE,
            attributes=["*", "+"],
        )
        if not ok or not conn.entries:
            return {}
        data = normalize_attrs(conn.entries[0])
        return {
            "defaultNamingContext": data.get("defaultNamingContext"),
            "configurationNamingContext": data.get("configurationNamingContext"),
            "rootDomainNamingContext": data.get("rootDomainNamingContext"),
        }
    except LDAPAttributeError:
        return {}
    except Exception:
        return {}


def get_users(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    attrs = [
        "distinguishedName",
        "cn",
        "name",
        "sAMAccountName",
        "userPrincipalName",
        "memberOf",
        "servicePrincipalName",
        "userAccountControl",
        "pwdLastSet",
        "lastLogonTimestamp",
        "whenCreated",
        "description",
        "adminCount",
    ]
    filt = "(&(objectCategory=person)(objectClass=user))"
    return ldap_search(conn, base_dn, filt, attrs)


def get_groups(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    attrs = ["distinguishedName", "cn", "name", "member", "description", "adminCount"]
    return ldap_search(conn, base_dn, "(objectClass=group)", attrs)


def get_computers(conn: Connection, base_dn: str) -> List[Dict[str, Any]]:
    attrs = [
        "distinguishedName",
        "cn",
        "name",
        "dNSHostName",
        "operatingSystem",
        "lastLogonTimestamp",
        "pwdLastSet",
        "whenCreated",
        "userAccountControl",
        "servicePrincipalName",
        "description",
    ]
    return ldap_search(conn, base_dn, "(objectClass=computer)", attrs)


def get_laps_attributes(conn: Connection, base_dn: str) -> Dict[str, bool]:
    attrs_to_check = {
        "ms-Mcs-AdmPwdExpirationTime": False,
        "msLAPS-PasswordExpirationTime": False,
    }
    try:
        ok = conn.search(
            search_base=base_dn,
            search_filter="(objectClass=computer)",
            search_scope=SUBTREE,
            attributes=["*", "+"],
            paged_size=50,
        )
        if not ok or not conn.entries:
            return attrs_to_check

        for entry in conn.entries:
            present = set(entry.entry_attributes)
            if "ms-Mcs-AdmPwdExpirationTime" in present:
                attrs_to_check["ms-Mcs-AdmPwdExpirationTime"] = True
            if "msLAPS-PasswordExpirationTime" in present:
                attrs_to_check["msLAPS-PasswordExpirationTime"] = True
            if all(attrs_to_check.values()):
                break
        return attrs_to_check
    except LDAPAttributeError:
        return attrs_to_check
    except Exception:
        return attrs_to_check


def get_krbtgt_user(users: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    for user in users:
        if (user.get("sAMAccountName") or "").lower() == "krbtgt":
            return user
    return None


# -----------------------------
# DNS kontrolü
# -----------------------------

def build_resolver(dns_server: Optional[str]) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=True)
    if dns_server:
        resolver.nameservers = [dns_server]
    resolver.lifetime = 3
    resolver.timeout = 3
    return resolver


def resolve_host(resolver: dns.resolver.Resolver, host: str) -> Tuple[bool, Optional[str]]:
    if not host:
        return False, "missing hostname"
    try:
        answers = resolver.resolve(host, "A")
        return True, ", ".join(r.to_text() for r in answers)
    except Exception as exc:
        return False, str(exc)


# -----------------------------
# BloodHound entegrasyonu
# -----------------------------

def discover_domain_controller_fqdn(domain: str, resolver: dns.resolver.Resolver) -> Optional[str]:
    try:
        answers = resolver.resolve(f"_ldap._tcp.dc._msdcs.{domain}", "SRV")
        for answer in answers:
            target = str(getattr(answer, "target", "")).rstrip(".")
            if target:
                return target
    except Exception:
        pass

    try:
        answers = resolver.resolve(domain, "SOA")
        for answer in answers:
            primary = str(getattr(answer, "mname", "")).rstrip(".")
            if primary:
                return primary
    except Exception:
        pass

    return None


def build_bloodhound_command(args: argparse.Namespace, resolver: Optional[dns.resolver.Resolver] = None) -> List[str]:
    bh_user = extract_bh_username(args.user)
    bh_ns = args.bh_ns or args.dns_server or args.server
    resolver = resolver or build_resolver(bh_ns)

    bh_dc = args.bh_dc
    if not bh_dc:
        bh_dc = discover_domain_controller_fqdn(args.domain, resolver)
    if not bh_dc:
        try:
            ipaddress.ip_address(args.server)
        except ValueError:
            bh_dc = args.server
    if not bh_dc:
        raise ValueError(
            "BloodHound için DC FQDN belirlenemedi. --bh-dc verin veya DNS üzerinde _ldap._tcp.dc._msdcs kaydını doğrulayın."
        )

    cmd = [
        args.bloodhound_binary,
        "-c", "All",
        "-d", args.domain,
        "-u", bh_user,
        "-p", args.bh_password or args.password,
        "-dc", bh_dc,
        "-ns", bh_ns,
    ]
    if args.bh_dns_tcp:
        cmd.append("--dns-tcp")
    if args.bh_disable_autogc:
        cmd.append("--disable-autogc")
    if args.bh_gc:
        cmd.extend(["-gc", args.bh_gc])
    return cmd


def run_bloodhound_collection(args: argparse.Namespace) -> Dict[str, Any]:
    """BloodHound collection'i gecici dizinde calistirir."""
    output_dir = Path(tempfile.mkdtemp(prefix="ad-audit-bh-")).resolve()
    try:
        cmd = build_bloodhound_command(args)
    except Exception as exc:
        return {
            "enabled": True,
            "command": [],
            "returncode": 1,
            "stdout": "",
            "stderr": str(exc),
            "combined_log": str(exc),
            "output_dir": str(output_dir),
        }

    proc = subprocess.run(
        cmd,
        cwd=str(output_dir),
        capture_output=True,
        text=True,
    )
    stdout = proc.stdout or ""
    stderr = proc.stderr or ""

    # bloodhound-python asil log ciktilarini stderr'e yazar;
    # combined_log her ikisini de parse asamasina tasir.
    combined_log = stderr + "\n" + stdout

    return {
        "enabled": True,
        "command": cmd,
        "returncode": proc.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "combined_log": combined_log,
        "output_dir": str(output_dir),
    }


def parse_bloodhound_log(log_text: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "domain": None,
        "counts": {},
        "unresolved_hosts": [],
        "warnings": [],
        "raw_lines": [],
    }
    if not log_text:
        return result

    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    result["raw_lines"] = lines

    count_patterns = {
        "domains": re.compile(r"Found (\d+) domains$"),
        "forest_domains": re.compile(r"Found (\d+) domains in the forest$"),
        "computers": re.compile(r"Found (\d+) computers$"),
        "users": re.compile(r"Found (\d+) users$"),
        "groups": re.compile(r"Found (\d+) groups$"),
        "gpos": re.compile(r"Found (\d+) gpos$"),
        "ous": re.compile(r"Found (\d+) ous$"),
        "containers": re.compile(r"Found (\d+) containers$"),
        "trusts": re.compile(r"Found (\d+) trusts$"),
    }

    for line in lines:
        if "Found AD domain:" in line:
            result["domain"] = line.split("Found AD domain:", 1)[1].strip()
        for key, pattern in count_patterns.items():
            match = pattern.search(line)
            if match:
                result["counts"][key] = int(match.group(1))

        if "Skipping enumeration for" in line and "since it could not be resolved" in line:
            host = line.split("Skipping enumeration for", 1)[1].split("since it could not be resolved", 1)[0].strip()
            result["unresolved_hosts"].append({"host": host, "reason": "could_not_be_resolved"})

        if "WARNING:" in line:
            result["warnings"].append(line)
            if "Could not resolve:" in line:
                m = re.search(r"Could not resolve:\s*([^:]+):\s*(.*)$", line)
                if m:
                    result["unresolved_hosts"].append({"host": m.group(1).strip(), "reason": m.group(2).strip()})
    return result


def discover_bloodhound_file_map(directory: str) -> Dict[str, Any]:
    candidates: Dict[str, Dict[str, str]] = {}
    mtimes: Dict[str, float] = {}
    discovered_files: List[str] = []

    for path in glob.glob(os.path.join(directory, "**", "*.json"), recursive=True):
        name = os.path.basename(path)
        match = BH_FILE_RE.match(name)
        if not match:
            continue

        prefix = match.group("prefix")
        kind = match.group("kind")
        candidates.setdefault(prefix, {})[kind] = path
        discovered_files.append(path)
        try:
            mtimes[prefix] = max(mtimes.get(prefix, 0), os.path.getmtime(path))
        except OSError:
            mtimes.setdefault(prefix, 0)

    selected_prefix = None
    selected_files: Dict[str, str] = {}
    if candidates:
        selected_prefix = max(
            candidates.keys(),
            key=lambda prefix: (len(candidates[prefix]), mtimes.get(prefix, 0), prefix),
        )
        selected_files = candidates[selected_prefix]

    return {
        "prefix": selected_prefix,
        "files": selected_files,
        "discovered_files": sorted(discovered_files),
        "prefixes": sorted(candidates.keys()),
    }


def discover_bloodhound_prefix(directory: str) -> Optional[str]:
    return discover_bloodhound_file_map(directory).get("prefix")


def load_bloodhound_json_bundle(directory: str, prefix: Optional[str] = None, cleanup: bool = False) -> Dict[str, Any]:
    """
    BH JSON dosyalarini okur ve bundle olarak doner.
    cleanup=True ise dosyalar okunduktan sonra diskten silinir;
    bu sayede ham BH JSON'lari diskte kalmaz, tum veri audit raporuna gomulur.
    """
    directory = str(Path(directory).resolve())
    discovery = discover_bloodhound_file_map(directory)
    prefix = prefix or discovery.get("prefix")
    selected_files = discovery.get("files", {}) if prefix == discovery.get("prefix") else {}
    if prefix and not selected_files:
        selected_files = {}
        for path in discovery.get("discovered_files", []):
            name = os.path.basename(path)
            match = BH_FILE_RE.match(name)
            if not match or match.group("prefix") != prefix:
                continue
            selected_files[match.group("kind")] = path
    bundle = {
        "directory": directory,
        "prefix": prefix,
        "files": {},
        "counts": {},
        "data": {},
        "cleaned_up": [],
        "discovered_files": discovery.get("discovered_files", []),
        "available_prefixes": discovery.get("prefixes", []),
    }
    if not prefix:
        return bundle

    for kind in BH_FILE_TYPES:
        file_path = selected_files.get(kind)
        if not file_path or not os.path.exists(file_path):
            continue
        with open(file_path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        bundle["files"][kind] = file_path
        bundle["data"][kind] = obj
        if isinstance(obj, dict) and isinstance(obj.get("data"), list):
            bundle["counts"][kind] = len(obj.get("data", []))
        elif isinstance(obj, list):
            bundle["counts"][kind] = len(obj)
        else:
            bundle["counts"][kind] = 0

        if cleanup:
            try:
                os.remove(file_path)
                bundle["cleaned_up"].append(file_path)
            except OSError as exc:
                pass  # silme basarisiz olursa sessizce devam et

    return bundle


def bh_iter_data(bundle: Dict[str, Any], kind: str) -> List[Dict[str, Any]]:
    obj = bundle.get("data", {}).get(kind)
    if isinstance(obj, dict):
        return obj.get("data", []) or []
    if isinstance(obj, list):
        return obj
    return []


def extract_bh_users(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    bloodhound-python bu versiyonunda highvalue field'ini Properties altina
    YAZMIYOR. Gercek highvalue tespiti icin su fallback zinciri kullanilir:
      1. highvalue/highValue explicit True ise -> highvalue
      2. admincount boolean True ise -> highvalue
         (bu versiyonda admincount "1" degil, True/False boolean geliyor)
      3. pwdneverexpires=True AND enabled=True -> elevated_risk olarak isaretle
    """
    users = []
    for obj in bh_iter_data(bundle, "users"):
        name = bh_prop(obj, "name", default="")

        # 1. Explicit highvalue
        highvalue = bool(bh_prop(obj, "highvalue", "highValue", default=False))

        # 2. admincount: bu BH versiyonunda boolean True/False olarak geliyor
        admincount_raw = bh_prop(obj, "admincount", "adminCount", default=None)
        admincount_bool = (admincount_raw is True) or (str(admincount_raw) == "1")
        if not highvalue and admincount_bool:
            highvalue = True

        pwdneverexpires = bool(bh_prop(obj, "pwdneverexpires", "pwdNeverExpires", default=False))
        enabled = bh_prop(obj, "enabled", default=None)
        hasspn = bool(bh_prop(obj, "hasspn", "hasSPN", default=False))
        dontreqpreauth = bool(bh_prop(obj, "dontreqpreauth", "dontReqPreAuth", default=False))
        # samaccountname: kesin eslestirme icin kullanilir.
        # short_name() collision ornegi: TEST.LAB ve test.user -> her ikisi de sn='test'
        # samaccountname ile eslestirince bu yanlis pozitif onlenir.
        samaccountname = normalize_name(bh_prop(obj, "samaccountname", "sAMAccountName", default=""))

        users.append({
            "name": name,
            "norm_name": normalize_name(name),
            "short_name": short_name(name),
            "samaccountname": samaccountname,
            "highvalue": highvalue,
            "admincount": admincount_bool,
            "admincount_raw": admincount_raw,
            "enabled": enabled,
            "pwdneverexpires": pwdneverexpires,
            "hasspn": hasspn,
            "dontreqpreauth": dontreqpreauth,
        })
    return users


def extract_bh_computers(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Bu BH versiyonunda computers icin de highvalue yazilmiyor.
    Kritik sistem tespiti icin:
      1. Explicit highvalue (varsa)
      2. unconstraineddelegation=True olan sistemler elevated risk
      3. DC/kritik isim deseni match edenleri highvalue say
    """
    computers = []
    for obj in bh_iter_data(bundle, "computers"):
        name = bh_prop(obj, "name", default="")

        # 1. Explicit highvalue (bu versiyonda gelmiyor ama ileriye donuk)
        highvalue = bool(bh_prop(obj, "highvalue", "highValue", default=False))

        # 2. Kritik isim deseni -> highvalue
        if not highvalue and is_critical_computer_name(name):
            highvalue = True

        unconstrained = bool(bh_prop(
            obj,
            "unconstraineddelegation",
            "UnconstrainedDelegation",
            "unconstrainedDelegation",
            default=False,
        ))
        # 3. Unconstrained delegation olan sistemleri de yuksek degerli say
        if not highvalue and unconstrained:
            highvalue = True

        haslaps = bool(bh_prop(obj, "haslaps", "hasLAPS", default=False))
        enabled = bh_prop(obj, "enabled", default=None)

        computers.append({
            "name": name,
            "norm_name": normalize_name(name),
            "short_name": short_name(name),
            "highvalue": highvalue,
            "enabled": enabled,
            "unconstraineddelegation": unconstrained,
            "haslaps": haslaps,
            "operatingsystem": bh_prop(obj, "operatingsystem", "operatingSystem", default=None),
        })
    return computers


def correlate_bloodhound_unresolved_with_ldap(bh_log: Dict[str, Any], ldap_dns_finding: Optional[Finding]) -> Optional[Finding]:
    ldap_unresolved = set()
    if ldap_dns_finding:
        ldap_unresolved = {normalize_name(x.get("computer")) for x in ldap_dns_finding.evidence}

    evidence = []
    seen = set()
    for item in bh_log.get("unresolved_hosts", []):
        host = item.get("host")
        n = normalize_name(host)
        if n in seen:
            continue
        seen.add(n)
        evidence.append({
            "computer": host,
            "bloodhound_reason": item.get("reason"),
            "also_failed_in_ldap_dns_check": n in ldap_unresolved,
        })

    return make_finding(
        "BH-001",
        "BloodHound collection sırasında çözümlenemeyen hostlar",
        "medium",
        "bloodhound_collection",
        "BloodHound collection sırasında isim çözümleme yapılamayan hostlar tespit edildi. LDAP/DNS audit bulguları ile korelasyon için işaretlendi.",
        evidence,
        "Bu hostlar için AD object, DNS kaydı ve cihaz yaşam döngüsü birlikte doğrulanmalıdır.",
        confidence="high" if evidence else "medium",
        tags=["bloodhound", "dns", "asset_hygiene"],
    )


def correlate_high_value_password_never_expires(bh_users, ldap_pw_never_expires):
    """
    BH-002: highvalue kullanici + pwdneverexpires korelasyonu.

    Eslestirme stratejisi (collision-safe):
      - BH highvalue indeksi samaccountname + norm_name(local) ile kurulur
      - short_name() kullanilmaz: TEST.LAB ve test.user ayni sn=test'e duser
      - seen seti samaccountname veya local norm_name ile doldurulur
      - Once BH direct (kesin veri), sonra LDAP fark kapatma
    """
    evidence = []
    seen = set()  # samaccountname / local-norm_name bazli dedupe

    bh_index = build_bh_highvalue_index(bh_users)
    # samaccountname -> bh_user haritalamasi (b) kismi icin)
    sam_to_bh = {u["samaccountname"]: u for u in bh_users if u.get("samaccountname")}

    # a) BH datasinda dogrudan: highvalue=True AND pwdneverexpires=True AND enabled=True
    #    Bu kaynak en guvenilir; once isle, seen'i doldur
    for u in bh_users:
        if not u.get("highvalue") or not u.get("pwdneverexpires") or not u.get("enabled"):
            continue
        key = u.get("samaccountname") or u["norm_name"].split("@")[0]
        if key in seen:
            continue
        seen.add(key)
        evidence.append({
            "user": u["name"],
            "samaccountname": u.get("samaccountname"),
            "adminCount": u.get("admincount"),
            "has_spn": u.get("hasspn"),
            "correlation_source": "bloodhound",
        })

    # b) LDAP bulgusu ile fark kapatma: BH'ta gorulmeyen highvalue + pwdneverexpires
    if ldap_pw_never_expires:
        for item in ldap_pw_never_expires.evidence:
            user = item.get("user")
            if not ldap_user_matches_bh_index(user, bh_index):
                continue
            # seen key: ldap kullanici adi normalize edilmis local kisim
            local = normalize_name(user).split("@")[0]
            if local in seen:
                continue
            seen.add(local)
            enriched = dict(item)
            enriched["correlation_source"] = "ldap_only"
            evidence.append(enriched)

    return make_finding(
        "BH-002",
        "High Value ve parolası süresiz kullanıcı hesapları",
        "high",
        "bloodhound_correlation",
        "BloodHound tarafından high value (admincount=True) olarak işaretlenmiş ve aynı zamanda parola süresiz görünen aktif kullanıcı hesapları tespit edildi.",
        evidence,
        "Bu hesaplarda parola süresiz kullanım kaldırılmalı ve ayrı yönetim hesabı / kontrollü rotasyon uygulanmalıdır.",
        confidence="high",
        tags=["bloodhound", "highvalue", "password_never_expires"],
    )


def correlate_high_value_spn_users(bh_users, ldap_priv_spn):
    """
    BH-003: highvalue + SPN korelasyonu.
    Eslestirme: samaccountname + norm_name(local) bazli; short_name() kullanilmaz.
    """
    evidence = []
    seen = set()  # samaccountname / local-norm_name bazli dedupe

    bh_index = build_bh_highvalue_index(bh_users)

    # a) BH datasinda dogrudan: highvalue=True AND hasspn=True
    for u in bh_users:
        if not u.get("highvalue") or not u.get("hasspn"):
            continue
        key = u.get("samaccountname") or u["norm_name"].split("@")[0]
        if key in seen:
            continue
        seen.add(key)
        evidence.append({
            "user": u["name"],
            "samaccountname": u.get("samaccountname"),
            "adminCount": u.get("admincount"),
            "enabled": u.get("enabled"),
            "bloodhound_highvalue": True,
            "correlation_source": "bloodhound",
        })

    # b) LDAP ile fark kapatma: BH'ta gorulmeyen highvalue + SPN
    if ldap_priv_spn:
        for item in ldap_priv_spn.evidence:
            user = item.get("user")
            if not ldap_user_matches_bh_index(user, bh_index):
                continue
            local = normalize_name(user).split("@")[0]
            if local in seen:
                continue
            seen.add(local)
            enriched = dict(item)
            enriched["bloodhound_highvalue"] = True
            enriched["correlation_source"] = "ldap_only"
            evidence.append(enriched)

    return make_finding(
        "BH-003",
        "High Value ve SPN tanımlı ayrıcalıklı kullanıcı hesapları",
        "high",
        "bloodhound_correlation",
        "BloodHound tarafından high value (admincount=True) görülen ve SPN tanımlı kullanıcı hesapları tespit edildi; bu hesaplar Kerberoast açısından öncelikli risk oluşturabilir.",
        evidence,
        "Bu hesaplar Kerberoast ve yetki kötüye kullanımı açısından öncelikli incelenmelidir.",
        confidence="high",
        tags=["bloodhound", "highvalue", "spn", "kerberoast"],
    )


def correlate_unconstrained_delegation_high_value_computers(bh_computers: List[Dict[str, Any]], ldap_unconstrained: Optional[Finding]) -> Optional[Finding]:
    """
    BH-004: Unconstrained delegation + kritik/highvalue sistem korelasyonu.
    a) LDAP bulgusu varsa BH highvalue ve kritik isim ile zenginlestir
    b) BH datasinda dogrudan unconstraineddelegation=True olanlar (LDAP'tan bagimsiz)
    """
    """
    Dedupe: seen seti short_name() ile doldurulur.
    LDAP 'dc01.corp.local' ve BH 'DC01.CORP.LOCAL'
    short_name() -> 'dc01' olarak normalize edilir.
    """
    evidence = []
    seen = set()  # short_name bazli dedupe

    bh_index = {c["short_name"]: c for c in bh_computers}

    # a) BH datasinda dogrudan unconstraineddelegation=True olanlar — ana kaynak
    for c in bh_computers:
        if not c.get("unconstraineddelegation"):
            continue
        sn = c["short_name"]
        if sn in seen:
            continue
        seen.add(sn)
        evidence.append({
            "computer": c["name"],
            "operatingSystem": c.get("operatingsystem"),
            "enabled": c.get("enabled"),
            "bloodhound_highvalue": c.get("highvalue"),
            "critical_name_pattern": is_critical_computer_name(c["name"]),
            "haslaps": c.get("haslaps"),
            "correlation_source": "bloodhound",
        })

    # b) LDAP bulgusu varsa BH'ta gorünmeyen ek sistemleri ekle (veri boslugu kapama)
    if ldap_unconstrained:
        for item in ldap_unconstrained.evidence:
            computer = item.get("computer")
            sn = short_name(computer)
            if sn in seen:
                continue
            is_high = sn in bh_index and bh_index[sn].get("highvalue")
            is_critical = is_critical_computer_name(computer)
            if is_high or is_critical:
                seen.add(sn)
                enriched = dict(item)
                enriched["bloodhound_highvalue"] = bool(is_high)
                enriched["critical_name_pattern"] = is_critical
                enriched["correlation_source"] = "ldap_only"
                evidence.append(enriched)

    return make_finding(
        "BH-004",
        "High Value / kritik isimli sistemlerde unconstrained delegation",
        "high",
        "bloodhound_correlation",
        "BloodHound tarafından tespit edilen unconstrained delegation etkin sistemler kritik isim desenleri ve yüksek değerli nesne işaretleri ile korele edildi.",
        evidence,
        "Bu sistemlerde unconstrained delegation öncelikli olarak kaldırılmalı ve erişen privileged kimlikler ayrıca incelenmelidir.",
        confidence="high",
        tags=["bloodhound", "delegation", "highvalue"],
    )


def correlate_laps_missing_on_critical_computers(bh_computers: List[Dict[str, Any]]) -> Optional[Finding]:
    """
    BH-005: BH computers JSON'unda haslaps=False olan kritik/highvalue sistemler.
    Bu versiyonda computers.json icinde haslaps field'i mevcut.
    """
    evidence = []
    for c in bh_computers:
        if c.get("haslaps"):
            continue
        if not c.get("enabled"):
            continue
        is_high = c.get("highvalue")
        is_critical = is_critical_computer_name(c["name"])
        if not (is_high or is_critical):
            continue
        evidence.append({
            "computer": c["name"],
            "operatingSystem": c.get("operatingsystem"),
            "bloodhound_highvalue": is_high,
            "critical_name_pattern": is_critical,
            "unconstraineddelegation": c.get("unconstraineddelegation"),
        })

    return make_finding(
        "BH-005",
        "Kritik sistemlerde LAPS tespit edilemedi",
        "high",
        "local_admin_hardening",
        "BloodHound verilerine göre kritik isim deseni veya high value işareti taşıyan ve haslaps=False olan aktif bilgisayar hesapları tespit edildi.",
        evidence,
        "Bu sistemlerde LAPS veya Windows LAPS yapılandırması öncelikli olarak değerlendirilmelidir.",
        confidence="high",
        tags=["bloodhound", "laps", "highvalue", "critical_asset"],
    )



# -----------------------------
# ACL / DACL Analiz modülü
# -----------------------------

# Default olarak normal kabul edilen ayricalikli principal SID/isim paternleri
_NORMAL_PRIV_PATTERNS = (
    "DOMAIN ADMINS@", "ENTERPRISE ADMINS@", "ADMINISTRATORS@",
    "ACCOUNT OPERATORS@", "DOMAIN CONTROLLERS@", "S-1-5-21-",
)

# Well-known default DA/EA/Admins RID sonekleri - bunlar normal
_NORMAL_RIDS = {"-512", "-519", "-544", "-548", "-549", "-551", "-516", "-498"}  # DA, EA, Admins, AO, SO, BO, DCs, RODC

# Tehlikeli ACE tipleri
DANGEROUS_ACE_RIGHTS = {
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner",
    "AllExtendedRights", "AddKeyCredentialLink", "WriteAccountRestrictions",
    "GetChangesAll",
}

# DCSync icin gerekli haklar
DCSYNC_RIGHTS = {"GetChangesAll", "GetChanges"}


def build_sid_name_map(bundle: Dict[str, Any]) -> Dict[str, str]:
    """Tum BH nesnelerinden SID -> isim haritasi olusturur."""
    sid_map: Dict[str, str] = {}
    for kind in ["users", "groups", "computers", "domains", "gpos", "ous"]:
        for obj in bh_iter_data(bundle, kind):
            sid = obj.get("ObjectIdentifier", "")
            props = bh_obj_properties(obj)
            name = props.get("name") or props.get("samaccountname", "")
            if sid and name:
                sid_map[sid] = name
    return sid_map


def is_normal_privileged(principal_sid: str, principal_name: str) -> bool:
    """Bu principal default ayricalikli mi? Evet ise ACE normal kabul edilir."""
    # Bilinen well-known RID sonekleri
    for rid in _NORMAL_RIDS:
        if principal_sid.endswith(rid):
            return True
    # Builtin SID paternleri
    if principal_sid.upper().startswith("S-1-5-32-"):
        return True
    # Isim bazli kontrol
    name_upper = (principal_name or "").upper()
    for pat in _NORMAL_PRIV_PATTERNS:
        if pat in name_upper:
            return True
    return False


def analyze_acl_dangerous_permissions(bundle: Dict[str, Any], sid_map: Dict[str, str]) -> Optional[Finding]:
    """
    ACL-001: Default olmayan tehlikeli ACE'ler.
    DA/EA/Administrators disindaki principallarin tehlikeli explicit ACE'leri.
    """
    evidence = []
    seen = set()

    HIGH_VALUE_TYPES = {"domains", "gpos"}

    for kind in ["users", "groups", "computers", "domains", "gpos", "ous"]:
        for obj in bh_iter_data(bundle, kind):
            props = bh_obj_properties(obj)
            target_name = props.get("name", obj.get("ObjectIdentifier", "?"))
            is_hv_type = kind in HIGH_VALUE_TYPES
            is_priv_target = is_privileged_target_name(target_name)

            for ace in obj.get("Aces", []):
                right = ace.get("RightName")
                if right not in DANGEROUS_ACE_RIGHTS:
                    continue
                if ace.get("IsInherited", False):
                    continue
                principal_sid = ace.get("PrincipalSID", "")
                principal_name = sid_map.get(principal_sid, principal_sid)
                if is_normal_privileged(principal_sid, principal_name):
                    continue

                key = f"{principal_sid}:{right}:{obj.get('ObjectIdentifier','')}"
                if key in seen:
                    continue
                seen.add(key)

                severity_boost = is_hv_type or is_priv_target
                evidence.append({
                    "right": right,
                    "principal": principal_name,
                    "principal_type": ace.get("PrincipalType", ""),
                    "target": target_name,
                    "target_type": kind,
                    "high_value_target": severity_boost,
                })

    severity = "high" if any(e["high_value_target"] for e in evidence) else "medium"
    return make_finding(
        "ACL-001",
        "Default olmayan tehlikeli ACE'ler tespit edildi",
        severity,
        "acl_security",
        "Domain Admin / Enterprise Admin dışındaki principallara atanmış GenericAll, WriteDacl, WriteOwner, AddKeyCredentialLink veya WriteAccountRestrictions gibi tehlikeli explicit ACE'ler bulundu.",
        evidence,
        "Her ACE iş gereksinimlerine göre gözden geçirilmeli; gereksiz yetkiler kaldırılmalıdır. WriteAccountRestrictions yetkisi RBCD saldırılarına zemin hazırlar.",
        confidence="high",
        tags=["acl", "dacl", "privilege_escalation"],
    )


def analyze_acl_dcsync_rights(bundle: Dict[str, Any], sid_map: Dict[str, str]) -> Optional[Finding]:
    """
    ACL-002: Domain nesnesi üzerinde DCSync hakları.
    GetChangesAll + GetChanges kombinasyonu DCSync saldırısına olanak tanır.
    """
    evidence = []
    changes_all: set = set()
    changes: set = set()

    for obj in bh_iter_data(bundle, "domains"):
        props = bh_obj_properties(obj)
        domain_name = props.get("name", "?")
        for ace in obj.get("Aces", []):
            right = ace.get("RightName")
            principal_sid = ace.get("PrincipalSID", "")
            principal_name = sid_map.get(principal_sid, principal_sid)
            if is_normal_privileged(principal_sid, principal_name):
                continue
            if right == "GetChangesAll":
                changes_all.add((principal_sid, principal_name, domain_name))
            elif right == "GetChanges":
                changes.add((principal_sid, principal_name, domain_name))

    # GetChangesAll yeterli - her zaman kritik
    for sid, name, domain in changes_all:
        evidence.append({
            "principal": name,
            "principal_type": "unknown",
            "domain": domain,
            "rights": ["GetChangesAll"],
            "dcsync_capable": True,
        })

    return make_finding(
        "ACL-002",
        "Non-default DCSync yetkisi tespit edildi",
        "critical",
        "acl_security",
        "Domain nesnesi üzerinde default ayrıcalıklı gruplar dışındaki principallara GetChangesAll yetkisi verilmiş; bu yetki DCSync saldırısı ile tüm domain hash'lerinin çekilmesine olanak tanır.",
        evidence,
        "GetChangesAll yetkisi yalnızca Domain Controllers ve Administrators gruplarında bulunmalıdır. Gereksiz atamalar derhal kaldırılmalıdır.",
        confidence="high",
        tags=["acl", "dcsync", "critical_path"],
    )


def analyze_acl_shadow_credentials(bundle: Dict[str, Any], sid_map: Dict[str, str]) -> Optional[Finding]:
    """
    ACL-003: AddKeyCredentialLink (Shadow Credentials) yetkisi.
    Hedef nesnede msDS-KeyCredentialLink yazma hakkı → parola bilmeden kimlik doğrulama.
    """
    evidence = []
    seen = set()

    for kind in ["users", "computers"]:
        for obj in bh_iter_data(bundle, kind):
            props = bh_obj_properties(obj)
            target_name = props.get("name", "?")
            target_enabled = props.get("enabled", None)
            for ace in obj.get("Aces", []):
                if ace.get("RightName") != "AddKeyCredentialLink":
                    continue
                if ace.get("IsInherited", False):
                    continue
                principal_sid = ace.get("PrincipalSID", "")
                principal_name = sid_map.get(principal_sid, principal_sid)
                if is_normal_privileged(principal_sid, principal_name):
                    continue
                key = f"{principal_sid}:{obj.get('ObjectIdentifier','')}"
                if key in seen:
                    continue
                seen.add(key)
                evidence.append({
                    "principal": principal_name,
                    "principal_type": ace.get("PrincipalType", ""),
                    "target": target_name,
                    "target_type": kind,
                    "target_enabled": target_enabled,
                })

    return make_finding(
        "ACL-003",
        "AddKeyCredentialLink (Shadow Credentials) yetkisi tespit edildi",
        "high",
        "acl_security",
        "Kullanıcı veya bilgisayar nesneleri üzerinde AddKeyCredentialLink yetkisine sahip non-default principaller bulundu. Bu yetki Shadow Credentials saldırısıyla hedef hesabın TGT'sinin çalınmasına olanak tanır.",
        evidence,
        "Bu yetki yalnızca DC'lerde ve yönetim araçlarında bulunmalıdır. Gereksiz atamalar kaldırılmalıdır.",
        confidence="high",
        tags=["acl", "shadow_credentials", "kerberos"],
    )


def analyze_acl_gpo_write_permissions(bundle: Dict[str, Any], sid_map: Dict[str, str]) -> Optional[Finding]:
    """
    ACL-004: GPO nesneleri üzerinde yazma yetkisi.
    GPO'ya GenericWrite/WriteDacl/WriteOwner → GPO içeriği değiştirilerek kod çalıştırılabilir.
    """
    evidence = []
    seen = set()
    WRITE_RIGHTS = {"GenericWrite", "WriteDacl", "WriteOwner", "GenericAll"}

    for obj in bh_iter_data(bundle, "gpos"):
        props = bh_obj_properties(obj)
        gpo_name = props.get("name", "?")
        for ace in obj.get("Aces", []):
            right = ace.get("RightName")
            if right not in WRITE_RIGHTS:
                continue
            if ace.get("IsInherited", False):
                continue
            principal_sid = ace.get("PrincipalSID", "")
            principal_name = sid_map.get(principal_sid, principal_sid)
            if is_normal_privileged(principal_sid, principal_name):
                continue
            key = f"{principal_sid}:{right}:{obj.get('ObjectIdentifier','')}"
            if key in seen:
                continue
            seen.add(key)
            evidence.append({
                "gpo": gpo_name,
                "right": right,
                "principal": principal_name,
                "principal_type": ace.get("PrincipalType", ""),
            })

    return make_finding(
        "ACL-004",
        "GPO nesneleri üzerinde non-default yazma yetkisi",
        "high",
        "acl_security",
        "Grup Politikası nesneleri üzerinde Domain Admin dışındaki principallara GenericWrite, WriteDacl veya WriteOwner yetkisi verilmiş. Bu yetki GPO içeriğinin değiştirilmesiyle etkilenen OU'lardaki tüm sistemlerde kod çalıştırılmasına olanak tanır.",
        evidence,
        "GPO yazma yetkileri yalnızca yetkili yöneticilere verilmeli; Group Policy Creator Owners grubu minimize edilmelidir.",
        confidence="high",
        tags=["acl", "gpo", "code_execution"],
    )


# -----------------------------
# DNSAdmins modülü
# -----------------------------

def analyze_dnsadmins_membership(bundle: Dict[str, Any], sid_map: Dict[str, str]) -> Optional[Finding]:
    """
    ACL-005: DnsAdmins grubuna üye kullanıcılar.
    DnsAdmins grubu DNS servisi üzerinden SYSTEM seviyesinde DLL yükleme saldırısına olanak tanır.
    """
    evidence = []

    for obj in bh_iter_data(bundle, "groups"):
        props = bh_obj_properties(obj)
        name = (props.get("name") or "").upper()
        if "DNSADMIN" not in name:
            continue
        members = obj.get("Members", [])
        for m in members:
            msid = m.get("ObjectIdentifier", "")
            mname = sid_map.get(msid, msid)
            mtype = m.get("ObjectType", "")
            # Bilgisayar hesaplarini atla
            if mtype == "Computer":
                continue
            evidence.append({
                "member": mname,
                "member_type": mtype,
                "group": props.get("name", "DnsAdmins"),
            })

    return make_finding(
        "ACL-005",
        "DnsAdmins grubunda kullanıcı üyeliği tespit edildi",
        "high",
        "acl_security",
        "DnsAdmins grubuna üye kullanıcılar, DNS hizmeti aracılığıyla DC üzerinde SYSTEM yetki seviyesinde kötü amaçlı DLL yükleyebilir (DNSAdmins DLL injection saldırısı).",
        evidence,
        "DnsAdmins grubuna yalnızca gerçek DNS yöneticileri eklenmelidir. Mümkünse grup tamamen boşaltılarak DNSSEC yönetimi farklı mekanizmalarla yapılmalıdır.",
        confidence="high",
        tags=["acl", "dnsadmins", "privilege_escalation"],
    )


# -----------------------------
# DC Local Admin modülü
# -----------------------------

def analyze_dc_local_admins(bundle: Dict[str, Any], sid_map: Dict[str, str]) -> Optional[Finding]:
    """
    ACL-006: DC'lerde non-default local admin üyeleri.
    DC Local Administrators = domain yönetici eşdeğeri yetki.
    """
    evidence = []
    seen = set()

    EXPECTED_DC_ADMIN_PATTERNS = (
        "DOMAIN ADMINS@",
        "ENTERPRISE ADMINS@",
        "ADMINISTRATORS@",
        "ADMINISTRATOR@",
    )

    for obj in bh_iter_data(bundle, "computers"):
        props = bh_obj_properties(obj)
        cname = props.get("name", "")
        if not is_domain_controller_candidate(obj):
            continue

        local_admins_raw = obj.get("LocalAdmins") or {}
        results = local_admins_raw.get("Results", []) if isinstance(local_admins_raw, dict) else []

        for entry in results:
            osid = entry.get("ObjectIdentifier", "")
            oname = sid_map.get(osid, osid)
            otype = entry.get("ObjectType", "")
            if any(pattern in (oname or "").upper() for pattern in EXPECTED_DC_ADMIN_PATTERNS):
                continue
            key = f"{osid}:{cname}"
            if key in seen:
                continue
            seen.add(key)
            evidence.append({
                "computer": cname,
                "local_admin": oname,
                "member_type": otype,
            })

    return make_finding(
        "ACL-006",
        "DC'lerde beklenmedik local admin üyeleri",
        "high",
        "acl_security",
        "Domain Controller'larda Domain Admins ve Enterprise Admins dışındaki hesapların local administrator yetkisi tespit edildi. Bu hesaplar DC üzerinde tam kontrol elde edebilir.",
        evidence,
        "DC local Administrators grubu yalnızca Domain Admins ve Enterprise Admins içermelidir. Diğer tüm üyelikler kaldırılmalıdır.",
        confidence="high",
        tags=["acl", "local_admin", "dc_security"],
    )

def build_bloodhound_metadata(bundle: Dict[str, Any], bh_log: Dict[str, Any], run_info: Dict[str, Any]) -> Dict[str, Any]:
    """
    BloodHound koleksiyon meta verisini olusturur.
    raw_collection: her BH JSON dosyasinin tam icerigi buraya eklenir;
    bu sayede audit raporu tek basina tam BH ciktilarini da icerir.
    """
    raw_collection: Dict[str, Any] = {}
    for kind, obj in bundle.get("data", {}).items():
        raw_collection[kind] = obj

    return {
        "enabled": bool(bundle.get("prefix") or run_info.get("enabled")),
        "directory": bundle.get("directory"),
        "prefix": bundle.get("prefix"),
        "files": bundle.get("files", {}),
        "counts": bundle.get("counts", {}),
        "parsed_log": bh_log,
        "execution": {
            "enabled": run_info.get("enabled", False),
            "returncode": run_info.get("returncode"),
            "command": run_info.get("command"),
        },
        "available_prefixes": bundle.get("available_prefixes", []),
        "discovered_files": bundle.get("discovered_files", []),
        "raw_collection": raw_collection,
    }


# -----------------------------
# LDAP/DNS Analiz kuralları
# -----------------------------

def analyze_privileged_groups(groups: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for grp in groups:
        name = (grp.get("name") or grp.get("cn") or "").upper()
        if name in PRIVILEGED_GROUPS:
            members = to_list(grp.get("member"))
            evidence.append({
                "group_name": grp.get("name") or grp.get("cn"),
                "member_count": len(members),
                "members": members,
            })
    return make_finding(
        "AD-001",
        "Ayrıcalıklı grup üyelikleri gözden geçirilmeli",
        "high",
        "privileged_access",
        "Ayrıcalıklı grupların üyelikleri listelendi. Bu gruplardaki gereksiz üyelikler domain compromise riskini artırır.",
        evidence,
        "Tüm ayrıcalıklı grup üyelikleri iş ihtiyacı, sahiplik ve JIT/JEA prensipleri açısından gözden geçirilmeli.",
        confidence="high",
        tags=["ldap", "privileged_groups"],
    )


def analyze_kerberoastable_users(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        spns = to_list(user.get("servicePrincipalName"))
        if spns:
            evidence.append({
                "user": get_name(user),
                "spns": spns,
                "adminCount": user.get("adminCount"),
                "enabled": is_enabled(user),
            })
    severity = "high" if any(str(x.get("adminCount")) == "1" for x in evidence) else "medium"
    return make_finding(
        "AD-002",
        "SPN tanımlı kullanıcı hesapları mevcut",
        severity,
        "credential_exposure",
        "SPN tanımlı kullanıcı hesapları Kerberoast saldırılarına aday olabilir. Özellikle ayrıcalıklı servis hesapları daha kritik değerlendirilmelidir.",
        evidence,
        "gMSA kullanımı değerlendirilmeli, servis hesaplarının parolaları güçlü ve döndürülür olmalı, gereksiz SPN'ler kaldırılmalıdır.",
        confidence="high",
        tags=["ldap", "spn", "kerberoast"],
    )


def analyze_asrep_roastable_users(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        if uac_has_flag(user.get("userAccountControl"), DONT_REQ_PREAUTH):
            evidence.append({
                "user": get_name(user),
                "uac": user.get("userAccountControl"),
                "enabled": is_enabled(user),
            })
    return make_finding(
        "AD-003",
        "Kerberos pre-auth devre dışı kullanıcılar tespit edildi",
        "high",
        "credential_exposure",
        "Pre-auth gerektirmeyen hesaplar AS-REP roast saldırılarıyla offline parola kırma riskine açıktır.",
        evidence,
        "Teknik zorunluluk yoksa ilgili hesaplarda Kerberos pre-auth etkinleştirilmelidir.",
        confidence="high",
        tags=["ldap", "asrep_roast"],
    )


def analyze_stale_users(users: List[Dict[str, Any]], stale_days: int) -> Optional[Finding]:
    evidence = []
    for user in users:
        if not is_enabled(user):
            continue
        last_logon = filetime_to_dt(user.get("lastLogonTimestamp"))
        age = days_since(last_logon)
        if age is not None and age >= stale_days:
            evidence.append({
                "user": get_name(user),
                "days_since_last_logon": age,
                "last_logon": last_logon.isoformat() if last_logon else None,
                "description": user.get("description"),
            })
    evidence = sorted(evidence, key=lambda x: x["days_since_last_logon"], reverse=True)
    return make_finding(
        "AD-004",
        "Uzun süredir kullanılmayan aktif kullanıcı hesapları",
        "medium",
        "identity_hygiene",
        "Belirlenen eşik süreden uzun süredir oturum açmayan aktif kullanıcı hesapları tespit edildi.",
        evidence,
        "Hesap sahipliği doğrulanmalı, kullanılmayan hesaplar devre dışı bırakılmalı veya kaldırılmalıdır.",
        confidence="medium",
        tags=["ldap", "stale_user"],
    )


def analyze_stale_computers(computers: List[Dict[str, Any]], stale_days: int) -> Optional[Finding]:
    evidence = []
    for comp in computers:
        if not is_enabled(comp):
            continue
        last_logon = filetime_to_dt(comp.get("lastLogonTimestamp"))
        age = days_since(last_logon)
        if age is not None and age >= stale_days:
            evidence.append({
                "computer": get_name(comp),
                "days_since_last_logon": age,
                "last_logon": last_logon.isoformat() if last_logon else None,
                "operatingSystem": comp.get("operatingSystem"),
            })
    evidence = sorted(evidence, key=lambda x: x["days_since_last_logon"], reverse=True)
    return make_finding(
        "AD-005",
        "Uzun süredir aktif görünmeyen bilgisayar hesapları",
        "medium",
        "asset_hygiene",
        "Belirlenen eşik süreden uzun süredir logon izi görünmeyen bilgisayar nesneleri tespit edildi.",
        evidence,
        "Varlık yaşam döngüsü doğrulanmalı; kullanılmayan cihazlar AD ve DNS'ten temizlenmelidir.",
        confidence="medium",
        tags=["ldap", "stale_computer"],
    )


def analyze_unresolvable_computers(computers: List[Dict[str, Any]], resolver: dns.resolver.Resolver) -> Optional[Finding]:
    evidence = []
    total_hosts = 0
    for comp in computers:
        host = comp.get("dNSHostName") or comp.get("name") or comp.get("cn")
        if not host:
            continue
        total_hosts += 1
        ok, detail = resolve_host(resolver, host)
        if not ok:
            evidence.append({"computer": host, "error": detail})

    if total_hosts and len(evidence) == total_hosts and evidence:
        confidence = "low"
        description = "AD üzerinde bulunan bilgisayar kayıtlarının tamamı DNS üzerinden çözümlenemedi. Bu durum yanlış DNS sunucusu veya resolver problemi ihtimalini düşündürür."
    else:
        confidence = "high"
        description = "AD üzerinde bulunan bazı bilgisayar kayıtları DNS üzerinden çözümlenemedi. Bu durum stale object, DNS bozukluğu veya envanter tutarsızlığına işaret edebilir."

    return make_finding(
        "AD-006",
        "DNS üzerinde çözümlenemeyen bilgisayar nesneleri",
        "medium",
        "asset_hygiene",
        description,
        evidence,
        "DNS kayıtları ve bilgisayar yaşam döngüsü durumu doğrulanmalı; stale kayıtlar temizlenmelidir. Eğer tüm hostlar etkileniyorsa DNS sunucusu veya resolver doğruluğu ayrıca kontrol edilmelidir.",
        confidence=confidence,
        tags=["ldap", "dns", "asset_hygiene"],
    )


def analyze_domain_quota(domain_info: Dict[str, Any]) -> Optional[Finding]:
    maq = domain_info.get("ms-DS-MachineAccountQuota")
    try:
        maq_int = int(maq)
    except Exception:
        return None
    if maq_int <= 0:
        return None
    return make_finding(
        "AD-007",
        "MachineAccountQuota sıfırdan büyük",
        "medium",
        "domain_hardening",
        "Etki alanında varsayılan MachineAccountQuota değeri nedeniyle standart kullanıcılar makine hesabı oluşturabiliyor olabilir.",
        [{"ms-DS-MachineAccountQuota": maq_int}],
        "İş ihtiyacı yoksa MachineAccountQuota değeri 0 olarak değerlendirilmelidir.",
        confidence="high",
        tags=["ldap", "maq"],
    )


def analyze_password_never_expires(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        if not is_enabled(user):
            continue
        if uac_has_flag(user.get("userAccountControl"), DONT_EXPIRE_PASSWORD):
            evidence.append({
                "user": get_name(user),
                "adminCount": user.get("adminCount"),
                "description": user.get("description"),
                "has_spn": bool(to_list(user.get("servicePrincipalName"))),
            })
    severity = "high" if any(str(item.get("adminCount")) == "1" for item in evidence) else "medium"
    return make_finding(
        "AD-008",
        "Parolası süresiz kullanıcı hesapları",
        severity,
        "credential_hygiene",
        "Parola süresi dolmayacak şekilde ayarlanmış aktif kullanıcı hesapları tespit edildi.",
        evidence,
        "İş gereksinimi net değilse parola süresiz hesaplar kaldırılmalı; servis hesapları için gMSA veya kontrollü parola rotasyonu kullanılmalıdır.",
        confidence="high",
        tags=["ldap", "password_never_expires"],
    )


def analyze_admincount_users(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        if str(user.get("adminCount")) == "1":
            evidence.append({
                "user": get_name(user),
                "enabled": is_enabled(user),
                "memberOf": to_list(user.get("memberOf")),
            })
    return make_finding(
        "AD-009",
        "adminCount=1 kullanıcı hesapları mevcut",
        "high",
        "privileged_access",
        "Korunan ayrıcalıklı nesne kategorisinde değerlendirilen kullanıcı hesapları tespit edildi.",
        evidence,
        "Bu hesapların gerçekten ayrıcalıklı yönetim amacıyla kullanılıp kullanılmadığı doğrulanmalı ve yetkileri periyodik olarak gözden geçirilmelidir.",
        confidence="high",
        tags=["ldap", "admincount"],
    )


def analyze_admincount_groups(groups: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for group in groups:
        if str(group.get("adminCount")) == "1":
            evidence.append({
                "group": group.get("name") or group.get("cn"),
                "member_count": len(to_list(group.get("member"))),
            })
    return make_finding(
        "AD-010",
        "adminCount=1 grup nesneleri mevcut",
        "medium",
        "privileged_access",
        "Korunan ayrıcalıklı grup nesneleri tespit edildi; üyelik ve amaç açısından gözden geçirilmelidir.",
        evidence,
        "Ayrıcalıklı grup nesnelerinin kapsamı ve üyelikleri periyodik olarak gözden geçirilmelidir.",
        confidence="high",
        tags=["ldap", "admincount"],
    )


def analyze_unconstrained_delegation_users(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        if uac_has_flag(user.get("userAccountControl"), TRUSTED_FOR_DELEGATION):
            evidence.append({
                "user": get_name(user),
                "enabled": is_enabled(user),
                "adminCount": user.get("adminCount"),
            })
    return make_finding(
        "AD-011",
        "Unconstrained delegation kullanan kullanıcı hesapları",
        "high",
        "delegation_security",
        "Unconstrained delegation etkin kullanıcı hesapları kimlik hırsızlığı ve privilege escalation riskini artırır.",
        evidence,
        "Unconstrained delegation kaldırılmalı; mümkünse constrained delegation veya daha güvenli alternatifler kullanılmalıdır.",
        confidence="high",
        tags=["ldap", "delegation"],
    )


def analyze_unconstrained_delegation_computers(computers: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for comp in computers:
        if uac_has_flag(comp.get("userAccountControl"), TRUSTED_FOR_DELEGATION):
            evidence.append({
                "computer": get_name(comp),
                "operatingSystem": comp.get("operatingSystem"),
                "enabled": is_enabled(comp),
            })
    return make_finding(
        "AD-012",
        "Unconstrained delegation kullanan bilgisayar hesapları",
        "high",
        "delegation_security",
        "Unconstrained delegation etkin bilgisayar hesapları, ilgili sistemlere gelen kimliklerin kötüye kullanılmasına yol açabilir.",
        evidence,
        "Bu sistemlerde unconstrained delegation kaldırılmalı ve gerekli iş akışları daha dar kapsamlı delegation modeli ile yeniden tasarlanmalıdır.",
        confidence="high",
        tags=["ldap", "delegation"],
    )


def analyze_never_logged_on_users(users: List[Dict[str, Any]], min_account_age_days: int) -> Optional[Finding]:
    evidence = []
    for user in users:
        if not is_enabled(user):
            continue
        last_logon = filetime_to_dt(user.get("lastLogonTimestamp"))
        created = filetime_to_dt(user.get("whenCreated"))
        created_age = days_since(created)
        if last_logon is None and (created_age is None or created_age >= min_account_age_days):
            evidence.append({
                "user": get_name(user),
                "whenCreated": created.isoformat() if created else str(user.get("whenCreated")),
                "days_since_created": created_age,
                "description": user.get("description"),
                "has_spn": bool(to_list(user.get("servicePrincipalName"))),
            })
    return make_finding(
        "AD-013",
        "Hiç logon izi bulunmayan aktif kullanıcı hesapları",
        "medium",
        "identity_hygiene",
        "Belirlenen yaş eşiğini aşmış olmasına rağmen lastLogonTimestamp değeri bulunmayan aktif kullanıcı hesapları tespit edildi.",
        evidence,
        "Bu hesapların amacı ve sahipliği doğrulanmalı; kullanılmayan hesaplar kapatılmalıdır. Yeni açılmış hesaplar ayrı değerlendirilmelidir.",
        confidence="medium",
        tags=["ldap", "never_logged_on"],
    )


def analyze_never_logged_on_computers(computers: List[Dict[str, Any]], min_account_age_days: int) -> Optional[Finding]:
    evidence = []
    for comp in computers:
        if not is_enabled(comp):
            continue
        last_logon = filetime_to_dt(comp.get("lastLogonTimestamp"))
        created = filetime_to_dt(comp.get("whenCreated"))
        created_age = days_since(created)
        if last_logon is None and (created_age is None or created_age >= min_account_age_days):
            evidence.append({
                "computer": get_name(comp),
                "operatingSystem": comp.get("operatingSystem"),
                "whenCreated": created.isoformat() if created else str(comp.get("whenCreated")),
                "days_since_created": created_age,
            })
    return make_finding(
        "AD-014",
        "Hiç logon izi bulunmayan aktif bilgisayar hesapları",
        "medium",
        "asset_hygiene",
        "Belirlenen yaş eşiğini aşmış olmasına rağmen lastLogonTimestamp değeri bulunmayan aktif bilgisayar hesapları tespit edildi.",
        evidence,
        "Bu cihazların gerçekten kullanımda olup olmadığı doğrulanmalı; kullanılmayan kayıtlar temizlenmelidir. Yeni eklenen cihazlar ayrı değerlendirilmelidir.",
        confidence="medium",
        tags=["ldap", "never_logged_on"],
    )


def analyze_legacy_operating_systems(computers: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for comp in computers:
        os_name = comp.get("operatingSystem")
        if is_legacy_os(os_name):
            evidence.append({
                "computer": get_name(comp),
                "operatingSystem": os_name,
                "enabled": is_enabled(comp),
            })
    return make_finding(
        "AD-015",
        "Eski veya yaşam döngüsü sonu işletim sistemi kullanan bilgisayarlar",
        "high",
        "platform_hardening",
        "Destek dışı veya eski nesil Windows sürümleri kullanan bilgisayar hesapları tespit edildi.",
        evidence,
        "Bu sistemler yükseltilmeli, izole edilmeli veya mümkünse devreden çıkarılmalıdır.",
        confidence="medium",
        tags=["ldap", "legacy_os"],
    )


def analyze_krbtgt_password_age(users: List[Dict[str, Any]], warn_days: int) -> Optional[Finding]:
    krbtgt = get_krbtgt_user(users)
    if not krbtgt:
        return None
    pwd_last_set = filetime_to_dt(krbtgt.get("pwdLastSet"))
    age = days_since(pwd_last_set)
    if age is None or age < warn_days:
        return None
    return make_finding(
        "AD-016",
        "krbtgt parola yaşı yüksek",
        "medium",
        "credential_hardening",
        "krbtgt hesabının parola yaşı yüksek görünüyor. Bu durum Kerberos biletlerinin güvenli rotasyonu açısından gözden geçirilmelidir.",
        [{
            "user": "krbtgt",
            "pwd_last_set": pwd_last_set.isoformat() if pwd_last_set else None,
            "days_since_pwd_last_set": age,
        }],
        "Olay müdahalesi veya periyodik hardening planı kapsamında krbtgt parola rotasyonu kontrollü şekilde değerlendirilmelidir.",
        confidence="medium",
        tags=["ldap", "krbtgt"],
    )

def analyze_weak_password_policy(domain_info: Dict[str, Any]) -> Optional[Finding]:
    evidence = []
    weak = False
    try:
        min_pwd_int = int(domain_info.get("minPwdLength"))
        evidence.append({"minPwdLength": min_pwd_int})
        if min_pwd_int < 12:
            weak = True
    except Exception:
        pass
    try:
        pwd_hist_int = int(domain_info.get("pwdHistoryLength"))
        evidence.append({"pwdHistoryLength": pwd_hist_int})
        if pwd_hist_int < 12:
            weak = True
    except Exception:
        pass

    try:
        lockout_int = int(domain_info.get("lockoutThreshold"))
        evidence.append({"lockoutThreshold": lockout_int})
        if lockout_int == 0:
            weak = True
    except Exception:
        pass

    return make_finding(
        "AD-017",
        "Domain parola veya lockout politikası zayıf olabilir",
        "medium",
        "password_policy",
        "Domain seviyesinde parola ve/veya lockout parametreleri modern güvenlik beklentilerinin altında olabilir.",
        evidence if weak else [],
        "Parola uzunluğu, parola geçmişi ve hesap kilitleme politikaları kurumsal standarda göre yeniden değerlendirilmelidir.",
        confidence="medium",
        tags=["ldap", "password_policy"],
    )


def analyze_password_never_expires_privileged(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        if not is_enabled(user):
            continue
        if not uac_has_flag(user.get("userAccountControl"), DONT_EXPIRE_PASSWORD):
            continue
        if str(user.get("adminCount")) != "1":
            continue
        evidence.append({
            "user": get_name(user),
            "memberOf": to_list(user.get("memberOf")),
            "has_spn": bool(to_list(user.get("servicePrincipalName"))),
            "description": user.get("description"),
        })
    return make_finding(
        "AD-018",
        "Ayrıcalıklı ve parolası süresiz kullanıcı hesapları",
        "high",
        "credential_hygiene",
        "Hem ayrıcalıklı kategoride hem de parola süresiz olarak yapılandırılmış kullanıcı hesapları tespit edildi.",
        evidence,
        "Ayrıcalıklı hesaplarda parola süresiz kullanım kaldırılmalı; gerekli durumlarda ayrı yönetim hesabı ve kontrollü rotasyon tercih edilmelidir.",
        confidence="high",
        tags=["ldap", "privileged", "password_never_expires"],
    )


def analyze_password_not_required(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        if not is_enabled(user):
            continue
        if uac_has_flag(user.get("userAccountControl"), PASSWD_NOTREQD):
            evidence.append({
                "user": get_name(user),
                "adminCount": user.get("adminCount"),
                "description": user.get("description"),
            })
    severity = "high" if any(str(item.get("adminCount")) == "1" for item in evidence) else "medium"
    return make_finding(
        "AD-019",
        "Password not required ayarlı kullanıcı hesapları",
        severity,
        "credential_hygiene",
        "Parola gerektirmeyecek şekilde işaretlenmiş aktif kullanıcı hesapları tespit edildi.",
        evidence,
        "Bu bayrak kaldırılmalı ve ilgili hesapların gerçek parola politikası kapsamına girdiği doğrulanmalıdır.",
        confidence="high",
        tags=["ldap", "password_not_required"],
    )


def analyze_privileged_spn_users(users: List[Dict[str, Any]]) -> Optional[Finding]:
    evidence = []
    for user in users:
        if str(user.get("adminCount")) != "1":
            continue
        spns = to_list(user.get("servicePrincipalName"))
        if not spns:
            continue
        evidence.append({
            "user": get_name(user),
            "spns": spns,
            "enabled": is_enabled(user),
            "memberOf": to_list(user.get("memberOf")),
        })
    return make_finding(
        "AD-020",
        "Ayrıcalıklı ve SPN tanımlı kullanıcı hesapları",
        "high",
        "credential_exposure",
        "Hem ayrıcalıklı kategoride hem de SPN tanımlı kullanıcı hesapları tespit edildi; bu hesaplar Kerberoast açısından öncelikli risk oluşturabilir.",
        evidence,
        "Bu hesaplar için ayrı yönetim modeli, güçlü parola rotasyonu ve mümkünse gMSA kullanımı değerlendirilmelidir.",
        confidence="high",
        tags=["ldap", "privileged", "spn"],
    )


def analyze_laps_status(laps_attrs: Dict[str, bool]) -> Optional[Finding]:
    legacy_present = laps_attrs.get("ms-Mcs-AdmPwdExpirationTime", False)
    windows_laps_present = laps_attrs.get("msLAPS-PasswordExpirationTime", False)
    evidence = []
    if not (legacy_present or windows_laps_present):
        evidence.append({
            "legacy_laps_attribute_present": legacy_present,
            "windows_laps_attribute_present": windows_laps_present,
        })
    return make_finding(
        "AD-021",
        "LAPS / Windows LAPS kullanımı tespit edilemedi",
        "medium",
        "local_admin_hardening",
        "Domain üzerinde LAPS veya Windows LAPS varlığına işaret eden temel şema/özellik izleri tespit edilemedi.",
        evidence,
        "Yerel yönetici parolalarının merkezi ve döndürülür yönetimi için LAPS veya Windows LAPS kullanımı değerlendirilmelidir.",
        confidence="medium",
        tags=["ldap", "laps"],
    )


# -----------------------------
# Ana akış
# -----------------------------

def build_report(
    domain: str,
    server: str,
    users: List[Dict[str, Any]],
    groups: List[Dict[str, Any]],
    computers: List[Dict[str, Any]],
    domain_info: Dict[str, Any],
    root_dse: Dict[str, Any],
    findings: List[Finding],
    bh_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Tek JSON rapor yapi:

      assessment_name, generated_at, target
      summary               - istatistikler + severity ozeti
      metadata              - root_dse + BH koleksiyon meta (prefix, counts, log, execution)
      bloodhound_collection - her BH JSON dosyasinin ham icerigi (users/groups/computers/...)
      findings              - LDAP/DNS + BH korelasyon bulgulari
    """
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        if finding and finding.severity in severity_counts:
            severity_counts[finding.severity] += 1

    bh = bh_meta or {"enabled": False}

    # raw_collection raporun ust seviyesine cikarilir; metadata sadece meta bilgi tutar
    bloodhound_collection = bh.pop("raw_collection", {})

    return {
        "assessment_name": "Quick AD Audit",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": {
            "domain": domain,
            "server": server,
        },
        "summary": {
            "users": len(users),
            "groups": len(groups),
            "computers": len(computers),
            "domain_dn": domain_info.get("distinguishedName"),
            "machine_account_quota": domain_info.get("ms-DS-MachineAccountQuota"),
            "severity_counts": severity_counts,
        },
        "metadata": {
            "root_dse": root_dse,
            "bloodhound": bh,
        },
        "bloodhound_collection": bloodhound_collection,
        "findings": [asdict(f) for f in findings if f],
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Quick AD Audit (LDAP + DNS + mandatory BloodHound)")
    parser.add_argument("--server", required=True, help="LDAP/DC server (IP or hostname)")
    parser.add_argument("--domain", required=True, help="AD domain, örn: corp.local")
    parser.add_argument("--user", required=True, help=r"NTLM user, örn: CORP\\jane.doe veya yalnızca jane.doe")
    parser.add_argument("--password", required=True, help="Password")
    parser.add_argument("--dns-server", help="DNS server for host resolution checks")
    parser.add_argument("--days-user-stale", type=int, default=90)
    parser.add_argument("--days-computer-stale", type=int, default=90)
    parser.add_argument("--min-never-used-age-days", type=int, default=30)
    parser.add_argument("--krbtgt-warn-days", type=int, default=180)
    parser.add_argument("--output", default="ad_audit_report.json")
    parser.add_argument("--debug", action="store_true", default=False, help="DEBUG ciktilarini goster")

    # BloodHound args
    parser.add_argument("--bloodhound-binary", default="bloodhound-python", help="Path to bloodhound-python binary")
    parser.add_argument("--bh-user", help=argparse.SUPPRESS)
    parser.add_argument("--bh-password", help="Override BH collection password")
    parser.add_argument("--bh-dc", help="Domain controller for BH collection")
    parser.add_argument("--bh-ns", help="Name server for BH collection")
    parser.add_argument("--bh-dns-tcp", action="store_true", help="Use TCP for DNS in BH collection")
    parser.add_argument("--bh-disable-autogc", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--bh-enable-autogc", action="store_false", dest="bh_disable_autogc", help="Enable auto Global Catalog discovery for BloodHound")
    parser.add_argument("--bh-gc", help="Override GC for BH collection")
    parser.set_defaults(bh_disable_autogc=True)

    return parser.parse_args()


def main() -> int:
    args = parse_args()
    base_dn = build_base_dn(args.domain)

    try:
        conn = ldap_connect(args.server, args.user, args.password, args.domain)
    except LDAPException as exc:
        message = str(exc)
        hint = " | ipucu: pip install pycryptodome" if ("MD4" in message or "Crypto" in message) else ""
        print(json.dumps({"error": f"LDAP bind failed: {message}{hint}"}, ensure_ascii=False, indent=2))
        return 2
    except Exception as exc:
        message = str(exc)
        print(json.dumps({"error": f"Unexpected error during LDAP bind: {message}"}, ensure_ascii=False, indent=2))
        return 2

    try:
        domain_info = get_domain_info(conn, base_dn)
        root_dse = get_root_dse(conn)
        users = get_users(conn, base_dn)
        groups = get_groups(conn, base_dn)
        computers = get_computers(conn, base_dn)
        resolver = build_resolver(args.dns_server)
        laps_attrs = get_laps_attributes(conn, base_dn)

        # 1. LDAP/DNS Findings
        f_priv_groups = analyze_privileged_groups(groups)
        f_spn = analyze_kerberoastable_users(users)
        f_asrep = analyze_asrep_roastable_users(users)
        f_stale_users = analyze_stale_users(users, args.days_user_stale)
        f_stale_comps = analyze_stale_computers(computers, args.days_computer_stale)
        f_unresolvable = analyze_unresolvable_computers(computers, resolver)
        f_maq = analyze_domain_quota(domain_info)
        f_pw_never_expires = analyze_password_never_expires(users)
        f_admincount_users = analyze_admincount_users(users)
        f_admincount_groups = analyze_admincount_groups(groups)
        f_unconstrained_users = analyze_unconstrained_delegation_users(users)
        f_unconstrained_comps = analyze_unconstrained_delegation_computers(computers)
        f_never_logged_users = analyze_never_logged_on_users(users, args.min_never_used_age_days)
        f_never_logged_comps = analyze_never_logged_on_computers(computers, args.min_never_used_age_days)
        f_legacy_os = analyze_legacy_operating_systems(computers)
        f_krbtgt = analyze_krbtgt_password_age(users, args.krbtgt_warn_days)
        f_weak_policy = analyze_weak_password_policy(domain_info)
        f_priv_pw_never = analyze_password_never_expires_privileged(users)
        f_pw_not_req = analyze_password_not_required(users)
        f_priv_spn = analyze_privileged_spn_users(users)
        f_laps = analyze_laps_status(laps_attrs)

        findings = [
            f_priv_groups, f_spn, f_asrep, f_stale_users, f_stale_comps, f_unresolvable,
            f_maq, f_pw_never_expires, f_admincount_users, f_admincount_groups,
            f_unconstrained_users, f_unconstrained_comps, f_never_logged_users,
            f_never_logged_comps, f_legacy_os, f_krbtgt, f_weak_policy, f_priv_pw_never,
            f_pw_not_req, f_priv_spn, f_laps,
        ]

        # 2. BloodHound Collection & Correlation
        bh_run_info = run_bloodhound_collection(args)

        # FIX #1: bloodhound-python loglarini stderr'e yazar; combined_log'u parse et
        bh_log = parse_bloodhound_log(
            bh_run_info.get("combined_log")
            or bh_run_info.get("stderr", "")
            or bh_run_info.get("stdout", "")
        )

        bh_output_dir = bh_run_info.get("output_dir")
        bh_bundle = load_bloodhound_json_bundle(bh_output_dir, cleanup=True)
        bh_meta = build_bloodhound_metadata(bh_bundle, bh_log, bh_run_info)

        # Debug bilgisi
        if args.debug:
            print(f"[DEBUG] bh_meta.enabled     : {bh_meta['enabled']}")
        if args.debug:
            print(f"[DEBUG] bh_run.returncode   : {bh_run_info.get('returncode')}")
        if args.debug and bh_run_info.get("command"):
            print(f"[DEBUG] bh_effective.user  : {bh_run_info['command'][bh_run_info['command'].index('-u') + 1]}")
        if args.debug and bh_run_info.get("command"):
            print(f"[DEBUG] bh_effective.dc    : {bh_run_info['command'][bh_run_info['command'].index('-dc') + 1]}")
        if args.debug and bh_run_info.get("command"):
            print(f"[DEBUG] bh_effective.ns    : {bh_run_info['command'][bh_run_info['command'].index('-ns') + 1]}")
        if args.debug:
            print(f"[DEBUG] bh_output.dir      : {bh_output_dir}")
        if args.debug:
            print(f"[DEBUG] bh_bundle.prefix    : {bh_bundle.get('prefix')}")
        if args.debug:
            print(f"[DEBUG] bh_bundle.counts    : {bh_bundle.get('counts')}")
        if args.debug:
            print(f"[DEBUG] bh_bundle.files     : {bh_bundle.get('files')}")
        if args.debug:
            print(f"[DEBUG] bh_bundle.available : {bh_bundle.get('available_prefixes')}")
        if args.debug:
            print(f"[DEBUG] bh_bundle.discovered: {len(bh_bundle.get('discovered_files', []))} dosya")
        if args.debug:
            print(f"[DEBUG] parsed_log.raw_lines: {len(bh_log.get('raw_lines', []))} satir")
        if args.debug:
            print(f"[DEBUG] unresolved_hosts    : {len(bh_log.get('unresolved_hosts', []))}")

        if bh_run_info.get("returncode") != 0:
            print(json.dumps({
                "error": "BloodHound collection failed",
                "returncode": bh_run_info.get("returncode"),
                "stderr": bh_run_info.get("stderr", ""),
                "stdout": bh_run_info.get("stdout", ""),
            }, ensure_ascii=False, indent=2))
            return 3

        if not bh_bundle.get("counts"):
            print(json.dumps({
                "error": "BloodHound collection completed but no loadable JSON files were found",
                "output_dir": bh_output_dir,
                "discovered_files": bh_bundle.get("discovered_files", []),
            }, ensure_ascii=False, indent=2))
            return 3

        if bh_meta["enabled"]:
            bh_users = extract_bh_users(bh_bundle)
            bh_computers = extract_bh_computers(bh_bundle)

            bh_hv_users     = [u for u in bh_users     if u.get("highvalue")]
            bh_hv_computers = [c for c in bh_computers if c.get("highvalue")]
            bh_ud_computers = [c for c in bh_computers if c.get("unconstraineddelegation")]
            bh_nolaps       = [c for c in bh_computers if not c.get("haslaps") and c.get("enabled")]

            if args.debug:
                print(f"[DEBUG] bh_users total           : {len(bh_users)}")
            if args.debug:
                print(f"[DEBUG] bh_users highvalue        : {len(bh_hv_users)}")
            if args.debug:
                print(f"[DEBUG] bh_users pwdneverexpires  : {sum(1 for u in bh_users if u.get('pwdneverexpires'))}")
            if args.debug:
                print(f"[DEBUG] bh_users hasspn           : {sum(1 for u in bh_users if u.get('hasspn'))}")
            if args.debug:
                print(f"[DEBUG] bh_computers total        : {len(bh_computers)}")
            if args.debug:
                print(f"[DEBUG] bh_computers highvalue    : {len(bh_hv_computers)}")
            if args.debug:
                print(f"[DEBUG] bh_computers unconstrained: {len(bh_ud_computers)}")
            if args.debug:
                print(f"[DEBUG] bh_computers no_laps      : {len(bh_nolaps)}")
            if bh_hv_users:
                if args.debug:
                    print(f"[DEBUG] highvalue user samples    : {[u['name'] for u in bh_hv_users[:5]]}")
            if bh_ud_computers:
                if args.debug:
                    print(f"[DEBUG] unconstrained DC samples  : {[c['name'] for c in bh_ud_computers[:5]]}")

            findings.append(correlate_bloodhound_unresolved_with_ldap(bh_log, f_unresolvable))
            findings.append(correlate_high_value_password_never_expires(bh_users, f_pw_never_expires))
            findings.append(correlate_high_value_spn_users(bh_users, f_priv_spn))
            findings.append(correlate_unconstrained_delegation_high_value_computers(bh_computers, f_unconstrained_comps))
            findings.append(correlate_laps_missing_on_critical_computers(bh_computers))

            # ACL / DACL analiz modülü
            sid_map = build_sid_name_map(bh_bundle)
            findings.append(analyze_acl_dangerous_permissions(bh_bundle, sid_map))
            findings.append(analyze_acl_dcsync_rights(bh_bundle, sid_map))
            findings.append(analyze_acl_shadow_credentials(bh_bundle, sid_map))
            findings.append(analyze_acl_gpo_write_permissions(bh_bundle, sid_map))
            findings.append(analyze_dnsadmins_membership(bh_bundle, sid_map))
            findings.append(analyze_dc_local_admins(bh_bundle, sid_map))

        report = build_report(
            args.domain,
            args.server,
            users,
            groups,
            computers,
            domain_info,
            root_dse,
            findings,
            bh_meta=bh_meta,
        )

        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        active_findings = [f for f in findings if f]
        bh_findings = [f for f in active_findings if f.finding_id.startswith("BH-")]

        print(f"[+] Report written to: {args.output}")
        print(f"[+] Users: {len(users)} | Groups: {len(groups)} | Computers: {len(computers)}")
        print(f"[+] Total findings: {len(active_findings)} (LDAP/DNS: {len(active_findings) - len(bh_findings)}, BH correlation: {len(bh_findings)})")

        cleaned = bh_bundle.get("cleaned_up", [])
        if cleaned:
            print(f"[+] BloodHound JSON'lari rapora gomuldu ve diskten silindi ({len(cleaned)} dosya)")

        return 0
    finally:
        conn.unbind()


if __name__ == "__main__":
    raise SystemExit(main())
