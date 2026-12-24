import base64
import html
import ipaddress
import json
import os
import re
from datetime import datetime
import streamlit as st

from attack import find_matches, load_chains

SAMPLE_INTERVIEW_PATH = os.path.join("samples", "interview_incident_case.txt")
SAMPLE_400_PATH = os.path.join("samples", "enterprise_soc_logs_400.txt")
SAMPLE_55_PATH = os.path.join("samples", "sample_logs.txt")

# Safety limits to prevent memory exhaustion on free cloud hosting
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_LOG_LINES = 25000

SIEM_OPTIONS = [
    "Splunk (SPL)",
    "Microsoft Sentinel (KQL)",
    "IBM QRadar (AQL)",
    "Elastic Security (KQL)",
    "Wazuh (Lucene)",
]

SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0, "NONE": -1}

# Split-Complementary Dark Palette (WCAG AA/AAA verified contrast)
SEVERITY_COLORS = {
    "CRITICAL": {
        "bg": "#2A121C",
        "border": "#F43F5E",
        "badge": "#FB7185",
        "badge_text": "#0B1120",
        "text": "#FDA4AF",
    },
    "HIGH": {
        "bg": "#2A1E0E",
        "border": "#F59E0B",
        "badge": "#F59E0B",
        "badge_text": "#0B1120",
        "text": "#FDE68A",
    },
    "MEDIUM": {
        "bg": "#0E2438",
        "border": "#38BDF8",
        "badge": "#38BDF8",
        "badge_text": "#0B1120",
        "text": "#BAE6FD",
    },
}

INTERNAL_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
)

DEMO_DOC_NETWORKS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

# Well-known public resolvers / SaaS endpoints so routine firewall Allow traffic isn't flagged as C2
KNOWN_BENIGN_PUBLIC_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "20.112.250.133",
    "40.97.128.10",
    "52.113.194.132",
    "140.82.121.4",
    "142.250.193.46",
}

QUICK_EXAMPLES = [
    ("4625 · Brute Force", "4625"),
    ("powershell · Hidden Script", "powershell"),
    ("7045 · New Service / PsExec", "7045"),
    ("lsass · Password Dump", "lsass"),
    ("rdp · Remote Desktop", "rdp"),
    ("sshd · Linux SSH Attack", "sshd"),
    ("run key · Startup Malware", "run key"),
    ("4698 · Scheduled Task", "4698"),
    ("4720 · New User Created", "4720"),
    ("winword · Phishing Macro", "winword"),
    ("3033 · Unsigned Driver", "3033"),
    ("whoami · Account Recon", "whoami"),
]

# Quick Lookup aliases so short beginner terms always match without making log scans noisy
QUICK_LOOKUP_ALIASES = {
    "winword": ["T1566.001"],
    "word": ["T1566.001"],
    "excel": ["T1566.001"],
    "office": ["T1566.001"],
    "phishing": ["T1566.001"],
    "macro": ["T1566.001"],
    "docm": ["T1566.001"],
    "xlsm": ["T1566.001"],
    "powershell": ["T1059.001"],
    "ps": ["T1059.001"],
    "encoded": ["T1059.001"],
    "base64": ["T1059.001"],
    "enc": ["T1059.001"],
    "brute": ["T1110", "T1110.001"],
    "bruteforce": ["T1110", "T1110.001"],
    "failed login": ["T1110", "T1110.001"],
    "password": ["T1110", "T1110.001"],
    "ssh": ["T1110.001"],
    "linux": ["T1110.001"],
    "service": ["T1569.002"],
    "new service": ["T1569.002"],
    "5140": ["T1569.002"],
    "admin$": ["T1569.002"],
    "credential": ["T1003.001"],
    "dump": ["T1003.001"],
    "10": ["T1003.001"],
    "remote desktop": ["T1021.001"],
    "4624": ["T1021.001", "T1110"],
    "run": ["T1547.001"],
    "registry": ["T1547.001"],
    "startup": ["T1547.001"],
    "13": ["T1547.001"],
    "scheduled task": ["T1053.005"],
    "task": ["T1053.005"],
    "new user": ["T1136.001"],
    "account created": ["T1136.001"],
    "create account": ["T1136.001"],
    "4732": ["T1136.001"],
    "4728": ["T1136.001"],
    "driver": ["T1562"],
    "unsigned": ["T1562"],
    "evasion": ["T1562"],
    "byovd": ["T1562"],
    "net": ["T1087"],
    "recon": ["T1087"],
    "discovery": ["T1087"],
    "4688": ["T1087"],
}

SHARED_INFRA_HOSTS = {"DC-01", "FW-EDGE-01", "DNS-01", "WIN-DC-01"}
GENERIC_USERS = {"admin", "administrator", "root", "ubuntu", "postgres", "guest", "system"}

st.set_page_config(
    page_title="SOC-NextStep | SOC Alert Helper",
    page_icon="🛡️",
    layout="wide",
)

# Harmonized Dark SOC Theme (60% Deep Slate-Navy, 30% Analogous Sky/Indigo, 10% Split-Complementary Semantics)
st.markdown(
    """
    <style>
    /* Main canvas and sidebar hierarchy */
    .stApp {
        background-color: #0B1120;
        color: #F1F5F9;
    }
    section[data-testid="stSidebar"] {
        background-color: #111B2E;
        border-right: 1px solid #1E2E4A;
    }

    /* Elevated alert & incident cards */
    div[data-testid="stVerticalBlockBorderWrapper"] {
        background-color: #131E33;
        border: 1px solid #253552 !important;
        border-radius: 12px !important;
        padding: 12px 18px 18px 18px !important;
        margin-bottom: 18px !important;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.28);
    }

    /* Metric KPI tiles with subtle sky-blue top accent */
    div[data-testid="stMetric"] {
        background-color: #131E33;
        border: 1px solid #253552;
        border-top: 3px solid #38BDF8;
        border-radius: 10px;
        padding: 12px 16px;
    }
    div[data-testid="stMetricLabel"] {
        color: #94A3B8 !important;
        font-weight: 600 !important;
    }
    div[data-testid="stMetricValue"] {
        color: #F8FAFC !important;
    }

    /* Primary buttons: crisp AAA contrast dark ink on electric sky */
    button[data-testid="stBaseButton-primary"] {
        background-color: #38BDF8 !important;
        color: #0B1120 !important;
        border: 1px solid #7DD3FC !important;
        font-weight: 700 !important;
    }
    button[data-testid="stBaseButton-primary"]:hover {
        background-color: #7DD3FC !important;
        color: #0B1120 !important;
    }

    /* Secondary & link buttons: cool slate-indigo hover */
    button[data-testid="stBaseButton-secondary"],
    a[data-testid="stBaseLinkButton-secondary"] {
        background-color: #16233B !important;
        color: #E2E8F0 !important;
        border: 1px solid #2D4263 !important;
        font-weight: 600 !important;
    }
    button[data-testid="stBaseButton-secondary"]:hover,
    a[data-testid="stBaseLinkButton-secondary"]:hover {
        background-color: #1E3152 !important;
        border-color: #38BDF8 !important;
        color: #F8FAFC !important;
    }

    /* Code blocks stand out clearly on cards */
    div[data-testid="stCode"] pre {
        background-color: #080E1A !important;
        border: 1px solid #22324D !important;
        border-radius: 8px !important;
    }

    /* Expanders */
    details[data-testid="stExpander"] {
        background-color: #111B2E;
        border: 1px solid #24344E !important;
        border-radius: 10px !important;
    }

    /* Clean divider tone */
    hr {
        border-color: #1E2E4A !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def set_lookup_query(value):
    st.session_state["lookup_query"] = value


def set_log_search(value):
    st.session_state["log_search"] = value
    st.session_state["focused_incident_lines"] = None
    st.session_state["focused_incident_title"] = None


def focus_incident(line_nums, title):
    st.session_state["focused_incident_lines"] = list(line_nums)
    st.session_state["focused_incident_title"] = title
    st.session_state["log_search"] = ""
    st.session_state["severity_filter"] = "ALL"
    st.session_state["level_filter"] = "ALL"
    st.session_state["only_mitre"] = False


def clear_incident_focus():
    st.session_state["focused_incident_lines"] = None
    st.session_state["focused_incident_title"] = None


def reset_filters():
    st.session_state["log_search"] = ""
    st.session_state["severity_filter"] = "ALL"
    st.session_state["level_filter"] = "ALL"
    st.session_state["only_mitre"] = False
    st.session_state["focused_incident_lines"] = None
    st.session_state["focused_incident_title"] = None


def clear_loaded_file():
    st.session_state["active_log_text"] = None
    st.session_state["active_log_name"] = None
    st.session_state["upload_warning"] = None
    st.session_state["truncated_notice"] = None
    st.session_state["show_incidents"] = False
    st.session_state["uploader_key"] += 1
    reset_filters()


def load_demo_sample(sample_path):
    try:
        with open(sample_path, "r", encoding="utf-8") as f:
            content = f.read().lstrip("\ufeff")
        st.session_state["active_log_text"] = content
        st.session_state["active_log_name"] = os.path.basename(sample_path)
        st.session_state["upload_warning"] = None
        st.session_state["truncated_notice"] = None
        st.session_state["show_incidents"] = False
        reset_filters()
    except OSError as exc:
        st.session_state["upload_warning"] = f"Could not load sample file: {exc}"


def validate_ipv4(ip_str):
    """Return canonical IPv4 string if valid, else None (blocks injection & invalid octets)."""
    if not ip_str:
        return None
    try:
        return str(ipaddress.IPv4Address(ip_str.strip()))
    except ValueError:
        return None


def classify_ip(ip_str):
    """Classify an IPv4 address as 'internal', 'demo_external', or 'external'."""
    valid = validate_ipv4(ip_str)
    if not valid:
        return "invalid"
    addr = ipaddress.IPv4Address(valid)
    if any(addr in net for net in INTERNAL_NETWORKS):
        return "internal"
    if any(addr in net for net in DEMO_DOC_NETWORKS):
        return "demo_external"
    return "external"


def is_external_ip(ip_str):
    return classify_ip(ip_str) in ("external", "demo_external")


def extract_source_ip(text):
    """Prioritize explicit source IP fields before falling back to first IPv4 in text."""
    source_patterns = (
        r"(?:SourceIP|SrcIP|src_ip|IpAddress|Client)\s*=\s*((?:\d{1,3}\.){3}\d{1,3})",
        r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})\b",
    )
    for pat in source_patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            valid = validate_ipv4(m.group(1))
            if valid:
                return valid
    for cand in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        valid = validate_ipv4(cand)
        if valid:
            return valid
    return None


def extract_all_ips(text):
    """Extract all valid unique IPv4 addresses, placing the detected Source IP first."""
    ordered = []
    src = extract_source_ip(text)
    if src:
        ordered.append(src)
    for cand in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        clean_ip = validate_ipv4(cand)
        if clean_ip and clean_ip not in ordered:
            ordered.append(clean_ip)
    return ordered


def decode_encoded_powershell(text):
    """Safely decode PowerShell -enc / -EncodedCommand Base64 strings (UTF-16LE or UTF-8)."""
    m = re.search(
        r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,})", text, re.IGNORECASE
    )
    if not m:
        return None
    b64 = m.group(1).strip()
    pad = (-len(b64)) % 4
    try:
        raw_bytes = base64.b64decode(b64 + ("=" * pad))
    except Exception:
        return None

    candidates = []
    if len(raw_bytes) >= 4 and raw_bytes[1::2].count(0) > len(raw_bytes) // 4:
        try:
            candidates.append(raw_bytes.decode("utf-16-le", errors="ignore"))
        except Exception:
            pass
    try:
        candidates.append(raw_bytes.decode("utf-8", errors="ignore"))
    except Exception:
        pass

    for decoded in candidates:
        cleaned = "".join(ch for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\t ")
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if len(cleaned) >= 8:
            return cleaned[:500]
    return None


def extract_user(text):
    patterns = (
        r"(?:SubjectUser|User|Account_Name|Account)\s*=\s*([A-Za-z0-9._\\-]+)",
        r"\bAccount:\s*([A-Za-z0-9._$\\-]+)",
        r"\b(?:for|user)\s+([A-Za-z0-9._-]+)\s+from\s+(?:\d{1,3}\.){3}\d{1,3}",
    )
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            val = m.group(1).strip().rstrip(",;")
            if "\\" in val:
                val = val.split("\\")[-1]
            if val:
                return val
    return None


def extract_corr_id(text):
    m = re.search(r"\b(CORR-\d+)\b", text, re.IGNORECASE)
    return m.group(1).upper() if m else None


def parse_timestamp_dt(ts_str):
    if not ts_str or ts_str == "-":
        return None
    norm = ts_str.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    for candidate in (norm, norm.replace(" ", "T")):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt.replace(tzinfo=None)
        except ValueError:
            pass
    try:
        return datetime.strptime(f"2026 {norm}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def get_highest_severity(matches):
    if not matches:
        return "NONE"
    best = "MEDIUM"
    for _, info in matches:
        sev = info.get("severity", "MEDIUM").upper()
        if SEVERITY_RANK.get(sev, 1) > SEVERITY_RANK.get(best, 1):
            best = sev
    return best


def get_siem_query(step, selected_siem, suspect_ip):
    if selected_siem == "Splunk (SPL)":
        raw_query = step.get("splunk_query", "")
    else:
        raw_query = step.get("siem_queries", {}).get(
            selected_siem, step.get("splunk_query", "")
        )
    return raw_query.replace("<SUSPECT_IP>", suspect_ip)


def compute_raw_log_width(entries):
    """Compute an explicit pixel width so horizontal scrolling reveals the full Raw Log text."""
    max_len = max((len(e["raw"]) for e in entries), default=80)
    return min(max(max_len * 8 + 60, 950), 2600)


def quick_lookup_matches(query, chains):
    """Smart Quick Lookup matcher supporting priorities, aliases, triggers, IDs, and names."""
    clean = query.strip()
    if not clean:
        return []
    upper = clean.upper()
    lower = clean.lower()

    if upper in ("CRITICAL", "HIGH", "MEDIUM"):
        return [
            (tid, info)
            for tid, info in chains.items()
            if info.get("severity", "MEDIUM").upper() == upper
        ]

    matched_ids = []
    if lower in QUICK_LOOKUP_ALIASES:
        for tid in QUICK_LOOKUP_ALIASES[lower]:
            if tid in chains and tid not in matched_ids:
                matched_ids.append(tid)

    for tid, _ in find_matches(clean, chains):
        if tid not in matched_ids:
            matched_ids.append(tid)

    if not matched_ids and len(lower) >= 3:
        for alias, tids in QUICK_LOOKUP_ALIASES.items():
            if len(alias) >= 3 and (lower == alias or lower in alias or alias in lower):
                for tid in tids:
                    if tid in chains and tid not in matched_ids:
                        matched_ids.append(tid)
        for tid, info in chains.items():
            haystack = " ".join(
                [
                    tid,
                    info.get("name", ""),
                    info.get("tactic", ""),
                    " ".join(info.get("triggers", [])),
                ]
            ).lower()
            if lower in haystack and tid not in matched_ids:
                matched_ids.append(tid)

    return [(tid, chains[tid]) for tid in matched_ids]


def filter_log_false_positives(raw_line, matches):
    """Eliminate known false positives on benign Office files and blocked firewall drops."""
    low = raw_line.lower()
    cleaned = []
    for tid, info in matches:
        if tid == "T1566.001":
            strong_indicator = any(
                k in low
                for k in (".docm", ".xlsm", "t1566", "macro", "powershell", "cmd.exe", "-enc")
            )
            benign_office = any(
                k in low for k in (".docx", ".xlsx", "action=fileclose", "action=filesave")
            )
            if benign_office and not strong_indicator:
                continue

        if tid == "T1021.001":
            is_fw_block = any(
                k in low for k in ("action=drop", "action=deny", "action=block", "blocked")
            )
            if is_fw_block and "4624" not in low and "logontype=10" not in low:
                continue

        cleaned.append((tid, info))
    return cleaned


def parse_log_line(line_num, line, chains):
    clean = line.strip()
    is_divider = clean.startswith("---")

    # 1. Timestamp: YYYY-MM-DD HH:MM:SS, ISO 8601 (T, ms, Z/+offset), or Syslog
    ts_match = (
        None
        if is_divider
        else re.match(
            r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
            clean,
        )
    )
    syslog_match = (
        None
        if (ts_match or is_divider)
        else re.match(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}", clean)
    )
    timestamp = (
        ts_match.group(0)
        if ts_match
        else (syslog_match.group(0) if syslog_match else "-")
    )

    # 2. Log Level: normalize WARNING -> WARN so filters match consistently
    level_match = (
        None
        if is_divider
        else re.search(r"\b(ALERT|ERROR|WARN|WARNING|INFO)\b", clean, re.IGNORECASE)
    )
    if level_match:
        raw_level = level_match.group(1).upper()
        level = "WARN" if raw_level == "WARNING" else raw_level
    else:
        level = "OTHER"

    # 3. Hostname: pipe-delimited logs, syslog, and bracketed [HOST] logs
    host = "-"
    if "|" in clean and ts_match and not is_divider:
        parts = [p.strip() for p in clean.split("|")]
        if len(parts) >= 4 and parts[2].upper() in (
            "WINDOWS",
            "LINUX",
            "MACOS",
            "CLOUD",
            "NETWORK",
            "FIREWALL",
        ):
            host = parts[3]
        elif len(parts) >= 3 and re.match(r"^[A-Za-z0-9._-]+$", parts[2]):
            host = parts[2]
    elif syslog_match:
        rest = clean[syslog_match.end() :].strip().split()
        if rest:
            host = rest[0]

    if host == "-" and not is_divider:
        host_match = re.search(r"\[([^\]]+)\]", clean)
        if host_match:
            host = host_match.group(1)

    raw_matches = [] if is_divider else find_matches(clean, chains)
    matches = filter_log_false_positives(clean, raw_matches)
    matched_ids = [tid for tid, _ in matches]
    matched_names = [info["name"] for _, info in matches]
    severities = list(
        dict.fromkeys(info.get("severity", "MEDIUM").upper() for _, info in matches)
    )
    severity = get_highest_severity(matches)

    source_ip = extract_source_ip(clean)
    ips = extract_all_ips(clean)
    decoded_ps = None if is_divider else decode_encoded_powershell(clean)
    decoded_ips = extract_all_ips(decoded_ps) if decoded_ps else []
    user = extract_user(clean)
    corr_id = extract_corr_id(clean)

    return {
        "line_num": line_num,
        "timestamp": timestamp,
        "dt": parse_timestamp_dt(timestamp),
        "level": level,
        "severity": severity,
        "severities": severities,
        "host": host,
        "user": user,
        "corr_id": corr_id,
        "source_ip": source_ip,
        "ips": ips,
        "decoded_ps": decoded_ps,
        "decoded_ips": decoded_ips,
        "ip_str": ", ".join(ips) if ips else "-",
        "mitre_ids": matched_ids,
        "mitre_str": ", ".join(matched_ids) if matched_ids else "-",
        "mitre_names": " ".join(matched_names).lower(),
        "matches": matches,
        "raw": clean,
    }


def is_security_context_event(entry, suspect_ips, first_alert_dt_by_ip):
    """
    Strictly decide whether a non-alert log line is genuine security context for an incident.
    Prevents normal office traffic (like Cloudflare 1.1.1.1 or earlier LogonType=2) from polluting incidents.
    """
    low = entry["raw"].lower()

    if any(k in low for k in ("action=drop", "action=deny", "action=block")):
        return any(ip in suspect_ips for ip in entry["ips"])

    if "action=allow" in low or "fw-edge" in low:
        dest_ips = [ip for ip in entry["ips"] if ip != entry["source_ip"]]
        if not dest_ips:
            return False
        for dip in dest_ips:
            if dip in KNOWN_BENIGN_PUBLIC_IPS:
                continue
            if dip in suspect_ips:
                return True
            if is_external_ip(dip) and entry["source_ip"] in first_alert_dt_by_ip:
                first_dt = first_alert_dt_by_ip[entry["source_ip"]]
                if entry["dt"] is None or first_dt is None:
                    return True
                delta = (entry["dt"] - first_dt).total_seconds()
                if -60 <= delta <= 900:
                    return True
        return False

    high_signal_markers = (
        "eventid=5140",
        "eventid=5145",
        "eventid=4732",
        "eventid=4728",
        "sysmonid=11",
        "filecreated=",
        "accepted password",
        "accepted publickey",
        "7z.exe",
        "rar.exe",
        "compress-archive",
    )
    if any(m in low for m in high_signal_markers):
        return True

    if "eventid=4624" in low or "security[4624]" in low:
        is_remote_logon = any(
            k in low for k in ("logontype=3", "logontype=10", "logon type: 3", "logon type: 10")
        )
        if is_remote_logon and any(ip in suspect_ips for ip in entry["ips"]):
            return True
        if entry["source_ip"] and is_external_ip(entry["source_ip"]):
            return True
        if entry["corr_id"]:
            return True
        return False

    return False


def detect_chronological_brute_compromise(entries):
    """
    Verify brute-force -> compromise using strict chronological order:
    A successful login (4624 / Accepted) must happen AFTER >= 2 failed attempts
    AND match either the same Source IP or the same targeted non-generic username from a suspect IP.
    """
    win_fails_by_ip = {}
    win_fails_by_user = {}
    ssh_fails_by_ip = {}
    win_fail_total = 0
    ssh_fail_total = 0

    brute_compromise = False
    compromise_detail = None

    for e in entries:
        low = e["raw"].lower()
        src = e["source_ip"]
        usr = e["user"].lower() if e["user"] else None

        if "4625" in low or "badpassword" in low:
            win_fail_total += 1
            if src:
                win_fails_by_ip[src] = win_fails_by_ip.get(src, 0) + 1
            if usr and usr not in GENERIC_USERS:
                win_fails_by_user[usr] = win_fails_by_user.get(usr, 0) + 1
            continue

        if "failed password for" in low:
            ssh_fail_total += 1
            if src:
                ssh_fails_by_ip[src] = ssh_fails_by_ip.get(src, 0) + 1
            continue

        if ("4624" in low) and ("success" in low or "successfully logged on" in low):
            same_ip_after_fails = bool(src and win_fails_by_ip.get(src, 0) >= 2)
            same_user_external_after_fails = bool(
                usr
                and win_fails_by_user.get(usr, 0) >= 2
                and src
                and is_external_ip(src)
            )
            if same_ip_after_fails or same_user_external_after_fails:
                brute_compromise = True
                compromise_detail = f"from `{src}` as `{e['user'] or 'unknown'}`"

        if "accepted password" in low or "accepted publickey" in low:
            if src and ssh_fails_by_ip.get(src, 0) >= 2:
                brute_compromise = True
                compromise_detail = f"over SSH from `{src}`"

    return win_fail_total, ssh_fail_total, brute_compromise, compromise_detail


def correlate_incidents(parsed_logs):
    """
    Strong, deterministic rule-based incident correlation engine.
    - Separates distinct attacks on shared infrastructure (e.g., DC-01, FW-EDGE-01).
    - Requires strict chronological & IP verification for brute-force compromises.
    - Excludes routine benign internet destinations (1.1.1.1, Google, MSFT) from C2 linking.
    - Catches standalone CRITICAL alerts paired with suspicious outbound traffic or privilege changes.
    """
    alert_entries = [e for e in parsed_logs if e["matches"]]
    if not alert_entries:
        return []

    suspect_ips = set()
    suspect_users = set()
    suspect_hosts = set()
    suspect_corrs = set()
    first_alert_dt_by_ip = {}

    for e in alert_entries:
        all_e_ips = list(e["ips"]) + [
            ip for ip in e["decoded_ips"] if ip not in e["ips"]
        ]
        for ip in all_e_ips:
            suspect_ips.add(ip)
            if ip not in first_alert_dt_by_ip or (
                e["dt"] and first_alert_dt_by_ip[ip] and e["dt"] < first_alert_dt_by_ip[ip]
            ):
                first_alert_dt_by_ip[ip] = e["dt"]
        if e["user"] and e["user"].lower() not in GENERIC_USERS:
            suspect_users.add(e["user"].lower())
        if e["host"] and e["host"] != "-" and e["host"].upper() not in SHARED_INFRA_HOSTS:
            suspect_hosts.add(e["host"].upper())
        if e["corr_id"]:
            suspect_corrs.add(e["corr_id"])

    relevant = []
    for e in parsed_logs:
        if e["matches"]:
            relevant.append(e)
            continue
        if not is_security_context_event(e, suspect_ips, first_alert_dt_by_ip):
            continue
        shares_ip = any(ip in suspect_ips for ip in e["ips"])
        shares_user = bool(e["user"] and e["user"].lower() in suspect_users)
        shares_host = bool(
            e["host"] and e["host"] != "-" and e["host"].upper() in suspect_hosts
        )
        shares_corr = bool(e["corr_id"] and e["corr_id"] in suspect_corrs)
        if shares_ip or shares_user or shares_host or shares_corr:
            relevant.append(e)

    n = len(relevant)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    def get_pivot_keys(entry):
        keys = set()
        if entry["corr_id"]:
            keys.add(f"corr:{entry['corr_id']}")
        for ip in entry["ips"] + entry["decoded_ips"]:
            if ip in suspect_ips and ip not in KNOWN_BENIGN_PUBLIC_IPS:
                keys.add(f"ip:{ip}")
        if entry["user"] and entry["user"].lower() in suspect_users:
            keys.add(f"user:{entry['user'].lower()}")
        if (
            entry["host"]
            and entry["host"] != "-"
            and entry["host"].upper() in suspect_hosts
        ):
            keys.add(f"host:{entry['host'].upper()}")
        return keys

    key_last_seen = {}
    for idx, e in enumerate(relevant):
        pkeys = get_pivot_keys(e)
        for k in pkeys:
            if k in key_last_seen:
                prev_idx, prev_dt = key_last_seen[k]
                within_window = True
                if e["dt"] and prev_dt:
                    within_window = abs((e["dt"] - prev_dt).total_seconds()) <= 3600
                if within_window:
                    union(prev_idx, idx)
            key_last_seen[k] = (idx, e["dt"])

    clusters = {}
    for idx, e in enumerate(relevant):
        root = find(idx)
        clusters.setdefault(root, []).append(e)

    incidents = []
    for entries in clusters.values():
        entries.sort(key=lambda x: x["line_num"])
        tids = []
        tactics = []
        hosts = []
        users = []
        all_ips = []
        external_ips = []

        has_fw_drop = False
        has_outbound_c2 = False
        has_svc_rdp = False
        has_admin_group_add = False
        has_data_staging = False
        has_admin_share = False
        has_critical_alert = False

        for e in entries:
            low = e["raw"].lower()
            for tid, info in e["matches"]:
                if tid not in tids:
                    tids.append(tid)
                tactic = info.get("tactic", "")
                if tactic and tactic not in tactics:
                    tactics.append(tactic)
                if info.get("severity", "MEDIUM").upper() == "CRITICAL":
                    has_critical_alert = True

            if e["host"] and e["host"] != "-" and e["host"] not in hosts:
                hosts.append(e["host"])
            if e["user"] and e["user"] not in users:
                users.append(e["user"])

            for ip in e["ips"] + e["decoded_ips"]:
                if ip not in all_ips:
                    all_ips.append(ip)
                if is_external_ip(ip) and ip not in KNOWN_BENIGN_PUBLIC_IPS:
                    if ip not in external_ips:
                        external_ips.append(ip)

            if any(k in low for k in ("action=drop", "action=deny", "action=block")):
                has_fw_drop = True
            if ("action=allow" in low or "fw-edge" in low) and any(
                is_external_ip(ip) and ip not in KNOWN_BENIGN_PUBLIC_IPS
                for ip in e["ips"]
                if ip != e["source_ip"]
            ):
                has_outbound_c2 = True
            if (
                e["user"]
                and e["user"].lower().startswith("svc_")
                and ("logontype=10" in low or "rdp=true" in low)
            ):
                has_svc_rdp = True
            if "4732" in low or "4728" in low:
                has_admin_group_add = True
            if "7z.exe" in low or "rar.exe" in low or "compress-archive" in low:
                has_data_staging = True
            if "5140" in low or "5145" in low or "admin$" in low:
                has_admin_share = True

        failed_win, failed_ssh, has_brute_compromise, compromise_detail = (
            detect_chronological_brute_compromise(entries)
        )

        alert_count = sum(1 for e in entries if e["matches"])
        has_critical_context_chain = has_critical_alert and (
            has_outbound_c2 or has_admin_group_add or has_admin_share or has_data_staging
        )
        if (
            len(tids) < 2
            and (failed_win + failed_ssh) < 4
            and not has_svc_rdp
            and alert_count < 2
            and not has_critical_context_chain
        ):
            continue

        has_cred_dump = "T1003.001" in tids
        has_lateral = "T1569.002" in tids or "T1021.001" in tids or has_admin_share
        has_persistence = (
            "T1136.001" in tids or "T1547.001" in tids or "T1053.005" in tids
        )
        has_phishing = "T1566.001" in tids
        has_powershell = "T1059.001" in tids
        has_driver_evasion = "T1562" in tids

        findings = []
        if has_brute_compromise:
            findings.append(
                f"Brute-force attack ({failed_win + failed_ssh} failed logins) followed by a **confirmed successful login** {compromise_detail or ''}".strip()
            )
        elif (failed_win + failed_ssh) >= 4:
            if has_fw_drop:
                findings.append(
                    f"External brute-force burst ({failed_win + failed_ssh} failed logins) with **NO successful login** and firewall **Drop/Block** confirmed"
                )
            else:
                findings.append(
                    f"Active brute-force burst ({failed_win + failed_ssh} failed login attempts) with **no firewall block logged yet**"
                )

        if has_phishing and has_powershell:
            findings.append("Suspicious Office macro document spawned **hidden/encoded PowerShell**")
        elif has_powershell:
            findings.append("Hidden/encoded **PowerShell** command executed")

        if has_driver_evasion:
            findings.append("Unsigned kernel driver load attempt blocked by Windows (**BYOVD / Defense Evasion**)")

        if has_cred_dump:
            findings.append("**LSASS memory credential dumping** detected (passwords/hashes likely stolen)")

        if has_outbound_c2 and external_ips:
            findings.append(
                f"Suspicious **outbound connection** to external IP(s): `{', '.join(external_ips)}`"
            )

        if has_lateral:
            lat_parts = []
            if "T1569.002" in tids:
                lat_parts.append("PsExec/New Service (7045)")
            if has_admin_share:
                lat_parts.append("ADMIN$ share")
            if "T1021.001" in tids:
                lat_parts.append("Remote Desktop (RDP)")
            findings.append(f"**Lateral movement** across machines via {', '.join(lat_parts)}")

        if has_svc_rdp:
            findings.append("**Abnormal behavior:** A service account (`svc_*`) logged in interactively via RDP")

        if has_persistence:
            pers_parts = []
            if "T1136.001" in tids:
                pers_parts.append("Backdoor user created (4720)")
            if has_admin_group_add:
                pers_parts.append("Added to Administrators (4732)")
            if "T1547.001" in tids:
                pers_parts.append("Registry Run Key")
            if "T1053.005" in tids:
                pers_parts.append("Scheduled Task (4698)")
            findings.append(f"**Persistence established:** {', '.join(pers_parts)}")

        if has_data_staging:
            findings.append("**Possible data exfiltration prep:** Files compressed into an archive (`7z.exe`)")

        if len(tids) >= 4 and (has_cred_dump or has_lateral or has_brute_compromise):
            severity = "CRITICAL"
            title = "Multi-Stage Intrusion & Lateral Movement Kill Chain"
            verdict = "ESCALATE IMMEDIATELY — Isolate affected hosts, reset compromised accounts, and block attacker IP."
        elif has_brute_compromise:
            severity = "CRITICAL"
            title = "Brute Force Leading to Account Compromise"
            verdict = "ESCALATE IMMEDIATELY — Reset compromised user password, revoke sessions, and block source IP."
        elif has_cred_dump and (has_lateral or has_outbound_c2):
            severity = "CRITICAL"
            title = (
                "Credential Theft & Lateral Movement"
                if has_lateral
                else "Credential Dumping & Suspicious Outbound Activity"
            )
            verdict = "ESCALATE IMMEDIATELY — Isolate affected host(s), rotate credentials, and block external C2 IP."
        elif has_phishing and (has_powershell or has_driver_evasion):
            severity = "HIGH"
            title = "Phishing Macro Execution & Defense Evasion Attempt"
            verdict = "ESCALATE TO L2 — Isolate workstation, quarantine email attachment, and inspect dropped files."
        elif (failed_ssh >= 4 or failed_win >= 4) and not has_brute_compromise:
            severity = "MEDIUM"
            if has_fw_drop:
                title = "Blocked External Brute Force Burst (No Compromise Observed)"
                verdict = "VERIFY & CLOSE — All attempts failed and firewall blocked traffic; confirm IP remains blocked."
            else:
                title = "Active Brute Force Burst (No Compromise Observed)"
                verdict = "BLOCK & MONITOR — Confirm no successful login occurred and add the source IP to your firewall blocklist."
        else:
            severity = "CRITICAL" if has_critical_alert else "HIGH"
            title = f"Correlated Suspicious Activity ({len(tids)} Technique{'s' if len(tids) != 1 else ''} Linked)"
            verdict = "INVESTIGATE — Review linked timeline below and confirm whether activity is authorized."

        ordered_ips = list(external_ips) + [ip for ip in all_ips if ip not in external_ips]

        timestamps = [e["timestamp"] for e in entries if e["timestamp"] != "-"]
        time_span = (
            f"{timestamps[0]} -> {timestamps[-1]}"
            if len(timestamps) >= 2
            else (timestamps[0] if timestamps else "Unknown time")
        )

        incidents.append(
            {
                "title": title,
                "severity": severity,
                "verdict": verdict,
                "tids": tids,
                "tactics": tactics,
                "hosts": hosts,
                "users": users,
                "all_ips": ordered_ips,
                "external_ips": external_ips,
                "time_span": time_span,
                "findings": findings,
                "entries": entries,
                "line_nums": [e["line_num"] for e in entries],
            }
        )

    incidents.sort(
        key=lambda x: (SEVERITY_RANK.get(x["severity"], 0), len(x["tids"]), len(x["entries"])),
        reverse=True,
    )
    return incidents


def build_line_to_external_ips_map(incidents):
    """Map every correlated log line number -> linked external attacker/C2 IPs from its incident."""
    line_map = {}
    for inc in incidents:
        if not inc["external_ips"]:
            continue
        for ln in inc["line_nums"]:
            existing = line_map.setdefault(ln, [])
            for ip in inc["external_ips"]:
                if ip not in existing:
                    existing.append(ip)
    return line_map


def collect_alerts_from_entries(entries, line_to_ext_ips, severity_filter="ALL", search_term=""):
    """Collect deduplicated MITRE alerts, direct/linked IPs, and decoded commands from log entries."""
    detected_map = {}
    all_suspect_ips = []

    for entry in entries:
        if not entry["matches"]:
            continue

        line_ext_links = list(line_to_ext_ips.get(entry["line_num"], []))
        for dip in entry["decoded_ips"]:
            if is_external_ip(dip) and dip not in line_ext_links:
                line_ext_links.append(dip)

        for ip in entry["ips"] + line_ext_links:
            if ip not in all_suspect_ips:
                all_suspect_ips.append(ip)

        for tid, info in entry["matches"]:
            tech_sev = info.get("severity", "MEDIUM").upper()
            if severity_filter != "ALL" and tech_sev != severity_filter:
                continue
            if search_term in ("critical", "high", "medium") and tech_sev.lower() != search_term:
                continue

            if tid not in detected_map:
                detected_map[tid] = {
                    "tid": tid,
                    "info": info,
                    "direct_ips": list(entry["ips"]),
                    "linked_ext_ips": list(line_ext_links),
                    "decoded_cmds": [entry["decoded_ps"]] if entry["decoded_ps"] else [],
                    "matched_line": f"Line {entry['line_num']}: {entry['raw']}",
                }
            else:
                for ip in entry["ips"]:
                    if ip not in detected_map[tid]["direct_ips"]:
                        detected_map[tid]["direct_ips"].append(ip)
                for ip in line_ext_links:
                    if ip not in detected_map[tid]["linked_ext_ips"]:
                        detected_map[tid]["linked_ext_ips"].append(ip)
                if (
                    entry["decoded_ps"]
                    and entry["decoded_ps"] not in detected_map[tid]["decoded_cmds"]
                ):
                    detected_map[tid]["decoded_cmds"].append(entry["decoded_ps"])

    matched_entries = sorted(
        detected_map.values(),
        key=lambda x: SEVERITY_RANK.get(x["info"].get("severity", "MEDIUM").upper(), 1),
        reverse=True,
    )
    detected_ids = [x["tid"] for x in matched_entries]
    predicted_steps = []
    for item in matched_entries:
        predicted_steps.extend(item["info"]["next_steps"])

    return matched_entries, detected_ids, predicted_steps, all_suspect_ips


def build_navigator_layer_json(detected_ids, predicted_steps, chains):
    """Build MITRE ATT&CK Navigator JSON purely in memory (multi-user safe, v20 / 5.3.2)."""
    techniques = []
    seen = set()

    for tid in detected_ids:
        info = chains.get(tid)
        if not info:
            continue
        key = (tid, info.get("tactic_slug", ""))
        if key not in seen:
            seen.add(key)
            techniques.append(
                {
                    "techniqueID": tid,
                    "tactic": info.get("tactic_slug", ""),
                    "color": "#f43f5e",
                    "comment": f"DETECTED [{info.get('severity', 'MEDIUM')}]: {info['name']}",
                    "enabled": True,
                    "showSubtechniques": False,
                }
            )

    for step in predicted_steps:
        key = (step["id"], step.get("tactic_slug", ""))
        if key not in seen:
            seen.add(key)
            techniques.append(
                {
                    "techniqueID": step["id"],
                    "tactic": step.get("tactic_slug", ""),
                    "color": "#f59e0b",
                    "comment": f"RECOMMENDED NEXT CHECK: {step['name']}",
                    "enabled": True,
                    "showSubtechniques": False,
                }
            )

    layer = {
        "name": "SOC-NextStep Investigation Layer",
        "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Generated by SOC-NextStep on {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        "filters": {"platforms": ["Windows", "Linux"]},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": techniques,
        "legendItems": [
            {"label": "Detected Alert", "color": "#f43f5e"},
            {"label": "Next Step to Check", "color": "#f59e0b"},
        ],
    }
    return json.dumps(layer, indent=2)


def build_plain_ticket_text(detected_ids, chains, source_label, suspect_ips, selected_siem):
    alert_lines = []
    for tid in detected_ids:
        info = chains[tid]
        alert_lines.append(f"  - [{info.get('severity', 'MEDIUM')}] {tid}: {info['name']}")

    next_checks = []
    for tid in detected_ids:
        for step in chains[tid]["next_steps"]:
            label = f"{step['id']} ({step['name']})"
            if label not in next_checks:
                next_checks.append(label)

    ip_display = ", ".join(suspect_ips) if suspect_ips else "Not found in log"
    return (
        f"SOC L1 -> L2 HANDOVER SUMMARY\n"
        f"--------------------------------------------------\n"
        f"Time Checked   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Log / Input    : {source_label}\n"
        f"SIEM Used      : {selected_siem}\n"
        f"Suspect IP(s)  : {ip_display}\n"
        f"\n"
        f"Alerts Found ({len(detected_ids)}):\n"
        + "\n".join(alert_lines)
        + "\n\n"
        f"Recommended L2 Follow-Up Checks:\n"
        f"  {', '.join(next_checks)}\n"
        f"\n"
        f"Action Requested:\n"
        f"  Please review the alerts above, confirm whether activity is authorized,\n"
        f"  and advise on containment (host isolation / password reset / IP block)."
    )


def render_external_ip_row(ip_str, label_prefix="External IP", extra_note=""):
    """Render 1-click VirusTotal & AbuseIPDB buttons ONLY for external public IPs."""
    valid_ip = validate_ipv4(ip_str)
    if not valid_ip or not is_external_ip(valid_ip):
        return

    ip_kind = classify_ip(valid_ip)
    tag = "*(External · sample doc IP)*" if ip_kind == "demo_external" else "*(External Public IP)*"
    note_suffix = f" · {extra_note}" if extra_note else ""

    c_label, c_vt, c_ab = st.columns([2.7, 1.15, 1.15], vertical_alignment="center")
    with c_label:
        st.markdown(f"**{label_prefix}:** `{valid_ip}` {tag}{note_suffix}")
    with c_vt:
        st.link_button(
            "VirusTotal ↗",
            f"https://www.virustotal.com/gui/ip-address/{valid_ip}",
            width="stretch",
        )
    with c_ab:
        st.link_button(
            "AbuseIPDB ↗",
            f"https://www.abuseipdb.com/check/{valid_ip}",
            width="stretch",
        )


def render_ip_summary_block(direct_ips=None, linked_external_ips=None, heading=True):
    """
    Cleanly separate External IPs (clickable VirusTotal/AbuseIPDB buttons)
    from Internal LAN IPs (one quiet plain-text line, zero clutter buttons).
    """
    direct_ips = direct_ips or []
    linked_external_ips = linked_external_ips or []

    ext_rows = []
    seen_ext = set()
    for ip in linked_external_ips:
        valid = validate_ipv4(ip)
        if valid and is_external_ip(valid) and valid not in seen_ext:
            seen_ext.add(valid)
            note = "" if valid in direct_ips else "from decoded command / correlated logs"
            lbl = "External IP" if valid in direct_ips else "Linked Attacker IP"
            ext_rows.append((valid, lbl, note))

    for ip in direct_ips:
        valid = validate_ipv4(ip)
        if valid and is_external_ip(valid) and valid not in seen_ext:
            seen_ext.add(valid)
            ext_rows.append((valid, "External Source IP", ""))

    internal_ips = []
    for ip in direct_ips:
        valid = validate_ipv4(ip)
        if valid and not is_external_ip(valid) and valid not in internal_ips:
            internal_ips.append(valid)

    if ext_rows:
        if heading:
            st.markdown("**External IP Reputation Check (1-Click Redirect):**")
        for ip, lbl, note in ext_rows[:4]:
            render_external_ip_row(ip, label_prefix=lbl, extra_note=note)

    if internal_ips:
        ip_list = ", ".join(f"`{ip}`" for ip in internal_ips[:6])
        ip_word = "Internal LAN IP" if len(internal_ips) == 1 else "Internal LAN IPs"
        st.caption(
            f"{ip_word} involved: {ip_list} — private company network (check internally; no public VirusTotal/AbuseIPDB lookup needed)."
        )


def render_incident_card(inc, idx, total):
    sev = inc["severity"]
    palette = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["MEDIUM"])
    safe_title = html.escape(inc["title"])
    safe_verdict = html.escape(inc["verdict"])
    stage_chain = html.escape(" -> ".join(inc["tactics"])) if inc["tactics"] else "Detected Activity"

    with st.container(border=True):
        st.markdown(
            f"""
            <div style="background-color:{palette['bg']}; border-left:5px solid {palette['border']}; padding:14px 18px; border-radius:8px; margin-bottom:12px;">
                <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px;">
                    <span style="color:{palette['text']}; font-size:0.82rem; font-weight:700; letter-spacing:0.6px;">
                        CORRELATED INCIDENT {idx} OF {total} &bull; {len(inc['entries'])} LINKED EVENTS
                    </span>
                    <span style="background-color:{palette['badge']}; color:{palette['badge_text']}; font-size:0.75rem; font-weight:800; padding:3px 10px; border-radius:999px;">
                        {html.escape(sev)} PRIORITY
                    </span>
                </div>
                <div style="color:#F8FAFC; font-size:1.28rem; font-weight:700; margin-top:6px;">
                    {safe_title}
                </div>
                <div style="color:#CBD5E1; font-size:0.88rem; margin-top:4px;">
                    <strong>Attack Stages:</strong> {stage_chain}
                </div>
                <div style="color:#F8FAFC; font-size:0.93rem; margin-top:8px; background-color:rgba(11,17,32,0.55); padding:8px 12px; border-radius:6px; border:1px solid rgba(255,255,255,0.06);">
                    <strong>Recommended Action:</strong> {safe_verdict}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        m1, m2, m3 = st.columns(3)
        m1.markdown(f"**Time Window:** `{inc['time_span']}`")
        m2.markdown(f"**Hosts Involved:** `{', '.join(inc['hosts']) if inc['hosts'] else '-'}`")
        m3.markdown(f"**Accounts Involved:** `{', '.join(inc['users']) if inc['users'] else '-'}`")

        st.markdown("**Why These Logs Were Linked Together:**")
        for f_item in inc["findings"]:
            st.markdown(f"- {f_item}")

        if inc["all_ips"]:
            render_ip_summary_block(
                direct_ips=inc["all_ips"],
                linked_external_ips=inc["external_ips"],
                heading=True,
            )

        with st.expander(
            f"View Correlated Incident Timeline ({len(inc['entries'])} events in order)",
            expanded=(idx == 1),
        ):
            inc_rows = [
                {
                    "Line": e["line_num"],
                    "Timestamp": e["timestamp"],
                    "Host": e["host"],
                    "IP(s)": e["ip_str"],
                    "MITRE ID": e["mitre_str"],
                    "Raw Log": e["raw"],
                }
                for e in inc["entries"]
            ]
            st.dataframe(
                inc_rows,
                width="stretch",
                hide_index=True,
                column_config={
                    "Line": st.column_config.NumberColumn(width=65),
                    "Timestamp": st.column_config.TextColumn(width=185),
                    "Host": st.column_config.TextColumn(width=130),
                    "IP(s)": st.column_config.TextColumn(width=200),
                    "MITRE ID": st.column_config.TextColumn(width=120),
                    "Raw Log": st.column_config.TextColumn(
                        width=compute_raw_log_width(inc["entries"])
                    ),
                },
            )

        st.button(
            f"Focus Main Table & Alert Cards on Incident #{idx}",
            key=f"focus_inc_btn_{idx}",
            width="stretch",
            on_click=focus_incident,
            args=(inc["line_nums"], f"Incident #{idx}: {inc['title']}"),
        )


def render_technique_card(
    tid,
    info,
    selected_siem,
    direct_ips=None,
    linked_external_ips=None,
    decoded_commands=None,
    matched_line=None,
    alert_index=None,
    total_alerts=None,
):
    sev = info.get("severity", "MEDIUM").upper()
    palette = SEVERITY_COLORS.get(sev, SEVERITY_COLORS["MEDIUM"])
    counter_label = (
        f"ALERT {alert_index} OF {total_alerts} &bull; "
        if alert_index is not None and total_alerts is not None
        else ""
    )

    direct_ips = direct_ips or []
    linked_external_ips = [ip for ip in (linked_external_ips or []) if ip not in direct_ips]
    decoded_commands = decoded_commands or []

    direct_external = [ip for ip in direct_ips if is_external_ip(ip)]
    if direct_external:
        primary_ip = direct_external[0]
    elif linked_external_ips:
        primary_ip = linked_external_ips[0]
    elif direct_ips:
        primary_ip = direct_ips[0]
    else:
        primary_ip = "<SUSPECT_IP>"

    safe_tactic = html.escape(info.get("tactic", "").upper())
    safe_tid = html.escape(tid)
    safe_name = html.escape(info.get("name", ""))
    safe_explanation = html.escape(
        info.get("simple_explanation", info.get("summary", ""))
    )

    with st.container(border=True):
        st.markdown(
            f"""
            <div style="background-color:{palette['bg']}; border-left:5px solid {palette['border']}; padding:14px 18px; border-radius:8px; margin-bottom:12px;">
                <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px;">
                    <span style="color:{palette['text']}; font-size:0.82rem; font-weight:700; letter-spacing:0.6px;">
                        {counter_label}{safe_tactic}
                    </span>
                    <span style="background-color:{palette['badge']}; color:{palette['badge_text']}; font-size:0.75rem; font-weight:800; padding:3px 10px; border-radius:999px; letter-spacing:0.5px;">
                        {html.escape(sev)} PRIORITY
                    </span>
                </div>
                <div style="color:#F8FAFC; font-size:1.28rem; font-weight:700; margin-top:6px;">
                    {safe_tid} &mdash; {safe_name}
                </div>
                <div style="color:#E2E8F0; font-size:0.96rem; margin-top:6px; line-height:1.45;">
                    <strong>What happened:</strong> {safe_explanation}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Clean IP block: buttons ONLY on external IPs; internal LAN IPs shown as one quiet line
        if linked_external_ips or direct_ips:
            render_ip_summary_block(
                direct_ips=direct_ips,
                linked_external_ips=linked_external_ips,
                heading=True,
            )

        if decoded_commands:
            st.markdown("**Auto-Decoded Hidden PowerShell Command(s):**")
            for dec in decoded_commands[:2]:
                st.code(dec, language="text")

        if matched_line:
            st.markdown("**First Matching Log Line:**")
            st.code(matched_line, language="text")

        checklist = info.get("l1_checklist", [])
        tp_vs_fp = info.get("tp_vs_fp", {})
        if checklist or tp_vs_fp:
            g1, g2 = st.columns(2)
            with g1:
                st.markdown("**30-Second L1 Checklist**")
                for idx, item in enumerate(checklist, start=1):
                    st.markdown(f"{idx}. {item}")
            with g2:
                st.markdown("**Real Attack vs. Normal Activity**")
                if tp_vs_fp.get("true_positive"):
                    safe_tp = html.escape(tp_vs_fp["true_positive"])
                    st.markdown(
                        f"""
                        <div style="background-color:#27131B; border-left:3px solid #F43F5E; padding:8px 12px; border-radius:6px; margin-bottom:8px; font-size:0.9rem;">
                            <strong style="color:#FDA4AF;">Likely Real Attack:</strong> {safe_tp}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                if tp_vs_fp.get("false_positive"):
                    safe_fp = html.escape(tp_vs_fp["false_positive"])
                    st.markdown(
                        f"""
                        <div style="background-color:#0C2620; border-left:3px solid #10B981; padding:8px 12px; border-radius:6px; margin-bottom:8px; font-size:0.9rem;">
                            <strong style="color:#6EE7B7;">Likely Normal:</strong> {safe_fp}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

        decision = info.get("decision_guide", {})
        if decision.get("close_if") or decision.get("escalate_if"):
            st.markdown("**Escalate or Close? (Decision Guide)**")
            d1, d2 = st.columns(2)
            with d1:
                if decision.get("close_if"):
                    safe_close = html.escape(decision["close_if"])
                    st.markdown(
                        f"""
                        <div style="background-color:#0C2620; border:1px solid #065F46; padding:10px 12px; border-radius:8px; font-size:0.9rem;">
                            <strong style="color:#6EE7B7;">Close as Safe if:</strong><br>{safe_close}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            with d2:
                if decision.get("escalate_if"):
                    safe_esc = html.escape(decision["escalate_if"])
                    st.markdown(
                        f"""
                        <div style="background-color:#27131B; border:1px solid #881337; padding:10px 12px; border-radius:8px; font-size:0.9rem;">
                            <strong style="color:#FDA4AF;">Escalate to L2 immediately if:</strong><br>{safe_esc}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

        st.markdown(
            f"**What the Attacker Might Try Next** *(Queries ready for `{selected_siem}`)*"
        )
        for i, step in enumerate(info["next_steps"], start=1):
            siem_query = get_siem_query(step, selected_siem, primary_ip)
            os_cmd = step["os_query"].replace("<SUSPECT_IP>", primary_ip)

            with st.expander(
                f"Next Check {i}: [{step['id']}] {step['name']}",
                expanded=(i == 1),
            ):
                st.markdown(f"**Why check this:** {step['why']}")
                st.markdown(f"**Where to look:** {step['check_logs']}")
                st.markdown(
                    f"**{selected_siem} Query** *(hover & click copy icon on top-right)*"
                )
                st.code(siem_query, language="sql")
                st.markdown("**Windows PowerShell / Linux Command**")
                st.code(os_cmd, language="powershell")


def render_export_panel(
    detected_ids, predicted_steps, chains, source_label, suspect_ips, selected_siem
):
    layer_json = build_navigator_layer_json(detected_ids, predicted_steps, chains)

    st.divider()
    st.subheader("Copy-Paste Escalation Summary & Attack Map")
    st.caption(
        "Paste this handover note directly into Jira, ServiceNow, or your team chat when escalating to L2."
    )
    ticket = build_plain_ticket_text(
        detected_ids, chains, source_label, suspect_ips, selected_siem
    )
    st.code(ticket, language="text")

    col1, col2 = st.columns([1, 2])
    with col1:
        st.download_button(
            label="Download attack_layer.json",
            data=layer_json,
            file_name="attack_layer.json",
            mime="application/json",
            width="stretch",
        )
    with col2:
        st.link_button(
            label="Open MITRE ATT&CK Navigator",
            url="https://mitre-attack.github.io/attack-navigator/",
            width="stretch",
        )


def main():
    try:
        chains = load_chains()
    except Exception as exc:
        st.error(
            f"Could not load alert rules from `data/attack_chains.json`: {exc}"
        )
        return

    # Persistent session state across mode switches
    st.session_state.setdefault("active_log_text", None)
    st.session_state.setdefault("active_log_name", None)
    st.session_state.setdefault("upload_warning", None)
    st.session_state.setdefault("truncated_notice", None)
    st.session_state.setdefault("show_incidents", False)
    st.session_state.setdefault("focused_incident_lines", None)
    st.session_state.setdefault("focused_incident_title", None)
    st.session_state.setdefault("uploader_key", 0)
    st.session_state.setdefault("log_search", "")
    st.session_state.setdefault("severity_filter", "ALL")
    st.session_state.setdefault("level_filter", "ALL")
    st.session_state.setdefault("only_mitre", False)
    st.session_state.setdefault("lookup_query", "4625")
    st.session_state.setdefault("selected_siem", SIEM_OPTIONS[0])

    st.title("SOC-NextStep")
    st.caption(
        "SOC Alert Helper — Understand alerts fast, correlate multi-step attacks, and know what to check next."
    )

    with st.expander("New to SOC? 3-Step Quick Guide", expanded=False):
        st.markdown(
            """
            1. **Pick Your SIEM (Left Sidebar):** Choose Splunk, Microsoft Sentinel, QRadar, Elastic, or Wazuh so every hunting query matches your workplace.
            2. **Scan Logs & Select Rows:** Upload any `.txt` / `.log` file, click **Check Logs**, and check **one or multiple rows** in the table to inspect just those alerts—or click **Auto-Correlate Incidents** to connect full attack stories.
            3. **Decide & Act Fast:** Check external IPs on **VirusTotal** or **AbuseIPDB** in 1 click, follow the **Escalate or Close?** guide, and copy the handover ticket.
            """
        )

    demo_options = []
    if os.path.exists(SAMPLE_INTERVIEW_PATH):
        demo_options.append(("Try Interview Incident Case", SAMPLE_INTERVIEW_PATH))
    if os.path.exists(SAMPLE_400_PATH):
        demo_options.append(("Try 420+ Enterprise Sample", SAMPLE_400_PATH))
    elif os.path.exists(SAMPLE_55_PATH):
        demo_options.append(("Try Demo Sample", SAMPLE_55_PATH))

    with st.sidebar:
        st.header("Controls")
        mode = st.radio("Select Mode", ["Log File Scan & Correlation", "Quick Lookup"])

        selected_siem = st.selectbox(
            "Select Your SIEM",
            SIEM_OPTIONS,
            key="selected_siem",
            help="Automatically switches all copy-paste hunting queries to your team's SIEM.",
        )

        st.divider()
        if mode == "Quick Lookup":
            st.subheader("Quick-Click Examples")
            for ex_idx, (label, trigger) in enumerate(QUICK_EXAMPLES):
                st.button(
                    label,
                    key=f"quick_ex_{ex_idx}",
                    width="stretch",
                    on_click=set_lookup_query,
                    args=(trigger,),
                )

            st.divider()
            raw_ip_override = st.text_input(
                "Suspect IP (optional)",
                placeholder="e.g. 198.51.100.88",
                help="Enter an IPv4 address to auto-fill queries and unlock 1-click VirusTotal & AbuseIPDB checks for external IPs.",
            ).strip()
        else:
            raw_ip_override = ""
            st.info(
                "Privacy Note: Never upload confidential company logs to a public demo. Run this tool locally for private investigations."
            )
            if demo_options:
                st.caption("Exploring without a log file?")
                for d_idx, (btn_label, path) in enumerate(demo_options):
                    st.button(
                        btn_label,
                        key=f"demo_btn_{d_idx}",
                        width="stretch",
                        on_click=load_demo_sample,
                        args=(path,),
                    )

    # ======================== MODE 1: QUICK LOOKUP ========================
    if mode == "Quick Lookup":
        query = st.text_input(
            "Type an Event ID, keyword, Priority (CRITICAL / HIGH / MEDIUM), or MITRE ID",
            key="lookup_query",
            placeholder="Examples: 4625, powershell, winword, 7045, HIGH, CRITICAL, T1110, sshd",
        ).strip()

        detected_ips = []
        if raw_ip_override:
            valid_override = validate_ipv4(raw_ip_override)
            if valid_override:
                detected_ips = [valid_override]
            else:
                st.warning(
                    "Suspect IP must be a valid IPv4 address (for example: `198.51.100.88`). Showing `<SUSPECT_IP>` placeholder instead."
                )

        if query:
            matches = quick_lookup_matches(query, chains)

            if not matches:
                st.warning(
                    "No matching alert guide found. Try clicking any example on the left, or type `CRITICAL`, `HIGH`, `4625`, `powershell`, `winword`, or `7045`."
                )
                return

            matches.sort(
                key=lambda x: SEVERITY_RANK.get(x[1].get("severity", "MEDIUM").upper(), 1),
                reverse=True,
            )

            if not detected_ips:
                detected_ips = extract_all_ips(query)

            detected_ids = [tid for tid, _ in matches]
            predicted_steps = []

            for idx, (tid, info) in enumerate(matches, start=1):
                predicted_steps.extend(info["next_steps"])
                render_technique_card(
                    tid,
                    info,
                    selected_siem=selected_siem,
                    direct_ips=detected_ips,
                    alert_index=idx,
                    total_alerts=len(matches),
                )

            render_export_panel(
                detected_ids, predicted_steps, chains, query, detected_ips, selected_siem
            )

    # ======================== MODE 2: LOG FILE SCAN ========================
    else:
        col_up, col_check, col_clear = st.columns([3, 1.1, 1], vertical_alignment="bottom")
        with col_up:
            uploaded_file = st.file_uploader(
                "Upload a log file (.txt or .log, up to 5 MB)",
                type=["txt", "log"],
                key=f"log_uploader_{st.session_state['uploader_key']}",
            )
        with col_check:
            check_clicked = st.button("Check Logs", type="primary", width="stretch")
        with col_clear:
            st.button(
                "Clear File",
                width="stretch",
                disabled=(st.session_state["active_log_text"] is None and uploaded_file is None),
                on_click=clear_loaded_file,
            )

        if check_clicked:
            if uploaded_file is None:
                if st.session_state["active_log_text"] is None:
                    st.session_state["upload_warning"] = (
                        "Please upload a `.txt` or `.log` file first before clicking **Check Logs**."
                    )
            else:
                raw_bytes = uploaded_file.getvalue()
                if len(raw_bytes) > MAX_UPLOAD_BYTES:
                    st.session_state["upload_warning"] = (
                        f"File is too large ({len(raw_bytes) / (1024 * 1024):.1f} MB). Please upload a log file under 5 MB."
                    )
                else:
                    decoded = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff")
                    if not decoded.strip():
                        st.session_state["upload_warning"] = (
                            "The uploaded file is empty. Please upload a log file with at least one log line."
                        )
                    else:
                        non_empty = [l for l in decoded.splitlines() if l.strip()]
                        if len(non_empty) > MAX_LOG_LINES:
                            decoded = "\n".join(non_empty[:MAX_LOG_LINES])
                            st.session_state["truncated_notice"] = (
                                f"Loaded the first {MAX_LOG_LINES:,} log lines for fast browser performance."
                            )
                        else:
                            st.session_state["truncated_notice"] = None

                        st.session_state["active_log_text"] = decoded
                        st.session_state["active_log_name"] = uploaded_file.name
                        st.session_state["upload_warning"] = None
                        st.session_state["show_incidents"] = False
                        reset_filters()
                        st.rerun()

        if st.session_state.get("upload_warning"):
            st.warning(st.session_state["upload_warning"])

        log_text = st.session_state["active_log_text"]
        source_label = st.session_state["active_log_name"]

        if (
            uploaded_file is not None
            and source_label is not None
            and uploaded_file.name != source_label
        ):
            st.info(
                f"New file selected: **{uploaded_file.name}**. Click **Check Logs** to scan this new file."
            )

        if not log_text:
            if uploaded_file is not None:
                st.info(
                    f"File ready: **{uploaded_file.name}**. Click **Check Logs** to scan it."
                )
            else:
                st.info(
                    "Upload a `.txt` or `.log` file above and click **Check Logs** to find alerts and correlate incidents."
                )
            return

        if st.session_state.get("truncated_notice"):
            st.info(st.session_state["truncated_notice"])

        raw_lines = [l for l in log_text.splitlines() if l.strip()]
        parsed_logs = [parse_log_line(i, line, chains) for i, line in enumerate(raw_lines, start=1)]

        # Run correlation once in background so alert cards know linked external attacker IPs
        all_incidents = correlate_incidents(parsed_logs)
        line_to_ext_ips = build_line_to_external_ips_map(all_incidents)

        # Active file bar + 1-Click Auto-Correlate Incidents button
        bar1, bar2 = st.columns([2.6, 1.4], vertical_alignment="center")
        with bar1:
            st.success(f"Active File: **{source_label}** — {len(raw_lines)} log lines analyzed")
        with bar2:
            if st.session_state["show_incidents"]:
                if st.button("Hide Incident Correlation", width="stretch"):
                    st.session_state["show_incidents"] = False
                    st.rerun()
            else:
                inc_badge = f" ({len(all_incidents)} found)" if all_incidents else ""
                if st.button(
                    f"Auto-Correlate Incidents{inc_badge}",
                    type="primary",
                    width="stretch",
                ):
                    st.session_state["show_incidents"] = True
                    st.rerun()

        # --- Smart Rule-Based Incident Correlation Panel ---
        if st.session_state["show_incidents"]:
            st.subheader("Smart Rule-Based Incident Correlation")
            st.caption(
                "Analyzes the entire uploaded log file (even when table filters are active below) so linked WARN/INFO clues are never missed."
            )
            if not all_incidents:
                st.info(
                    "No multi-stage correlated incidents or brute-force bursts were detected in this file. Review individual alerts below."
                )
            else:
                for inc_idx, inc in enumerate(all_incidents, start=1):
                    render_incident_card(inc, inc_idx, len(all_incidents))
            st.divider()

        # Focused incident banner
        focused_lines = st.session_state.get("focused_incident_lines")
        focused_title = st.session_state.get("focused_incident_title")
        if focused_lines:
            fb1, fb2 = st.columns([3.2, 1], vertical_alignment="center")
            with fb1:
                st.info(
                    f"Focused View: **{focused_title}** ({len(focused_lines)} correlated log lines)"
                )
            with fb2:
                st.button(
                    "Show Full Log File",
                    width="stretch",
                    on_click=clear_incident_focus,
                )

        alert_ips_all = []
        for entry in parsed_logs:
            if entry["matches"]:
                for ip in entry["ips"]:
                    if ip not in alert_ips_all:
                        alert_ips_all.append(ip)

        # --- Clean Main Search + Collapsible Filter Drawer ---
        search_term = st.text_input(
            "Search Logs (Date, IP, Username, Hostname, Event ID, or Priority like HIGH / CRITICAL)",
            key="log_search",
            placeholder="Try: CRITICAL  |  HIGH  |  198.51.100.88  |  r.sharma  |  2026-12-24",
        ).strip().lower()

        filters_active = (
            st.session_state.get("severity_filter", "ALL") != "ALL"
            or st.session_state.get("level_filter", "ALL") != "ALL"
            or st.session_state.get("only_mitre", False)
        )

        with st.expander("Filter Options & Quick IP Pivots", expanded=filters_active):
            if alert_ips_all:
                st.caption("Click any suspicious IP to trace all its activity:")
                btn_cols = st.columns(min(len(alert_ips_all) + 1, 6))
                btn_cols[0].button(
                    "Show All",
                    key="pivot_ip_all",
                    width="stretch",
                    on_click=set_log_search,
                    args=("",),
                )
                for idx, ip in enumerate(alert_ips_all[:5], start=1):
                    btn_cols[idx].button(
                        f"IP: {ip}",
                        key=f"pivot_ip_{idx}",
                        width="stretch",
                        on_click=set_log_search,
                        args=(ip,),
                    )

            f1, f2, f3 = st.columns([1.2, 1.2, 1], vertical_alignment="bottom")
            with f1:
                severity_filter = st.selectbox(
                    "Alert Priority",
                    ["ALL", "CRITICAL", "HIGH", "MEDIUM"],
                    key="severity_filter",
                )
            with f2:
                level_filter = st.selectbox(
                    "Log Level",
                    ["ALL", "ALERT", "WARN", "ERROR", "INFO"],
                    key="level_filter",
                )
            with f3:
                only_mitre = st.checkbox("Suspicious Alerts Only", key="only_mitre")

        # Apply filters (multi-severity safe)
        focused_set = set(focused_lines) if focused_lines else None
        filtered_logs = []
        for entry in parsed_logs:
            if focused_set is not None and entry["line_num"] not in focused_set:
                continue
            if search_term:
                searchable_blob = (
                    f"{entry['raw']} {' '.join(entry['severities'])} {entry['mitre_str']} {entry['mitre_names']}"
                ).lower()
                if search_term not in searchable_blob:
                    continue
            if severity_filter != "ALL" and severity_filter not in entry["severities"]:
                continue
            if level_filter != "ALL" and entry["level"] != level_filter:
                continue
            if only_mitre and not entry["mitre_ids"]:
                continue
            filtered_logs.append(entry)

        # Full-table alert stats for top KPI metrics
        all_matched_entries, all_detected_ids, all_predicted_steps, all_table_suspect_ips = (
            collect_alerts_from_entries(
                filtered_logs, line_to_ext_ips, severity_filter, search_term
            )
        )

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Lines", len(parsed_logs))
        m2.metric("Matching Lines", len(filtered_logs))
        m3.metric("Alerts Found", len(all_detected_ids))
        m4.metric("Suspect IPs", len(all_table_suspect_ips))

        # --- Multi-Row Selectable Log Table with Full Horizontal Scroll ---
        st.markdown(
            "#### Matching Log Lines *(check 1 or multiple rows to focus the alert cards below — scroll right for full log text)*"
        )
        selected_entries = []
        if filtered_logs:
            table_rows = [
                {
                    "Line": e["line_num"],
                    "Timestamp": e["timestamp"],
                    "Level": e["level"],
                    "Priority": e["severity"] if e["severity"] != "NONE" else "-",
                    "Host": e["host"],
                    "IP(s)": e["ip_str"],
                    "MITRE ID": e["mitre_str"],
                    "Raw Log": e["raw"],
                }
                for e in filtered_logs
            ]
            selection = st.dataframe(
                table_rows,
                width="stretch",
                hide_index=True,
                on_select="rerun",
                selection_mode="multi-row",
                column_config={
                    "Line": st.column_config.NumberColumn(width=65),
                    "Timestamp": st.column_config.TextColumn(width=185),
                    "Level": st.column_config.TextColumn(width=80),
                    "Priority": st.column_config.TextColumn(width=95),
                    "Host": st.column_config.TextColumn(width=130),
                    "IP(s)": st.column_config.TextColumn(width=210),
                    "MITRE ID": st.column_config.TextColumn(width=120),
                    "Raw Log": st.column_config.TextColumn(
                        width=compute_raw_log_width(filtered_logs)
                    ),
                },
            )

            selected_indices = (
                selection.selection.rows if selection and selection.selection else []
            )
            selected_entries = [
                filtered_logs[i] for i in selected_indices if i < len(filtered_logs)
            ]

            if selected_entries:
                if len(selected_entries) == 1:
                    chosen = selected_entries[0]
                    st.markdown(
                        f"**Selected Log — Line {chosen['line_num']} (Priority: {chosen['severity']} | MITRE: {chosen['mitre_str']}):**"
                    )
                    st.code(chosen["raw"], language="text")
                else:
                    st.markdown(
                        f"**Selected Log Lines ({len(selected_entries)} rows checked):**"
                    )
                    combined_raw = "\n".join(
                        f"Line {e['line_num']} [{e['mitre_str']}]: {e['raw']}"
                        for e in selected_entries
                    )
                    st.code(combined_raw, language="text")

                sel_decoded = []
                for e in selected_entries:
                    if e["decoded_ps"] and e["decoded_ps"] not in sel_decoded:
                        sel_decoded.append(e["decoded_ps"])
                if sel_decoded:
                    st.markdown("**Auto-Decoded Base64 PowerShell Payload(s):**")
                    for dec in sel_decoded[:3]:
                        st.code(dec, language="text")

                sel_direct_ips = []
                sel_linked_ext_ips = []
                for e in selected_entries:
                    for ip in e["ips"]:
                        if ip not in sel_direct_ips:
                            sel_direct_ips.append(ip)
                    for ip in e["decoded_ips"]:
                        if is_external_ip(ip) and ip not in sel_linked_ext_ips:
                            sel_linked_ext_ips.append(ip)
                    if e["matches"]:
                        for ip in line_to_ext_ips.get(e["line_num"], []):
                            if ip not in sel_linked_ext_ips:
                                sel_linked_ext_ips.append(ip)

                if sel_direct_ips or sel_linked_ext_ips:
                    render_ip_summary_block(
                        direct_ips=sel_direct_ips,
                        linked_external_ips=sel_linked_ext_ips,
                        heading=False,
                    )
        else:
            st.warning("No log lines matched your current search or filter.")

        # --- Bottom Alert Cards, Handover Ticket & Navigator Export ---
        if selected_entries:
            matched_entries, detected_ids, predicted_steps, active_suspect_ips = (
                collect_alerts_from_entries(
                    selected_entries, line_to_ext_ips, severity_filter, search_term
                )
            )
            row_word = "row" if len(selected_entries) == 1 else "rows"
            alert_word = "alert" if len(matched_entries) == 1 else "alerts"
            total_word = "alert" if len(all_matched_entries) == 1 else "alerts"

            st.divider()
            if matched_entries:
                st.info(
                    f"Showing **{len(matched_entries)} {alert_word}** from **{len(selected_entries)} selected {row_word}** — uncheck rows in the table above to view all {len(all_matched_entries)} {total_word}."
                )
                st.subheader(
                    f"Selected Alerts to Review ({len(matched_entries)}) — Highest Priority First"
                )
            else:
                st.info(
                    f"No alert matched on the **{len(selected_entries)} selected {row_word}** (routine log activity). Uncheck rows in the table above to view all {len(all_matched_entries)} {total_word}."
                )
                return
        else:
            matched_entries = all_matched_entries
            detected_ids = all_detected_ids
            predicted_steps = all_predicted_steps
            active_suspect_ips = all_table_suspect_ips

            if matched_entries:
                st.divider()
                st.subheader(
                    f"Alerts to Review ({len(matched_entries)}) — Highest Priority First"
                )

        if matched_entries:
            for idx, item in enumerate(matched_entries, start=1):
                render_technique_card(
                    item["tid"],
                    item["info"],
                    selected_siem=selected_siem,
                    direct_ips=item["direct_ips"],
                    linked_external_ips=item["linked_ext_ips"],
                    decoded_commands=item["decoded_cmds"],
                    matched_line=item["matched_line"],
                    alert_index=idx,
                    total_alerts=len(matched_entries),
                )

            filter_parts = []
            if selected_entries:
                line_labels = ", ".join(str(e["line_num"]) for e in selected_entries[:5])
                if len(selected_entries) > 5:
                    line_labels += f" +{len(selected_entries) - 5} more"
                filter_parts.append(f"selected lines: {line_labels}")
            if focused_title:
                filter_parts.append(focused_title)
            if search_term:
                filter_parts.append(f"search='{search_term}'")
            if severity_filter != "ALL":
                filter_parts.append(f"priority={severity_filter}")
            label_with_filter = (
                f"{source_label} ({', '.join(filter_parts)})" if filter_parts else source_label
            )
            render_export_panel(
                detected_ids,
                predicted_steps,
                chains,
                label_with_filter,
                active_suspect_ips,
                selected_siem,
            )
        elif filtered_logs:
            st.info("No suspicious patterns matched in these log lines.")


if __name__ == "__main__":
    main()
