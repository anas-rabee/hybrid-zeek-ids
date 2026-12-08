import math
import hashlib
import urllib.parse
import html
import re

NUMERIC_KEYS_HINT = {
    "orig_pkts", "resp_pkts",
    "orig_ip_bytes", "resp_ip_bytes",
    "history", "conn_state",
    "ts", "duration", "interval", "orig_bytes", "resp_bytes", "orig_pkts",
    "resp_pkts", "missed_bytes", "orig_ip_bytes", "resp_ip_bytes",
    "id.orig_p", "id.resp_p", "seen_bytes", "total_bytes", "request_body_len",
    "response_body_len", "trans_depth", "status_code", "rcode", "qclass",
    "qtype", "ttl", "rtt", "uid_count"
}

def stable_hash_to_unit(value: str, mod: int = 1000003) -> float:
    h = hashlib.md5(value.encode("utf-8", errors="ignore")).hexdigest()
    v = int(h[:12], 16) % mod
    return v / float(mod)

def deep_decode(x, rounds=5):
    if not isinstance(x, str):
        return ""

    for _ in range(rounds):
        old = x
        x = urllib.parse.unquote_plus(x)
        x = html.unescape(x)

        if x == old:
            break

    return x.lower()

def rule_risk_score(log_name, record):
    uri = deep_decode(record.get("uri", ""))
    host = deep_decode(record.get("host", ""))
    method = deep_decode(record.get("method", ""))
    user_agent = deep_decode(record.get("user_agent", ""))
    proto = record.get("proto", "").lower()
    conn_state = record.get("conn_state", "")
    history = record.get("history", "")
    service = record.get("service", "")

    text = f"{method} {host} {uri} {user_agent}"

    score = 0

    # Directory traversal / LFI
    if (
        "../" in text
        or "..\\" in text
        or "....//" in text
        or "/etc/passwd" in text
        or "boot.ini" in text
        or "win.ini" in text
    ):
        score += 5

    # SQL Injection
    if (
        "union select" in text
        or re.search(r"(['\"])\s*or\s*(['\"])?\s*1\s*=\s*1", text)
        or re.search(r"\bor\b\s+1\s*=\s*1", text)
        or "--" in text
        or "/*" in text
    ):
        score += 5

    # XSS
    if (
        "<script" in text
        or "</script>" in text
        or "alert(" in text
        or "javascript:" in text
        or "onerror=" in text
        or "onload=" in text
    ):
        score += 5

    # Null-byte / evasion
    if "%00" in text or "\x00" in text:
        score += 4

    # Suspicious bot identity
    if "googlebot" in user_agent or "bingbot" in user_agent:
        score += 1

    # TCP scan hints
    if log_name == "conn":
        if conn_state in {"S0", "REJ", "RSTO", "RSTR", "OTH"}:
            score += 1

        if service == "-" and conn_state in {"S0", "OTH", "REJ"}:
            score += 1

        if any(x in history for x in ["F", "P", "U"]) and conn_state in {"OTH", "S0", "REJ"}:
            score += 2

    # ICMP should not alert alone
    if proto == "icmp":
        score += 1

    return score

def safe_float(x, default=0.0):
    try:
        if x in (None, "", "-", "(empty)"):
            return default
        return float(x)
    except Exception:
        return default

def is_bool_like(x):
    return str(x) in {"T", "F", "true", "false", "True", "False"}

def bool_to_float(x):
    s = str(x)
    if s in {"T", "true", "True"}:
        return 1.0
    if s in {"F", "false", "False"}:
        return 0.0
    return 0.0

def log1p_nonneg(x):
    v = safe_float(x, 0.0)
    if v < 0:
        v = 0.0
    return math.log1p(v)

def looks_numeric(key, value):
    if key in NUMERIC_KEYS_HINT:
        return True
    try:
        float(value)
        return True
    except Exception:
        return False

def encode_value(key, value):
    if value in (None, "", "-", "(empty)"):
        return 0.0

    if is_bool_like(value):
        return bool_to_float(value)

    if looks_numeric(key, value):
        return log1p_nonneg(value)

    return stable_hash_to_unit(f"{key}={value}")

def zeek_record_to_fixed_features(log_name, record, fields, max_features=64):
    vec = [stable_hash_to_unit(f"log={log_name}")]

    risk = rule_risk_score(log_name, record)
    vec.append(risk)

    orig_bytes = safe_float(record.get("orig_bytes", 0))
    resp_bytes = safe_float(record.get("resp_bytes", 0))
    duration = safe_float(record.get("duration", 0))
    orig_pkts = safe_float(record.get("orig_pkts", 0))
    resp_pkts = safe_float(record.get("resp_pkts", 0))

    total_bytes = orig_bytes + resp_bytes
    total_pkts = orig_pkts + resp_pkts

    vec.extend([
        math.log1p(max(total_bytes, 0)),
        math.log1p(max(total_pkts, 0)),
        math.log1p(max(duration, 0)),
        total_bytes / max(total_pkts, 1),
        orig_bytes / max(resp_bytes, 1),
    ])

    for key in fields:
        vec.append(encode_value(key, record.get(key, "-")))

        if len(vec) >= max_features:
            break

    while len(vec) < max_features:
        vec.append(0.0)

    return vec[:max_features]
