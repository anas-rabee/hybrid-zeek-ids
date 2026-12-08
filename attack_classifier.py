# -*- coding: utf-8 -*-
"""
Enhanced Attack Classifier for Zeek IDS.

ضع هذا الملف بدل attack_classifier.py القديم.

الدوال المهمة:
- classify_attack(): ترجع اسم الهجمة فقط، حتى يبقى الكود القديم شغال.
- classify_attack_detailed(): ترجع نوع الهجمة + الثقة + الدليل + المرشحين.
"""

import re
import math
from urllib.parse import unquote_plus


NORMAL_RESULT = {
    "attack_type": "Unknown Attack",
    "attack_type_confidence": 30,
    "evidence": "No strong signature matched; classified as generic anomaly.",
    "candidates": {"Unknown Attack": 30},
}


def _text(value):
    return str(value or "")


def _decode(value):
    raw = _text(value)
    once = unquote_plus(raw)
    twice = unquote_plus(once)
    return f"{raw} {once} {twice}".lower()


def _search(text, pattern):
    try:
        return re.search(pattern, text, re.IGNORECASE) is not None
    except Exception:
        return False


def _add(scores, evidence, name, points, reason):
    scores[name] = scores.get(name, 0) + points
    evidence.setdefault(name, []).append(reason)


def _entropy(value):
    value = _text(value)
    if not value:
        return 0.0
    freq = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(value)
    total = 0.0
    for c in freq.values():
        p = c / n
        total -= p * math.log2(p)
    return total


def classify_attack_detailed(
    log_name,
    conn_count=0,
    unique_ports=0,
    src="",
    dst="",
    port="",
    uri="",
    method="",
    query="",
    user_agent="",
    status_code="",
    resp_mime_types="",
    filename="",
    mime_type="",
    dns_query="",
    conn_state="",
    service="",
    duration="",
    orig_bytes="",
    resp_bytes="",
    rec=None,
    **kwargs
):
    rec = rec or {}

    uri = uri or rec.get("uri", "")
    method = method or rec.get("method", "")
    query = query or rec.get("query", "")
    user_agent = user_agent or rec.get("user_agent", "")
    status_code = status_code or rec.get("status_code", "")
    resp_mime_types = resp_mime_types or rec.get("resp_mime_types", "")
    filename = filename or rec.get("filename", "") or rec.get("name", "")
    mime_type = mime_type or rec.get("mime_type", "") or rec.get("mime_types", "")
    conn_state = conn_state or rec.get("conn_state", "")
    service = service or rec.get("service", "")
    duration = duration or rec.get("duration", "")
    orig_bytes = orig_bytes or rec.get("orig_bytes", "")
    resp_bytes = resp_bytes or rec.get("resp_bytes", "")

    # SSH-specific fields. These make SSH brute-force classification more
    # robust when the live monitor does not provide a window-level conn_count.
    ssh_auth_success = rec.get("auth_success", "")
    ssh_auth_attempts = rec.get("auth_attempts", 0)
    try:
        ssh_auth_attempts = int(float(ssh_auth_attempts or 0))
    except Exception:
        ssh_auth_attempts = 0

    if log_name == "dns":
        dns_query = dns_query or rec.get("query", "")

    try:
        conn_count = int(float(conn_count or 0))
    except Exception:
        conn_count = 0

    try:
        unique_ports = int(float(unique_ports or 0))
    except Exception:
        unique_ports = 0

    # Resolve destination port from the explicit argument or Zeek record.
    try:
        dst_port = int(float(
            port
            or rec.get("id.resp_p", "")
            or rec.get("resp_p", "")
            or rec.get("dst_port", "")
            or 0
        ))
    except Exception:
        dst_port = 0

    # Optional authentication counters supplied by the live monitor/Zeek.
    try:
        auth_attempts = int(float(
            kwargs.get("auth_attempts", 0)
            or rec.get("auth_attempts", 0)
            or rec.get("failed_logins", 0)
            or 0
        ))
    except Exception:
        auth_attempts = 0

    # Optional Redis application-level command. This will only contain useful
    # data if the monitoring layer actually provides Redis command context.
    redis_command = _text(
        kwargs.get("redis_command", "")
        or rec.get("redis_command", "")
        or rec.get("command", "")
        or rec.get("request", "")
    ).strip()

    combined = _decode(
        f"{method} {uri} {query} {user_agent} {status_code} "
        f"{resp_mime_types} {filename} {mime_type} {dns_query} "
        f"{conn_state} {service} {duration} {orig_bytes} {resp_bytes}"
    )

    scores = {}
    evidence = {}

    # =========================
    # Behavioral detection
    # =========================

    if unique_ports >= 25:
        _add(scores, evidence, "Port Scan", 95, f"Very high number of unique destination ports: {unique_ports}.")
    elif unique_ports >= 15:
        _add(scores, evidence, "Port Scan", 80, f"High number of unique destination ports: {unique_ports}.")
    elif unique_ports >= 10:
        _add(scores, evidence, "Port Scan", 60, f"Unique destination ports reached scan threshold: {unique_ports}.")

    # =========================
    # Service-aware behavioral attacks
    # =========================

    # Repeated attempts against database authentication services.
    # Port alone is not considered an attack; the repeated behavior is required.
    DB_PORTS = {
        3306: "MySQL",
        5432: "PostgreSQL",
        1433: "Microsoft SQL Server",
        1521: "Oracle",
    }

    if dst_port in DB_PORTS:
        db_name = DB_PORTS[dst_port]
        db_attempts = max(conn_count, auth_attempts)

        if db_attempts >= 20:
            _add(
                scores,
                evidence,
                "Database Brute Force",
                90,
                f"Repeated {db_name} access attempts in a short time window: "
                f"{db_attempts} attempts to port {dst_port}."
            )
        elif db_attempts >= 10:
            _add(
                scores,
                evidence,
                "Database Brute Force",
                75,
                f"Multiple {db_name} access attempts in a short time window: "
                f"{db_attempts} attempts to port {dst_port}."
            )

    # Redis: do not label port 6379 alone as exploitation.
    # Repeated Redis access can be marked suspicious, while stronger
    # "Unauthorized Access / Abuse" requires command-level context.
    if dst_port == 6379:
        if redis_command:
            redis_text = _decode(redis_command)
            redis_patterns = [
                (r"\bconfig\s+(get|set)\b", 65, "Sensitive Redis CONFIG command observed."),
                (r"\bsave\b|\bbgsave\b", 50, "Redis persistence command observed."),
                (r"\bslaveof\b|\breplicaof\b", 75, "Redis replication configuration command observed."),
                (r"\bmodule\s+load\b", 90, "Redis module loading command observed."),
                (r"\bset\b", 30, "Redis data modification command observed."),
            ]

            for pattern, pts, reason in redis_patterns:
                if _search(redis_text, pattern):
                    _add(scores, evidence, "Redis Unauthorized Access / Abuse", pts, reason)

        if conn_count >= 8:
            _add(
                scores,
                evidence,
                "Redis Suspicious Activity",
                70,
                f"Repeated Redis connections in a short time window: "
                f"{conn_count} connections to port 6379."
            )
        elif conn_count >= 5:
            _add(
                scores,
                evidence,
                "Redis Suspicious Activity",
                55,
                f"Multiple Redis connections in a short time window: "
                f"{conn_count} connections to port 6379."
            )

    # Generic DoS/Flood comes after specific service attacks so brute force
    # is not incorrectly labeled as a flood.
    if conn_count >= 300:
        _add(scores, evidence, "DoS / Flood", 95, f"Very high connection count in time window: {conn_count}.")
    elif conn_count >= 100:
        _add(scores, evidence, "DoS / Flood", 85, f"High connection count in time window: {conn_count}.")
    elif (
        conn_count >= 30
        and unique_ports <= 3
        and dst_port not in {22, 161, 3306, 5432, 1433, 1521, 6379}
    ):
        _add(
            scores,
            evidence,
            "DoS / Flood",
            70,
            f"Many connections to a small number of ports: "
            f"{conn_count} connections, {unique_ports} ports."
        )

    if log_name == "conn":
        bad_states = {"s0", "rej", "rsto", "rstr", "oth"}
        if _text(conn_state).lower() in bad_states:
            _add(scores, evidence, "Connection Probe / Possible Scan", 35, f"Connection state indicates failed or probed connection: {conn_state}.")
        if _text(service).strip().lower() in {"-", "", "(empty)"} and _text(conn_state).lower() in bad_states:
            _add(scores, evidence, "Connection Probe / Possible Scan", 25, "Empty service with failed connection state.")

    # =========================
    # HTTP attacks
    # =========================

    if log_name == "http" or uri or method or user_agent:
        sql_patterns = [
            (r"union\s+(all\s+)?select", 55, "Matched UNION SELECT pattern."),
            (r"information_schema", 50, "Matched information_schema."),
            (r"('|%27)\s*or\s*('|%27)?\s*\d+\s*=\s*\d+", 50, "Matched SQL tautology using OR condition."),
            (r"\bor\s+1\s*=\s*1\b", 45, "Matched OR 1=1 pattern."),
            (r"sleep\s*\(", 40, "Matched time-based SQL injection sleep()."),
            (r"benchmark\s*\(", 40, "Matched time-based SQL injection benchmark()."),
            (r"select\s+.+\s+from", 40, "Matched SELECT FROM pattern."),
            (r"(--|#|/\*)", 15, "Matched SQL comment marker."),
            (r"xp_cmdshell", 60, "Matched xp_cmdshell."),
        ]

        xss_patterns = [
            (r"<\s*script", 55, "Matched script tag."),
            (r"javascript\s*:", 50, "Matched javascript: URI."),
            (r"onerror\s*=", 45, "Matched onerror event handler."),
            (r"onload\s*=", 40, "Matched onload event handler."),
            (r"alert\s*\(", 40, "Matched alert() function."),
            (r"<\s*img", 25, "Matched img tag."),
            (r"<\s*svg", 35, "Matched svg tag."),
            (r"document\.cookie", 55, "Matched document.cookie access."),
        ]

        traversal_patterns = [
            (r"\.\./", 50, "Matched ../ path traversal."),
            (r"\.\.\\", 50, "Matched ..\\ path traversal."),
            (r"\.\.%2f", 50, "Matched encoded ../ traversal."),
            (r"%2e%2e%2f", 55, "Matched encoded traversal sequence."),
            (r"/etc/passwd", 65, "Matched /etc/passwd access attempt."),
            (r"windows/win\.ini", 50, "Matched windows/win.ini access attempt."),
            (r"boot\.ini", 40, "Matched boot.ini access attempt."),
            (r"php://filter", 60, "Matched php://filter LFI pattern."),
            (r"file://", 40, "Matched file:// local file access."),
        ]

        command_patterns = [
            (r";\s*(cat|id|whoami|uname|ls|wget|curl|bash|sh|nc)\b", 60, "Matched semicolon command injection."),
            (r"\|\s*(cat|id|whoami|uname|ls|wget|curl|bash|sh|nc)\b", 60, "Matched pipe command injection."),
            (r"&&\s*(cat|id|whoami|uname|ls|wget|curl|bash|sh|nc)\b", 60, "Matched && command injection."),
            (r"\bwhoami\b", 35, "Matched whoami command."),
            (r"\bwget\s+", 40, "Matched wget command."),
            (r"\bcurl\s+", 40, "Matched curl command."),
            (r"\bnc\s+-e\b", 65, "Matched nc -e reverse shell pattern."),
            (r"bash\s+-i", 65, "Matched bash reverse shell pattern."),
        ]

        enum_patterns = [
            (r"/robots\.txt", 20, "Requested robots.txt."),
            (r"/admin\b", 30, "Requested admin path."),
            (r"/login\b", 20, "Requested login path."),
            (r"/wp-admin", 40, "Requested wp-admin path."),
            (r"/phpmyadmin", 40, "Requested phpMyAdmin path."),
            (r"/\.env", 55, "Requested .env file."),
            (r"/\.git", 55, "Requested .git path."),
            (r"/server-status", 35, "Requested server-status path."),
            (r"/backup", 30, "Requested backup path."),
        ]

        for pattern, pts, reason in sql_patterns:
            if _search(combined, pattern):
                _add(scores, evidence, "SQL Injection", pts, reason)

        for pattern, pts, reason in xss_patterns:
            if _search(combined, pattern):
                _add(scores, evidence, "Cross-Site Scripting (XSS)", pts, reason)

        for pattern, pts, reason in traversal_patterns:
            if _search(combined, pattern):
                _add(scores, evidence, "Directory Traversal / LFI", pts, reason)

        for pattern, pts, reason in command_patterns:
            if _search(combined, pattern):
                _add(scores, evidence, "Command Injection", pts, reason)

        for pattern, pts, reason in enum_patterns:
            if _search(combined, pattern):
                _add(scores, evidence, "Web Enumeration / Directory Scan", pts, reason)

        if conn_count >= 20 and log_name == "http":
            _add(scores, evidence, "Web Enumeration / Directory Scan", 35, f"Many HTTP requests in short window: {conn_count}.")

    # =========================
    # File transfer
    # =========================

    if log_name == "files" or filename or mime_type:
        file_patterns = [
            (r"\.exe\b|application/x-dosexec", 65, "Executable file transfer detected."),
            (r"\.sh\b|application/x-shellscript", 50, "Shell script transfer detected."),
            (r"\.php\b|\.jsp\b|\.aspx\b", 50, "Server-side script transfer detected."),
            (r"\.ps1\b", 50, "PowerShell script transfer detected."),
            (r"application/x-executable", 60, "Linux executable transfer detected."),
        ]

        for pattern, pts, reason in file_patterns:
            if _search(combined, pattern):
                _add(scores, evidence, "Suspicious File Download", pts, reason)

        if log_name == "files" and "Suspicious File Download" not in scores:
            _add(scores, evidence, "Suspicious File Download", 35, "File transfer observed during suspicious activity window.")

    # =========================
    # DNS
    # =========================

    if log_name == "dns" or dns_query:
        q = _text(dns_query or rec.get("query", "")).strip().lower()
        labels = [x for x in q.split(".") if x]
        longest = max([len(x) for x in labels], default=0)

        if len(q) >= 80:
            _add(scores, evidence, "DNS Tunneling / Suspicious DNS", 60, f"Very long DNS query length: {len(q)}.")
        if longest >= 40:
            _add(scores, evidence, "DNS Tunneling / Suspicious DNS", 55, f"Very long DNS label: {longest}.")
        if labels and len(labels[0]) >= 20 and _entropy(labels[0]) >= 4.0:
            _add(scores, evidence, "DNS Tunneling / Suspicious DNS", 40, "High-entropy DNS label detected.")
        if conn_count >= 100:
            _add(scores, evidence, "DNS Tunneling / Suspicious DNS", 50, f"High DNS query count: {conn_count}.")


    # =========================
    # SNMP
    # =========================

    # Port 161 alone is not enough to declare an attack.
    # Repeated SNMP requests in the same time window are treated as
    # enumeration / suspicious SNMP behavior.
    if dst_port == 161:
        if conn_count >= 15:
            _add(
                scores,
                evidence,
                "SNMP Enumeration / Suspicious SNMP",
                85,
                f"High number of SNMP requests in a short time window: {conn_count} requests to port 161."
            )
        elif conn_count >= 6:
            _add(
                scores,
                evidence,
                "SNMP Enumeration / Suspicious SNMP",
                65,
                f"Repeated SNMP requests in a short time window: {conn_count} requests to port 161."
            )

    # =========================
    # SSH
    # =========================

    if log_name == "ssh":
        ssh_attempts = max(conn_count, ssh_auth_attempts, auth_attempts)
        ssh_success = _text(ssh_auth_success).strip().lower() in {"t", "true", "1", "yes"}

        if ssh_attempts >= 20 and not ssh_success:
            _add(
                scores,
                evidence,
                "SSH Brute Force",
                90,
                f"High number of repeated unsuccessful SSH authentication/connection attempts: {ssh_attempts}."
            )
        elif ssh_attempts >= 10 and not ssh_success:
            _add(
                scores,
                evidence,
                "SSH Brute Force",
                80,
                f"Repeated unsuccessful SSH authentication/connection attempts: {ssh_attempts}."
            )
        elif ssh_attempts >= 5 and not ssh_success:
            _add(
                scores,
                evidence,
                "SSH Brute Force",
                60,
                f"Multiple unsuccessful SSH authentication/connection attempts: {ssh_attempts}."
            )

    # =========================
    # Fallback
    # =========================

    if not scores:
        if log_name == "http":
            _add(scores, evidence, "Generic Web Attack", 40, "HTTP anomaly detected but no specific signature matched.")
        elif log_name == "conn":
            _add(scores, evidence, "Unknown Network Attack", 35, "Network anomaly detected but no specific signature matched.")
        else:
            _add(scores, evidence, "Unknown Attack", 30, f"Anomaly detected in {log_name}.log.")

    # Prefer more specific attack labels when two candidates have the same score.
    priority = {
        "SSH Brute Force": 100,
        "Database Brute Force": 95,
        "Redis Unauthorized Access / Abuse": 95,
        "Redis Suspicious Activity": 90,
        "SQL Injection": 90,
        "Cross-Site Scripting (XSS)": 90,
        "Directory Traversal / LFI": 90,
        "Command Injection": 90,
        "Port Scan": 80,
        "DNS Tunneling / Suspicious DNS": 80,
        "SNMP Enumeration / Suspicious SNMP": 80,
        "DoS / Flood": 70,
        "Web Enumeration / Directory Scan": 60,
        "Suspicious File Download": 60,
        "Connection Probe / Possible Scan": 40,
        "Generic Web Attack": 20,
        "Unknown Network Attack": 10,
        "Unknown Attack": 0,
    }

    candidates = sorted(
        scores.items(),
        key=lambda x: (x[1], priority.get(x[0], 0)),
        reverse=True
    )
    best_name, best_score = candidates[0]
    confidence = max(30, min(99, int(best_score)))

    if len(candidates) > 1:
        second_name, second_score = candidates[1]
        if best_score - second_score <= 10:
            confidence = max(30, confidence - 10)
            evidence.setdefault(best_name, []).append(f"Close second candidate: {second_name} ({second_score}).")

    return {
        "attack_type": best_name,
        "attack_type_confidence": confidence,
        "evidence": "; ".join(evidence.get(best_name, [])),
        "candidates": dict(candidates[:5]),
    }


def classify_attack(
    log_name,
    conn_count=0,
    unique_ports=0,
    src="",
    dst="",
    port="",
    uri="",
    method="",
    query="",
    user_agent="",
    rec=None,
    **kwargs
):
    details = classify_attack_detailed(
        log_name=log_name,
        conn_count=conn_count,
        unique_ports=unique_ports,
        src=src,
        dst=dst,
        port=port,
        uri=uri,
        method=method,
        query=query,
        user_agent=user_agent,
        rec=rec,
        **kwargs
    )
    return details["attack_type"]


