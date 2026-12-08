import warnings
warnings.filterwarnings("ignore")
import atexit
import os
import time
import glob
import joblib
import numpy as np
import csv
import json
from datetime import datetime, timezone
from collections import defaultdict, deque

from features_zeek_all import zeek_record_to_fixed_features
from features_zeek_all import rule_risk_score
from attack_classifier import classify_attack
MODELS_DIR = "zeek_models"

DEBUG_ALL = True

SUSPICIOUS_RATIO = 0.70
ATTACK_RATIO = 0.90

WINDOW_SECONDS = 5
ATTACK_CONN_LIMIT = 15
SCAN_PORT_LIMIT = 10

SCAN_STOP_SECONDS = 4
ATTACK_STOP_SECONDS = 5
MAX_HISTORY_AGE = 30
ALERT_REPEAT_SECONDS = 2


scan_history = defaultdict(deque)
attack_history = defaultdict(deque)

last_state = defaultdict(lambda: "NORMAL")
last_bad_seen = {}
last_alert_time = {}
active_attack_key = {}

REPORT_DIR = "ids_reports"
RUN_STARTED_AT = datetime.now()
RUN_ID = RUN_STARTED_AT.strftime("%Y%m%d_%H%M%S")


def detect_attack_signature(log_name, rec, rule_risk=0):
    """Return a human-readable attack label from Zeek fields and rule hints."""
    uri = str(rec.get("uri", "")).lower()
    method = str(rec.get("method", "")).lower()
    user_agent = str(rec.get("user_agent", "")).lower()
    text = f"{method} {uri} {user_agent}"

    if "../" in text or "..\\" in text or "/etc/passwd" in text or "boot.ini" in text:
        return "Directory Traversal / LFI"
    if "union select" in text or " or 1=1" in text or "--" in text or "/*" in text:
        return "SQL Injection"
    if "<script" in text or "alert(" in text or "javascript:" in text or "onerror=" in text:
        return "Cross-Site Scripting (XSS)"
    if "%00" in text or "\\x00" in text:
        return "Null-byte / Evasion Attempt"
    if log_name == "conn":
        state = rec.get("conn_state", "")
        service = rec.get("service", "")
        if state in {"S0", "REJ", "RSTO", "RSTR", "OTH"} and service in {"-", "", "(empty)"}:
            return "Connection Probe / Possible Scan"
    if rule_risk >= 4:
        return "Rule-Based Web Attack"
    return "Anomaly Detected by Deep iForest"


def zeek_time_to_string(rec=None):
    if not rec:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ts = rec.get("ts", "")
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def calculate_confidence(level, score, threshold, risk=0):
    try:
        ratio = float(score) / max(abs(float(threshold)), 1e-9)
    except Exception:
        ratio = 0.0
    if risk >= 4:
        return 95.0
    if level in ("ATTACK", "SCAN"):
        return round(min(99.0, max(80.0, ratio * 100)), 2)
    if level == "SUSPICIOUS":
        return round(min(79.0, max(55.0, ratio * 100)), 2)
    return round(max(0.0, min(50.0, ratio * 100)), 2)


def recommended_action(attack_type):
    a = str(attack_type or "").lower()
    if "sql" in a:
        return "Block source IP, inspect web logs, validate inputs, and enable WAF SQL injection rules."
    if "xss" in a or "cross-site" in a:
        return "Sanitize input, review affected URLs, enable XSS protection rules, and block repeated source IP."
    if "traversal" in a or "lfi" in a:
        return "Block source IP, inspect requested paths, fix path validation, and restrict file permissions."
    if "command" in a:
        return "Immediately block source IP, isolate affected service, and inspect command execution logs."
    if "dos" in a or "flood" in a:
        return "Apply rate limiting, throttle or block source IP, and monitor service availability."
    if "scan" in a or "probe" in a:
        return "Monitor or block source IP, review exposed ports, and harden firewall rules."
    return "Investigate manually, collect packet evidence, check related logs, and monitor the source IP."


def calculate_severity(attack_type, confidence=0, events=1):
    a = str(attack_type or "").lower()
    if "dos" in a or "command" in a:
        return "Critical"
    if "sql" in a or "xss" in a or "traversal" in a or "lfi" in a:
        return "High"
    if confidence >= 90 or events >= 50:
        return "High"
    if confidence >= 70 or "scan" in a:
        return "Medium"
    return "Low"


class IDSReporter:
    def __init__(self, report_dir=REPORT_DIR):
        # كل تشغيل للمشروع يأخذ مجلد مستقل حسب التاريخ والوقت، حتى لا يتم استبدال تقارير التشغيل السابق.
        self.base_report_dir = report_dir
        self.run_id = RUN_ID
        self.report_dir = os.path.join(self.base_report_dir, f"run_{self.run_id}")
        self.incident_report_dir = os.path.join(self.report_dir, "incident_reports")
        os.makedirs(self.incident_report_dir, exist_ok=True)

        # ملفات ملخص التشغيل الكامل.
        self.events_csv = os.path.join(self.report_dir, f"ids_events_{self.run_id}.csv")
        self.summary_json = os.path.join(self.report_dir, f"ids_summary_{self.run_id}.json")
        self.summary_html = os.path.join(self.report_dir, f"ids_report_{self.run_id}.html")

        self.active = {}
        self.incidents = []
        self.incident_counter = 0
        self.finalized = False
        self.events_count = 0
        self.normal_count = 0
        self.suspicious_count = 0
        self.attack_count = 0
        self.scan_count = 0

        with open(self.events_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "time", "level", "attack_type", "src", "dst", "port", "destination", "log",
                "score", "threshold", "ratio", "confidence", "severity", "recommended_action",
                "connections", "unique_ports", "note"
            ])
            writer.writeheader()

    def log_event(self, level, attack_type, src, dst, port, log_name, score, threshold,
                  conn_count="", unique_ports="", note="", rec=None):
        self.events_count += 1
        if level == "NORMAL":
            self.normal_count += 1
        elif level == "SUSPICIOUS":
            self.suspicious_count += 1
        elif level == "SCAN":
            self.scan_count += 1
        elif level == "ATTACK":
            self.attack_count += 1

        ratio = ""
        try:
            ratio = round(float(score) / max(abs(float(threshold)), 1e-9), 3)
        except Exception:
            pass

        confidence = calculate_confidence(level, score, threshold)
        sev = calculate_severity(attack_type, confidence, int(conn_count or 1))
        action = recommended_action(attack_type) if level in ("ATTACK", "SCAN", "SUSPICIOUS") else ""
        destination = f"{dst}:{port}" if dst and port and dst != "-" and port != "-" else str(dst)

        row = {
            "time": zeek_time_to_string(rec),
            "level": level,
            "attack_type": attack_type,
            "src": src,
            "dst": dst,
            "port": port,
            "destination": destination,
            "log": log_name,
            "score": round(float(score), 6) if isinstance(score, (int, float)) else score,
            "threshold": round(float(threshold), 6) if isinstance(threshold, (int, float)) else threshold,
            "ratio": ratio,
            "confidence": confidence,
            "severity": sev,
            "recommended_action": action,
            "connections": conn_count,
            "unique_ports": unique_ports,
            "note": note,
        }

        with open(self.events_csv, "a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=row.keys())
            writer.writerow(row)

    def start_incident(self, incident_type, src, dst, port, log_name, score, threshold,
                       conn_count="", unique_ports=""):
        key = (src, incident_type)
        if key in self.active:
            inc = self.active[key]
            inc["end_time"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            inc["last_seen"] = inc["end_time"]
            inc["events"] += 1
            inc["max_score"] = max(inc["max_score"], float(score))
            inc["last_dst"] = dst
            inc["last_port"] = port
            inc["connections"] = max(inc["connections"], int(conn_count or 0))
            inc["unique_ports"] = max(inc["unique_ports"], int(unique_ports or 0))
            return

        start = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.active[key] = {
            "type": incident_type,
            "src": src,
            "first_dst": dst,
            "last_dst": dst,
            "first_port": port,
            "last_port": port,
            "log": log_name,
            "start_time": start,
            "end_time": start,
            "last_seen": start,
            "normal_time": "",
            "duration_seconds": 0,
            "events": 1,
            "max_score": float(score),
            "threshold": float(threshold),
            "connections": int(conn_count or 0),
            "unique_ports": int(unique_ports or 0),
            "destination": f"{dst}:{port}",
            "detection_confidence": calculate_confidence("ATTACK", score, threshold),
            "severity": calculate_severity(incident_type, calculate_confidence("ATTACK", score, threshold), 1),
            "recommended_action": recommended_action(incident_type),
            "status": "ACTIVE",
        }

    def close_incident(self, src, reason="returned to normal"):
        now_dt = datetime.now()
        now_s = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        for key in list(self.active.keys()):
            if key[0] != src:
                continue
            inc = self.active.pop(key)
            inc["normal_time"] = now_s
            inc["status"] = "CLOSED"
            try:
                start_dt = datetime.strptime(inc["start_time"], "%Y-%m-%d %H:%M:%S")
                inc["duration_seconds"] = round((now_dt - start_dt).total_seconds(), 2)
            except Exception:
                pass
            inc["close_reason"] = reason
            self.incident_counter += 1
            inc["incident_id"] = self.incident_counter
            self.incidents.append(inc)
            self.write_single_incident_report(inc)

    def safe_name(self, value):
        text = str(value or "unknown")
        return "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in text)[:80]

    def write_single_incident_report(self, inc):
        # كل هجمة/سكان يتم إغلاقها تُحفظ في ملف مستقل خاص بها.
        attack_type = self.safe_name(inc.get("type", "incident"))
        src = self.safe_name(inc.get("src", "unknown_src"))
        incident_id = inc.get("incident_id", len(self.incidents))
        file_base = f"incident_{incident_id:03d}_{attack_type}_{src}"
        json_path = os.path.join(self.incident_report_dir, file_base + ".json")
        html_path = os.path.join(self.incident_report_dir, file_base + ".html")
        inc["incident_json"] = json_path
        inc["incident_html"] = html_path

        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(inc, f, indent=2, ensure_ascii=False)

        html_doc = f"""<!doctype html>
<html><head><meta charset='utf-8'><title>IDS Incident Report</title>
<style>body{{font-family:Arial;margin:30px;line-height:1.6}} table{{border-collapse:collapse;width:100%}} td,th{{border:1px solid #ccc;padding:8px;text-align:left}} th{{background:#eee;width:240px}}</style>
</head><body>
<h1>IDS Incident Report #{incident_id:03d}</h1>
<table>
<tr><th>Attack Type</th><td>{inc.get('type','')}</td></tr>
<tr><th>Source IP</th><td>{inc.get('src','')}</td></tr>
<tr><th>First Target</th><td>{inc.get('first_dst','')}:{inc.get('first_port','')}</td></tr>
<tr><th>Last Target</th><td>{inc.get('last_dst','')}:{inc.get('last_port','')}</td></tr>
<tr><th>Log Source</th><td>{inc.get('log','')}</td></tr>
<tr><th>Attack Start Time</th><td>{inc.get('start_time','')}</td></tr>
<tr><th>Last Attack Seen</th><td>{inc.get('end_time','')}</td></tr>
<tr><th>Normal/Stopped Time</th><td>{inc.get('normal_time','')}</td></tr>
<tr><th>Duration Seconds</th><td>{inc.get('duration_seconds','')}</td></tr>
<tr><th>Total Events</th><td>{inc.get('events','')}</td></tr>
<tr><th>Detection Confidence</th><td>{inc.get('detection_confidence','')}%</td></tr>
<tr><th>Severity</th><td>{inc.get('severity','')}</td></tr>
<tr><th>Recommended Action</th><td>{inc.get('recommended_action','')}</td></tr>
<tr><th>Max Score</th><td>{inc.get('max_score','')}</td></tr>
<tr><th>Threshold</th><td>{inc.get('threshold','')}</td></tr>
<tr><th>Connections</th><td>{inc.get('connections','')}</td></tr>
<tr><th>Unique Ports</th><td>{inc.get('unique_ports','')}</td></tr>
<tr><th>Status</th><td>{inc.get('status','')}</td></tr>
<tr><th>Close Reason</th><td>{inc.get('close_reason','')}</td></tr>
</table>
</body></html>"""
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_doc)

        print(f"[REPORT] Single incident report saved: {html_path}")

    def finalize(self):
        if self.finalized:
            return
        self.finalized = True

        for key in list(self.active.keys()):
            self.close_incident(key[0], "program stopped before normal state")

        summary = {
            "run_started_at": RUN_STARTED_AT.strftime("%Y-%m-%d %H:%M:%S"),
            "run_finished_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "events_csv": self.events_csv,
            "total_events": self.events_count,
            "normal_events": self.normal_count,
            "suspicious_events": self.suspicious_count,
            "attack_events": self.attack_count,
            "scan_events": self.scan_count,
            "total_incidents": len(self.incidents),
            "incidents": self.incidents,
        }

        with open(self.summary_json, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)

        rows = "".join(
            f"<tr><td>{i['type']}</td><td>{i['src']}</td><td>{i['start_time']}</td>"
            f"<td>{i['end_time']}</td><td>{i['normal_time']}</td><td>{i['duration_seconds']}</td>"
            f"<td>{i['events']}</td><td>{i['max_score']:.3f}</td><td>{i['last_dst']}:{i['last_port']}</td></tr>"
            for i in self.incidents
        )
        html_doc = f"""<!doctype html>
<html><head><meta charset='utf-8'><title>IDS Report</title>
<style>body{{font-family:Arial;margin:30px}} table{{border-collapse:collapse;width:100%}} td,th{{border:1px solid #ccc;padding:8px}} th{{background:#eee}}</style>
</head><body>
<h1>Deep iForest IDS Report</h1>
<p><b>Started:</b> {summary['run_started_at']}<br><b>Finished:</b> {summary['run_finished_at']}</p>
<h2>Summary</h2>
<ul>
<li>Total events: {self.events_count}</li>
<li>Normal: {self.normal_count}</li>
<li>Suspicious: {self.suspicious_count}</li>
<li>Attack: {self.attack_count}</li>
<li>Scan: {self.scan_count}</li>
<li>Total incidents: {len(self.incidents)}</li>
</ul>
<h2>Incidents</h2>
<table><tr><th>Type</th><th>Source</th><th>Start</th><th>Last Attack Seen</th><th>Normal Time</th><th>Duration/s</th><th>Events</th><th>Max Score</th><th>Last Target</th></tr>{rows}</table>
<p>Full event log: {self.events_csv}</p>
</body></html>"""
        with open(self.summary_html, "w", encoding="utf-8") as f:
            f.write(html_doc)

        print("\n[REPORT] Files generated:")
        print(f" - Run folder  : {self.report_dir}")
        print(f" - CSV events  : {self.events_csv}")
        print(f" - JSON summary: {self.summary_json}")
        print(f" - HTML report : {self.summary_html}")
        print(f" - Incident reports folder: {self.incident_report_dir}\n")


reporter = IDSReporter()
atexit.register(reporter.finalize)


def now_str():
    return datetime.now().strftime("%H:%M:%S")


def load_models():
    models = {}

    for meta_path in glob.glob(os.path.join(MODELS_DIR, "*_meta.pkl")):
        log_name = os.path.basename(meta_path).replace("_meta.pkl", "")

        model_path = os.path.join(MODELS_DIR, f"{log_name}_model.pkl")
        scaler_path = os.path.join(MODELS_DIR, f"{log_name}_scaler.pkl")

        if not os.path.exists(model_path):
            continue

        if not os.path.exists(scaler_path):
            continue

        models[log_name] = {
            "meta": joblib.load(meta_path),
            "model": joblib.load(model_path),
            "scaler": joblib.load(scaler_path),
        }

    return models


def parse_header_fields(path):
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if line.startswith("#fields"):
                return line.rstrip("\n").split("\t")[1:]

    return None


def classify_score(score, threshold, risk=0):

    # Rule-based high confidence detection
    if risk >= 4:
        return "ATTACK"

    suspicious_level = threshold * SUSPICIOUS_RATIO
    attack_level = threshold * ATTACK_RATIO

    if score >= attack_level:
        return "ATTACK"

    if score >= suspicious_level:
        return "SUSPICIOUS"

    return "NORMAL"


def print_result(log_name, score, threshold, src, dst, port, rec=None):
    risk = 0

    if rec is not None:
        risk = rule_risk_score(log_name, rec)

    level = classify_score(score, threshold, risk)

    attack_name = detect_attack_signature(log_name, rec or {}, risk) if level in ("ATTACK", "SUSPICIOUS") else ""

    reporter.log_event(
        level=level,
        attack_type=attack_name,
        src=src,
        dst=dst,
        port=port,
        log_name=log_name,
        score=score,
        threshold=threshold,
        rec=rec,
    )

    if level == "ATTACK":
        reporter.start_incident(attack_name, src, dst, port, log_name, score, threshold)
    elif level == "NORMAL":
        reporter.close_incident(src, "returned to normal")

    if level == "NORMAL" and not DEBUG_ALL:
        return

    ratio = score / max(abs(threshold), 1e-9)

    icon = (
        "🚨" if level == "ATTACK"
        else "⚠️" if level == "SUSPICIOUS"
        else "✅"
    )
    

    print(
        f"[{now_str()}] {icon} {level:<10} | "
        f"{src} -> {dst}:{port} | "
        f"log={log_name:<8} | "
        f"score={score:.3f} | "
        f"threshold={threshold:.3f} | "
        f"ratio={ratio:.2f}"
    )


def classify_attack_safely(log_name, conn_count, unique_ports, src="", dst="", port="", rec=None):
    """
    تصنيف نوع الهجمة باستخدام attack_classifier.py.
    إذا كان ملف التصنيف يستقبل فقط 3 قيم، نستخدم الاستدعاء القديم.
    وإذا كان يستقبل تفاصيل HTTP مثل uri/method/query/user_agent نمررها له.
    """
    rec = rec or {}

    try:
        return classify_attack(
            log_name,
            conn_count,
            unique_ports,
            src=src,
            dst=dst,
            port=port,
            uri=str(rec.get("uri", "")),
            method=str(rec.get("method", "")),
            query=str(rec.get("query", "")),
            user_agent=str(rec.get("user_agent", "")),
        )
    except TypeError:
        return classify_attack(log_name, conn_count, unique_ports)
    except Exception:
        return "Unknown Attack"


def print_rule_alert(
    attack_type,
    log_name,
    src,
    dst,
    port,
    conn_count,
    unique_ports,
    score,
    threshold,
    force=False,
    rec=None,
):
    now = time.time()
    key = (src, attack_type)

    if not force:
        if now - last_alert_time.get(key, 0) < ALERT_REPEAT_SECONDS:
            return False

    last_alert_time[key] = now

    detected_attack = classify_attack_safely(
        log_name,
        conn_count,
        unique_ports,
        src=src,
        dst=dst,
        port=port,
        rec=rec,
    )

    reporter.log_event(
        level=attack_type,
        attack_type=detected_attack,
        src=src,
        dst=dst,
        port=port,
        log_name=log_name,
        score=score,
        threshold=threshold,
        conn_count=conn_count,
        unique_ports=unique_ports,
        rec=rec,
    )

    reporter.start_incident(
        detected_attack,
        src,
        dst,
        port,
        log_name,
        score,
        threshold,
        conn_count,
        unique_ports
    )

    print(
        f"[{now_str()}] 🚨 {attack_type:<10} | "
        f"type={detected_attack:<18} | "
        f"{src} -> {dst}:{port} | "
        f"log={log_name:<8} | "
        f"connections={conn_count} | "
        f"unique_ports={unique_ports} | "
        f"score={score:.3f} | "
        f"threshold={threshold:.3f}"
    )

    return True


def cleanup_old_history(now):
    for key in list(attack_history.keys()):
        hist = attack_history[key]

        while hist and now - hist[0] > MAX_HISTORY_AGE:
            hist.popleft()

        if not hist:
            del attack_history[key]

    for key in list(scan_history.keys()):
        hist = scan_history[key]

        while hist and now - hist[0][0] > MAX_HISTORY_AGE:
            hist.popleft()

        if not hist:
            del scan_history[key]


def reset_src_state(src, reason=None):
    old_state = last_state.get(src, "NORMAL")

    last_state[src] = "NORMAL"
    last_bad_seen.pop(src, None)
    active_attack_key.pop(src, None)

    for key in list(last_alert_time.keys()):
        if key[0] == src:
            del last_alert_time[key]

    for key in list(attack_history.keys()):
        if key[0] == src:
            del attack_history[key]

    for key in list(scan_history.keys()):
        if key[0] == src:
            del scan_history[key]

    if reason and old_state in ("SCAN", "ATTACK"):
        reporter.close_incident(src, reason)
        reporter.log_event(
            level="NORMAL", attack_type="", src=src, dst="", port="", log_name="state",
            score="", threshold="", note=reason
        )
        print(
            f"[{now_str()}] ✅ NORMAL     | "
            f"{src} | {reason}"
        )


def detect_scan_or_attack(src, dst, port):
    now = time.time()

    attack_key = (src, dst, port)
    a_history = attack_history[attack_key]
    a_history.append(now)

    while a_history and now - a_history[0] > WINDOW_SECONDS:
        a_history.popleft()

    conn_count = len(a_history)

    scan_key = (src, dst)
    s_history = scan_history[scan_key]
    s_history.append((now, port))

    while s_history and now - s_history[0][0] > WINDOW_SECONDS:
        s_history.popleft()

    unique_ports = len(set(p for _, p in s_history))

    # ATTACK أولوية أعلى من SCAN
    if conn_count >= ATTACK_CONN_LIMIT:
        return "ATTACK", conn_count, unique_ports

    if unique_ports >= SCAN_PORT_LIMIT:
        return "SCAN", conn_count, unique_ports

    return "NORMAL", conn_count, unique_ports


def handle_detection_state(
    attack_type,
    log_name,
    src,
    dst,
    port,
    conn_count,
    unique_ports,
    score,
    threshold,
    rec=None,
):
    previous_state = last_state.get(src, "NORMAL")
    current_key = (src, dst, port)

    if attack_type == "ATTACK":
        last_bad_seen[src] = time.time()

        state_changed = previous_state != "ATTACK"
        key_changed = active_attack_key.get(src) != current_key

        last_state[src] = "ATTACK"
        active_attack_key[src] = current_key

        print_rule_alert(
            "ATTACK",
            log_name,
            src,
            dst,
            port,
            conn_count,
            unique_ports,
            score,
            threshold,
            force=state_changed or key_changed,
            rec=rec,
        )

        return True

    if attack_type == "SCAN":
        last_bad_seen[src] = time.time()

        state_changed = previous_state != "SCAN"

        last_state[src] = "SCAN"
        active_attack_key.pop(src, None)

        print_rule_alert(
            "SCAN",
            log_name,
            src,
            dst,
            port,
            conn_count,
            unique_ports,
            score,
            threshold,
            force=state_changed,
            rec=rec,
        )

        return True

    return False


def handle_state_timeouts():
    now = time.time()

    for src in list(last_state.keys()):
        state = last_state.get(src, "NORMAL")

        if state not in ("SCAN", "ATTACK"):
            continue

        last_time = last_bad_seen.get(src)

        if last_time is None:
            reset_src_state(src)
            continue

        idle = now - last_time

        if state == "ATTACK" and idle > ATTACK_STOP_SECONDS:
            reset_src_state(src, "attack stopped")

        elif state == "SCAN" and idle > SCAN_STOP_SECONDS:
            reset_src_state(src, "scan stopped")


def main():
    import sys

    if len(sys.argv) < 2:
        print("Usage: python live_zeek_all.py <log_dir>")
        raise SystemExit(1)

    log_dir = sys.argv[1]

    models = load_models()

    if not models:
        print("[ERROR] No trained models found in zeek_models/")
        raise SystemExit(1)

    print("\n===================================================")
    print("        Deep iForest Real-Time IDS")
    print("===================================================")
    print(f"Loaded models: {', '.join(sorted(models.keys()))}")
    print("Output: NORMAL / SUSPICIOUS / ATTACK / SCAN")
    print("===================================================\n")

    watchers = {}

    for log_name, obj in models.items():
        path = os.path.join(log_dir, f"{log_name}.log")

        if not os.path.exists(path):
            print(f"[WARN] Missing log file: {path}")
            continue

        fields = parse_header_fields(path)

        if not fields:
            print(f"[WARN] No #fields header found in: {path}")
            continue

        fh = open(path, "r", errors="ignore")
        fh.seek(0, 2)

        threshold = obj["meta"].get("threshold")

        if threshold is None:
            print(f"[WARN] Missing threshold in meta for {log_name}")
            fh.close()
            continue

        watchers[log_name] = {
            "fh": fh,
            "fields": fields,
            "threshold": threshold,
            "model": obj["model"],
            "scaler": obj["scaler"],
            "path": path,
        }

        print(f"[WATCHING] {log_name:<8} -> {path}")

    if not watchers:
        print("[ERROR] No active log files.")
        raise SystemExit(1)

    print("\n[READY] Waiting for live traffic...\n")

    last_cleanup = time.time()

    while True:
        any_data = False

        for log_name, w in watchers.items():
            line = w["fh"].readline()

            if not line:
                continue

            any_data = True
            line = line.rstrip("\n")

            if not line or line.startswith("#"):
                continue

            parts = line.split("\t")

            if len(parts) != len(w["fields"]):
                continue

            rec = dict(zip(w["fields"], parts))

            try:
                feat = np.array(
                    [
                        zeek_record_to_fixed_features(
                            log_name,
                            rec,
                            w["fields"],
                            max_features=64,
                        )
                    ],
                    dtype=float,
                )

                feat_scaled = w["scaler"].transform(feat)

                feat_scaled = np.nan_to_num(
                    feat_scaled,
                    nan=0.0,
                    posinf=0.0,
                    neginf=0.0,
                )

                score = float(w["model"].decision_function(feat_scaled)[0])
                threshold = float(w["threshold"])

                src = rec.get("id.orig_h", "-")
                dst = rec.get("id.resp_h", "-")
                port = rec.get("id.resp_p", "-")

                if src == "-" or dst == "-" or port == "-":
                    print_result(log_name, score, threshold, src, dst, port, rec)
                    continue

                attack_type, conn_count, unique_ports = detect_scan_or_attack(
                    src,
                    dst,
                    port,
                )

                handled = handle_detection_state(
                    attack_type,
                    log_name,
                    src,
                    dst,
                    port,
                    conn_count,
                    unique_ports,
                    score,
                    threshold,
                    rec,
                )

                if handled:
                    continue

                if last_state.get(src, "NORMAL") in ("SCAN", "ATTACK"):
                    continue

                print_result(
                    log_name,
                    score,
                    threshold,
                    src,
                    dst,
                    port,
                    rec,
                )

            except Exception as e:
                print(
                    f"[{now_str()}] ERROR | "
                    f"log={log_name:<8} | {e}"
                )

        handle_state_timeouts()

        now = time.time()

        if now - last_cleanup > 10:
            cleanup_old_history(now)
            last_cleanup = now

        if not any_data:
            time.sleep(0.2)


#if __name__ == "__main__":
 #   try:
  #      main()
   # except KeyboardInterrupt:
    #    print("\n[STOP] IDS stopped by user.")
if __name__ == "__main__":
    try:
        main()
    except BaseException as e:
        if isinstance(e, KeyboardInterrupt):
            print("\n[STOP] IDS stopped by user.")
        else:
            print(f"\n[ERROR] IDS stopped: {e}")
    finally:
        try:
            if reporter is not None:
                reporter.finalize()
        except BaseException as e:
            print(f"[REPORT ERROR] {e}")
