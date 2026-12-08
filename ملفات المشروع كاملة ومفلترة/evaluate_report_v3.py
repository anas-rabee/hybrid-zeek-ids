#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
evaluate_report_v3.py

Evaluation script for the enhanced IDS report after adding attack type classification.

It reads:
1) ids_events_*.csv from a run folder
2) ground_truth.csv

It outputs:
1) performance_metrics.json
2) performance_report.html

It evaluates:
- Binary detection: ATTACK vs NORMAL
- Exact attack type classification when ground truth has a specific attack name
- Per attack evaluation
- Case-by-case evidence, type confidence, and candidates
"""

import os
import csv
import json
import glob
import argparse
from datetime import datetime
from collections import defaultdict
import re


ALERT_LEVELS = {"ATTACK", "SCAN", "SUSPICIOUS"}

NORMAL_LABELS = {
    "normal",
    "normal http",
    "normal dns",
    "normal browsing",
    "benign",
    "clean",
    "no attack",
    "none",
    "legitimate",
}

GENERIC_ATTACK_LABELS = {
    "attack",
    "any attack",
    "unknown attack",
    "unknown",
    "malicious",
    "anomaly",
    "suspicious",
    "intrusion",
}


CANONICAL_GROUPS = {
    "SQL Injection": [
        "sql injection", "sqli", "sql", "union select", "rule-based web attack"
    ],
    "Cross-Site Scripting (XSS)": [
        "xss", "cross-site scripting", "cross site scripting", "script injection"
    ],
    "Directory Traversal / LFI": [
        "directory traversal", "path traversal", "lfi", "local file inclusion",
        "file inclusion", "/etc/passwd"
    ],
    "Command Injection": [
        "command injection", "cmd injection", "rce", "remote code execution",
        "reverse shell"
    ],
    "DoS / Flood": [
        "dos", "ddos", "flood", "http flood", "syn flood", "high connection"
    ],
    "Port Scan": [
        "port scan", "scan", "connection probe", "possible scan", "probe"
    ],
    "Web Enumeration / Directory Scan": [
        "web enumeration", "directory scan", "web scan", "enumeration",
        "dirb", "gobuster", "nikto"
    ],
    "Suspicious File Download": [
        "suspicious file download", "file download", "executable download",
        "malware download", "file transfer"
    ],
    "DNS Tunneling / Suspicious DNS": [
        "dns tunneling", "suspicious dns", "dns tunnel", "dga"
    ],
    "SNMP Enumeration / Suspicious SNMP": [
        "snmp enumeration", "suspicious snmp", "snmp attack",
        "snmp information gathering", "snmp community enumeration",
        "snmp exfiltration"
    ],
    "SSH Brute Force": [
        "ssh brute force", "brute force", "ssh attack"
    ],
    "Database Brute Force": [
        "database brute force", "db brute force", "mysql brute force",
        "postgresql brute force", "postgres brute force",
        "mssql brute force", "oracle brute force"
    ],
    "Redis Unauthorized Access / Abuse": [
        "redis unauthorized access", "redis abuse", "redis exploitation",
        "redis configuration abuse", "redis attack"
    ],
    "Redis Suspicious Activity": [
        "redis suspicious activity", "suspicious redis", "redis suspicious"
    ],
    "Generic Web Attack": [
        "generic web attack", "web attack"
    ],
    "Unknown Network Attack": [
        "unknown network attack", "network anomaly"
    ],
}


def parse_time(value):
    value = str(value or "").strip()
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except Exception:
            pass

    return None


def norm(value):
    return str(value or "").strip().lower()


def is_normal_label(label):
    return norm(label) in NORMAL_LABELS


def is_generic_attack_label(label):
    return norm(label) in GENERIC_ATTACK_LABELS


def is_attack_label(label):
    return not is_normal_label(label)


def canonicalize(label):
    """
    Convert different names for the same attack into one canonical name.
    """
    raw = norm(label)

    if not raw:
        return ""

    if raw in NORMAL_LABELS:
        return "NORMAL"

    if raw in GENERIC_ATTACK_LABELS:
        return "ATTACK"

    for canonical, aliases in CANONICAL_GROUPS.items():
        for alias in aliases:
            alias_norm = norm(alias)
            pattern = r"(?<![a-z0-9])" + re.escape(alias_norm) + r"(?![a-z0-9])"
            if re.search(pattern, raw):
                return canonical

    # fallback: keep original visible label
    return str(label or "").strip()


def type_matches(expected, predicted):
    """
    Exact type evaluation with flexible canonical matching.
    """
    if is_normal_label(expected):
        return canonicalize(predicted) == "NORMAL"

    if is_generic_attack_label(expected):
        # Generic ATTACK means any non-normal prediction is acceptable for binary detection.
        return None

    exp = canonicalize(expected)
    pred = canonicalize(predicted)

    if exp == pred:
        return True

    # Fallback loose string match
    e = norm(exp)
    p = norm(pred)
    return bool(e and p and (e in p or p in e))


def safe_float(value, default=0.0):
    try:
        return float(value or default)
    except Exception:
        return default


def safe_div(a, b):
    return a / b if b else 0.0


def assessment(f1):
    if f1 >= 0.95:
        return "Excellent"
    if f1 >= 0.90:
        return "Very Good"
    if f1 >= 0.80:
        return "Good"
    if f1 >= 0.70:
        return "Acceptable"
    return "Poor"


def compute_metrics(tp, tn, fp, fn):
    accuracy = safe_div(tp + tn, tp + tn + fp + fn)
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    f1 = safe_div(2 * precision * recall, precision + recall)

    return {
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "Accuracy": round(accuracy * 100, 2),
        "Precision": round(precision * 100, 2),
        "Recall": round(recall * 100, 2),
        "F1-Score": round(f1 * 100, 2),
        "Assessment": assessment(f1),
    }


def read_csv(path):
    with open(path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        return list(csv.DictReader(f))


def find_events_csv(run_dir):
    files = sorted(glob.glob(os.path.join(run_dir, "ids_events_*.csv")))
    if not files:
        raise FileNotFoundError(f"No ids_events_*.csv found inside: {run_dir}")
    return files[0]


def event_is_alert(event):
    return str(event.get("level", "")).strip().upper() in ALERT_LEVELS


def event_attack_name(event):
    level = str(event.get("level", "")).strip().upper()
    attack_type = str(event.get("attack_type", "")).strip()

    if event_is_alert(event):
        return attack_type or level

    return "NORMAL"


def choose_best_prediction(matched_events):
    """
    Choose the most reliable prediction inside the ground truth time window.
    Priority:
    1) Alert events only
    2) Highest attack_type_confidence
    3) Highest detection confidence
    4) Highest ratio
    """
    alerts = [e for e in matched_events if event_is_alert(e)]

    if not alerts:
        return {
            "predicted": "NORMAL",
            "level": "NORMAL",
            "matched_events": len(matched_events),
            "type_confidence": "",
            "detection_confidence": "",
            "evidence": "",
            "candidates": "",
            "src": "",
            "dst": "",
            "log": "",
        }

    def score_event(e):
        type_conf = safe_float(e.get("attack_type_confidence"), 0)
        det_conf = safe_float(e.get("confidence"), 0)
        ratio = safe_float(e.get("ratio"), 0)
        return (type_conf, det_conf, ratio)

    best = sorted(alerts, key=score_event, reverse=True)[0]

    return {
        "predicted": event_attack_name(best),
        "level": str(best.get("level", "")).strip(),
        "matched_events": len(matched_events),
        "type_confidence": best.get("attack_type_confidence", ""),
        "detection_confidence": best.get("confidence", ""),
        "evidence": best.get("evidence", ""),
        "candidates": best.get("attack_candidates", ""),
        "src": best.get("src", ""),
        "dst": best.get("dst", ""),
        "log": best.get("log", ""),
    }


def match_events_for_case(events, start, end, attacker_ip="", target_ip="", strict_ip=False):
    matched = []

    for e in events:
        dt = e.get("_dt")
        if not dt:
            continue

        if not (start <= dt <= end):
            continue

        if strict_ip:
            src = str(e.get("src", "")).strip()
            dst = str(e.get("dst", "")).strip()

            if attacker_ip and src != attacker_ip:
                continue

            if target_ip and dst != target_ip:
                continue

        matched.append(e)

    return matched


def evaluate(ground_truth_path, run_dir, strict_ip=False):
    events_csv = find_events_csv(run_dir)

    gt_rows = read_csv(ground_truth_path)
    events = read_csv(events_csv)

    for e in events:
        e["_dt"] = parse_time(e.get("time"))

    # -----------------------
    # Binary detection metrics
    # -----------------------
    binary_tp = binary_tn = binary_fp = binary_fn = 0

    # -----------------------
    # Exact type metrics
    # Only for cases where expected_attack is specific, not generic ATTACK.
    # -----------------------
    exact_tp = exact_tn = exact_fp = exact_fn = 0
    exact_total = 0
    exact_correct = 0
    exact_misclassified = 0

    case_results = []

    # specific attacks only for per-attack metrics
    specific_attacks = set()
    for row in gt_rows:
        expected = row.get("expected_attack", "")
        if is_attack_label(expected) and not is_generic_attack_label(expected):
            specific_attacks.add(canonicalize(expected))

    per_attack_counts = defaultdict(lambda: {"TP": 0, "TN": 0, "FP": 0, "FN": 0})

    for row in gt_rows:
        case_id = row.get("case_id", "")
        start = parse_time(row.get("start_time"))
        end = parse_time(row.get("end_time"))
        expected = str(row.get("expected_attack", "")).strip()
        attacker_ip = str(row.get("attacker_ip", "")).strip()
        target_ip = str(row.get("target_ip", "")).strip()

        if not start or not end:
            predicted_info = {
                "predicted": "INVALID_TIME",
                "level": "",
                "matched_events": 0,
                "type_confidence": "",
                "detection_confidence": "",
                "evidence": "Invalid start_time or end_time in ground truth.",
                "candidates": "",
                "src": "",
                "dst": "",
                "log": "",
            }
            matched = []
        else:
            matched = match_events_for_case(
                events,
                start,
                end,
                attacker_ip=attacker_ip,
                target_ip=target_ip,
                strict_ip=strict_ip,
            )
            predicted_info = choose_best_prediction(matched)

        predicted = predicted_info["predicted"]

        expected_binary_attack = is_attack_label(expected)
        predicted_binary_attack = not is_normal_label(predicted)

        if expected_binary_attack and predicted_binary_attack:
            binary_result = "TP"
            binary_tp += 1
        elif (not expected_binary_attack) and (not predicted_binary_attack):
            binary_result = "TN"
            binary_tn += 1
        elif (not expected_binary_attack) and predicted_binary_attack:
            binary_result = "FP"
            binary_fp += 1
        else:
            binary_result = "FN"
            binary_fn += 1

        # Exact type evaluation
        if is_generic_attack_label(expected):
            type_match_value = "Not Applicable"
            classification_result = "Binary-only evaluation"
        else:
            match = type_matches(expected, predicted)
            type_match_value = "Yes" if match else "No"

            if is_attack_label(expected):
                exact_total += 1

                if predicted_binary_attack and match:
                    classification_result = "Correct Type"
                    exact_tp += 1
                    exact_correct += 1
                elif predicted_binary_attack and not match:
                    classification_result = "Misclassified"
                    exact_fp += 1
                    exact_fn += 1
                    exact_misclassified += 1
                else:
                    classification_result = "Missed Attack"
                    exact_fn += 1
                    exact_misclassified += 1

            else:
                exact_total += 1

                if not predicted_binary_attack:
                    classification_result = "Correct Normal"
                    exact_tn += 1
                    exact_correct += 1
                else:
                    classification_result = "False Alarm"
                    exact_fp += 1
                    exact_misclassified += 1

        case_results.append({
            "Case ID": case_id,
            "Start Time": row.get("start_time", ""),
            "End Time": row.get("end_time", ""),
            "Expected": expected,
            "Expected Canonical": canonicalize(expected),
            "Predicted": predicted,
            "Predicted Canonical": canonicalize(predicted),
            "Predicted Level": predicted_info.get("level", ""),
            "Matched Events": predicted_info.get("matched_events", 0),
            "Binary Result": binary_result,
            "Type Match": type_match_value,
            "Classification Result": classification_result,
            "Detection Confidence": predicted_info.get("detection_confidence", ""),
            "Attack Type Confidence": predicted_info.get("type_confidence", ""),
            "Evidence": predicted_info.get("evidence", ""),
            "Candidates": predicted_info.get("candidates", ""),
            "Predicted Source": predicted_info.get("src", ""),
            "Predicted Destination": predicted_info.get("dst", ""),
            "Predicted Log": predicted_info.get("log", ""),
            "Notes": row.get("notes", ""),
        })

    # Per attack one-vs-rest
    for attack in specific_attacks:
        for c in case_results:
            expected_can = c["Expected Canonical"]
            predicted_can = c["Predicted Canonical"]

            expected_this = expected_can == attack
            predicted_this = predicted_can == attack

            if expected_this and predicted_this:
                per_attack_counts[attack]["TP"] += 1
            elif not expected_this and predicted_this:
                per_attack_counts[attack]["FP"] += 1
            elif expected_this and not predicted_this:
                per_attack_counts[attack]["FN"] += 1
            else:
                per_attack_counts[attack]["TN"] += 1

    per_attack_evaluation = []

    for attack, counts in sorted(per_attack_counts.items()):
        metrics = compute_metrics(
            counts["TP"],
            counts["TN"],
            counts["FP"],
            counts["FN"],
        )
        row = {"Attack Type": attack}
        row.update(metrics)
        per_attack_evaluation.append(row)

    binary_metrics = compute_metrics(binary_tp, binary_tn, binary_fp, binary_fn)

    exact_metrics = compute_metrics(exact_tp, exact_tn, exact_fp, exact_fn)
    exact_metrics["Exact Type Cases"] = exact_total
    exact_metrics["Exact Type Correct"] = exact_correct
    exact_metrics["Exact Type Misclassified"] = exact_misclassified

    result = {
        "run_dir": run_dir,
        "events_csv": events_csv,
        "ground_truth": ground_truth_path,
        "strict_ip": strict_ip,
        "overall_binary_detection": binary_metrics,
        "exact_type_classification": exact_metrics,
        "case_results": case_results,
        "per_attack_evaluation": per_attack_evaluation,
        "notes": [
            "Binary detection evaluates whether the IDS detected an attack or normal traffic.",
            "Exact type classification is calculated only when expected_attack contains a specific attack type.",
            "Generic labels such as ATTACK or Unknown Attack are binary-only and are not used for exact type classification.",
            "Best prediction per case is selected from matched alert events using attack_type_confidence, detection confidence, and ratio.",
        ],
    }

    return result


def html_escape(value):
    value = str(value or "")
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def write_outputs(result, run_dir):
    json_path = os.path.join(run_dir, "performance_metrics.json")
    html_path = os.path.join(run_dir, "performance_report.html")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    def metrics_table(metrics):
        rows = ""
        for k, v in metrics.items():
            rows += f"<tr><th>{html_escape(k)}</th><td>{html_escape(v)}</td></tr>"
        return f"<table>{rows}</table>"

    case_rows = ""
    for c in result["case_results"]:
        case_rows += (
            "<tr>"
            f"<td>{html_escape(c['Case ID'])}</td>"
            f"<td>{html_escape(c['Start Time'])}</td>"
            f"<td>{html_escape(c['End Time'])}</td>"
            f"<td>{html_escape(c['Expected'])}</td>"
            f"<td>{html_escape(c['Expected Canonical'])}</td>"
            f"<td>{html_escape(c['Predicted'])}</td>"
            f"<td>{html_escape(c['Predicted Canonical'])}</td>"
            f"<td>{html_escape(c['Matched Events'])}</td>"
            f"<td>{html_escape(c['Binary Result'])}</td>"
            f"<td>{html_escape(c['Type Match'])}</td>"
            f"<td>{html_escape(c['Classification Result'])}</td>"
            f"<td>{html_escape(c['Detection Confidence'])}%</td>"
            f"<td>{html_escape(c['Attack Type Confidence'])}%</td>"
            f"<td>{html_escape(c['Evidence'])}</td>"
            f"<td>{html_escape(c['Candidates'])}</td>"
            f"<td>{html_escape(c['Predicted Source'])}</td>"
            f"<td>{html_escape(c['Predicted Destination'])}</td>"
            f"<td>{html_escape(c['Predicted Log'])}</td>"
            f"</tr>"
        )

    if result["per_attack_evaluation"]:
        per_rows = ""
        for r in result["per_attack_evaluation"]:
            per_rows += (
                "<tr>"
                f"<td>{html_escape(r['Attack Type'])}</td>"
                f"<td>{html_escape(r['TP'])}</td>"
                f"<td>{html_escape(r['TN'])}</td>"
                f"<td>{html_escape(r['FP'])}</td>"
                f"<td>{html_escape(r['FN'])}</td>"
                f"<td>{html_escape(r['Accuracy'])}%</td>"
                f"<td>{html_escape(r['Precision'])}%</td>"
                f"<td>{html_escape(r['Recall'])}%</td>"
                f"<td>{html_escape(r['F1-Score'])}%</td>"
                f"<td>{html_escape(r['Assessment'])}</td>"
                "</tr>"
            )
    else:
        per_rows = "<tr><td colspan='10'>No specific known attack labels were provided.</td></tr>"

    notes = "".join(f"<li>{html_escape(n)}</li>" for n in result["notes"])

    html = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>IDS Performance Evaluation V3</title>
<style>
body{{font-family:Arial;margin:30px;line-height:1.5}}
table{{border-collapse:collapse;width:100%;margin-bottom:25px}}
td,th{{border:1px solid #ccc;padding:8px;text-align:left;vertical-align:top}}
th{{background:#eee}}
.section{{background:#f8f8f8;padding:12px;border-radius:8px;margin-bottom:18px}}
.small{{font-size:13px;color:#444}}
</style>
</head>
<body>
<h1>IDS Performance Evaluation V3</h1>

<div class="section">
<p><b>Run:</b> {html_escape(result['run_dir'])}<br>
<b>Events CSV:</b> {html_escape(result['events_csv'])}<br>
<b>Ground Truth:</b> {html_escape(result['ground_truth'])}<br>
<b>Strict IP:</b> {html_escape(result['strict_ip'])}</p>
<ul>{notes}</ul>
</div>

<h2>1. Overall Binary Detection</h2>
<p class="small">This evaluates ATTACK vs NORMAL only.</p>
{metrics_table(result['overall_binary_detection'])}

<h2>2. Exact Type Classification</h2>
<p class="small">This evaluates whether the predicted attack type matches the expected attack type.</p>
{metrics_table(result['exact_type_classification'])}

<h2>3. Case-by-Case Evaluation</h2>
<table>
<tr>
<th>Case ID</th>
<th>Start</th>
<th>End</th>
<th>Expected</th>
<th>Expected Canonical</th>
<th>Predicted</th>
<th>Predicted Canonical</th>
<th>Matched Events</th>
<th>Binary Result</th>
<th>Type Match</th>
<th>Classification Result</th>
<th>Detection Confidence</th>
<th>Type Confidence</th>
<th>Evidence</th>
<th>Candidates</th>
<th>Predicted Source</th>
<th>Predicted Destination</th>
<th>Log</th>
</tr>
{case_rows}
</table>

<h2>4. Per Attack Evaluation</h2>
<table>
<tr>
<th>Attack Type</th>
<th>TP</th>
<th>TN</th>
<th>FP</th>
<th>FN</th>
<th>Accuracy</th>
<th>Precision</th>
<th>Recall</th>
<th>F1-Score</th>
<th>Assessment</th>
</tr>
{per_rows}
</table>
</body>
</html>
"""

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    return json_path, html_path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--strict-ip", action="store_true")
    args = parser.parse_args()

    result = evaluate(args.ground_truth, args.run, args.strict_ip)
    json_path, html_path = write_outputs(result, args.run)

    print()
    print("Overall Binary Detection")
    print("------------------------")
    for k, v in result["overall_binary_detection"].items():
        print(f"{k}: {v}")

    print()
    print("Exact Type Classification")
    print("-------------------------")
    for k, v in result["exact_type_classification"].items():
        print(f"{k}: {v}")

    print()
    print("[OK] Outputs generated:")
    print(f"- {json_path}")
    print(f"- {html_path}")


if __name__ == "__main__":
    main()

