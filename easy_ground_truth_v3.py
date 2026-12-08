#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
easy_ground_truth_v3.py

أسهل سكربت لتسجيل Ground Truth مع اختيار نوع الهجمة من قائمة جاهزة.

الاستخدام:
1) شغل IDS:
   python live_zeek_all_v3.py zeek_logs

2) في Terminal ثاني:
   python easy_ground_truth_v3.py

3) اختار نوع الفترة:
   - Normal HTTP
   - ATTACK unknown
   - SQL Injection
   - XSS
   - Directory Traversal / LFI
   - Command Injection
   - DoS / Flood
   - Port Scan
   - Web Enumeration / Directory Scan
   - Suspicious File Download
   - DNS Tunneling / Suspicious DNS
   - SSH Brute Force

4) اضغط Enter عند بداية الهجمة، ونفذ الهجمة، ثم اضغط Enter عند النهاية.

5) شغل التقييم من نفس القائمة.
"""

import os
import csv
import glob
import argparse
import subprocess
from datetime import datetime, timedelta


ATTACK_MENU = [
    ("Normal HTTP", "ترافيك طبيعي / Benign"),
    ("ATTACK", "هجمة لكن النوع غير معروف - Binary Detection فقط"),
    ("SQL Injection", "SQL Injection / SQLi"),
    ("Cross-Site Scripting (XSS)", "XSS"),
    ("Directory Traversal / LFI", "Path Traversal / Local File Inclusion"),
    ("Command Injection", "Command Injection / RCE"),
    ("DoS / Flood", "DoS / Flood"),
    ("Port Scan", "Port Scan"),
    ("Web Enumeration / Directory Scan", "Web Enumeration / Directory Scan"),
    ("Suspicious File Download", "Suspicious File / Malware-like Download"),
    ("DNS Tunneling / Suspicious DNS", "DNS Tunneling / Suspicious DNS"),
    ("SSH Brute Force", "SSH Brute Force"),
]


FIELDNAMES = [
    "case_id",
    "start_time",
    "end_time",
    "expected_attack",
    "attacker_ip",
    "target_ip",
    "notes",
]


def latest_run():
    runs = glob.glob(os.path.join("ids_reports", "run_*"))
    runs = [r for r in runs if os.path.isdir(r)]
    if not runs:
        return None
    return max(runs, key=os.path.getmtime)


def ensure_ground_truth(path):
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
            writer.writeheader()


def read_cases(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        return list(csv.DictReader(f))


def next_case_id(path):
    rows = read_cases(path)
    if not rows:
        return 1
    ids = []
    for r in rows:
        try:
            ids.append(int(r.get("case_id", 0)))
        except Exception:
            pass
    return max(ids) + 1 if ids else len(rows) + 1


def append_case(gt_path, start_dt, end_dt, expected_attack, attacker_ip, target_ip, notes):
    ensure_ground_truth(gt_path)

    row = {
        "case_id": next_case_id(gt_path),
        "start_time": start_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "end_time": end_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "expected_attack": expected_attack,
        "attacker_ip": attacker_ip,
        "target_ip": target_ip,
        "notes": notes,
    }

    with open(gt_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writerow(row)

    return row


def choose_attack():
    print()
    print("اختار نوع الفترة / الهجمة:")
    print("-" * 70)
    for i, (name, desc) in enumerate(ATTACK_MENU, start=1):
        print(f"{i:>2}. {name:<35} | {desc}")
    print("13. Custom Attack Name")
    print("-" * 70)

    choice = input("رقم الاختيار: ").strip()

    if choice.isdigit():
        n = int(choice)
        if 1 <= n <= len(ATTACK_MENU):
            return ATTACK_MENU[n - 1][0]
        if n == 13:
            custom = input("اكتب اسم الهجمة الحقيقي: ").strip()
            return custom or "ATTACK"

    print("[WARN] اختيار غير صحيح، سيتم تسجيلها ATTACK.")
    return "ATTACK"


def record_window(gt_path, attacker_ip, target_ip, buffer_seconds):
    attack = choose_attack()

    print()
    print(f"[SELECTED] {attack}")

    notes = input("ملاحظات قصيرة [اختياري]: ").strip()

    print()
    print("جاهز؟")
    input("اضغط Enter عند بداية الهجمة/الترافيك... ")

    start_dt = datetime.now() - timedelta(seconds=buffer_seconds)
    print(f"[START] {start_dt.strftime('%Y-%m-%d %H:%M:%S')}")

    print()
    print("نفّذ الهجمة أو الترافيك الآن.")
    print("لما تخلص، ارجع هنا واضغط Enter.")
    input("اضغط Enter عند نهاية الهجمة/الترافيك... ")

    end_dt = datetime.now() + timedelta(seconds=buffer_seconds)
    print(f"[END] {end_dt.strftime('%Y-%m-%d %H:%M:%S')}")

    row = append_case(
        gt_path=gt_path,
        start_dt=start_dt,
        end_dt=end_dt,
        expected_attack=attack,
        attacker_ip=attacker_ip,
        target_ip=target_ip,
        notes=notes,
    )

    print()
    print(f"[SAVED] تم حفظ Case #{row['case_id']}")
    print(f"        {row['expected_attack']} | {row['start_time']} -> {row['end_time']}")
    print()


def record_duration(gt_path, attacker_ip, target_ip, buffer_seconds):
    attack = choose_attack()
    notes = input("ملاحظات قصيرة [اختياري]: ").strip()

    try:
        duration = int(input("مدة الفترة بالثواني: ").strip())
    except Exception:
        duration = 10

    print()
    input(f"اضغط Enter لبدء تسجيل {attack} لمدة {duration} ثانية... ")

    start_dt = datetime.now() - timedelta(seconds=buffer_seconds)
    print(f"[START] {start_dt.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[WAIT] نفّذ الترافيك خلال {duration} ثانية...")

    import time
    time.sleep(duration)

    end_dt = datetime.now() + timedelta(seconds=buffer_seconds)
    print(f"[END] {end_dt.strftime('%Y-%m-%d %H:%M:%S')}")

    row = append_case(
        gt_path=gt_path,
        start_dt=start_dt,
        end_dt=end_dt,
        expected_attack=attack,
        attacker_ip=attacker_ip,
        target_ip=target_ip,
        notes=notes,
    )

    print(f"[SAVED] تم حفظ Case #{row['case_id']}")
    print()


def show_cases(gt_path):
    rows = read_cases(gt_path)

    if not rows:
        print()
        print("[INFO] لا يوجد حالات مسجلة بعد.")
        return

    print()
    print("Ground Truth Cases")
    print("=" * 120)
    print(f"{'ID':>3} | {'Start':<19} | {'End':<19} | {'Expected Attack':<35} | {'Attacker':<15} | {'Target':<15}")
    print("-" * 120)

    for r in rows[-40:]:
        print(
            f"{r.get('case_id',''):>3} | "
            f"{r.get('start_time',''):<19} | "
            f"{r.get('end_time',''):<19} | "
            f"{r.get('expected_attack',''):<35} | "
            f"{r.get('attacker_ip',''):<15} | "
            f"{r.get('target_ip',''):<15}"
        )

    print("=" * 120)
    print(f"Total cases: {len(rows)}")
    print()


def delete_last_case(gt_path):
    rows = read_cases(gt_path)

    if not rows:
        print("[INFO] لا يوجد حالات لحذفها.")
        return

    last = rows[-1]
    print()
    print("آخر حالة:")
    print(last)

    confirm = input("هل تريد حذف آخر حالة؟ y/N: ").strip().lower()

    if confirm != "y":
        print("[CANCELLED] لم يتم الحذف.")
        return

    rows = rows[:-1]

    with open(gt_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    print("[DELETED] تم حذف آخر حالة.")


def clear_cases(gt_path):
    confirm = input("هل تريد حذف كل Ground Truth لهذا run؟ اكتب DELETE للتأكيد: ").strip()

    if confirm != "DELETE":
        print("[CANCELLED] لم يتم الحذف.")
        return

    with open(gt_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()

    print("[CLEARED] تم تفريغ ground_truth.csv.")


def run_evaluation(run_dir, gt_path, strict_ip=False):
    evaluator = "evaluate_report.py"

    if not os.path.exists(evaluator):
        print()
        print(f"[ERROR] {evaluator} غير موجود في مجلد المشروع.")
        print("ضع evaluate_report.py بجانب هذا الملف.")
        return

    cmd = ["python", evaluator, "--ground-truth", gt_path, "--run", run_dir]

    if strict_ip:
        cmd.append("--strict-ip")

    print()
    print("[RUN]", " ".join(cmd))
    subprocess.run(cmd)

    print()
    print("[DONE] افتح التقرير:")
    print(os.path.join(run_dir, "performance_report.html"))
    print()


def print_header(run_dir, gt_path, attacker_ip, target_ip, buffer_seconds):
    print()
    print("===================================================")
    print("        Easy Ground Truth Marker V3")
    print("===================================================")
    print(f"Run Folder    : {run_dir}")
    print(f"Ground Truth  : {gt_path}")
    print(f"Attacker IP   : {attacker_ip}")
    print(f"Target IP     : {target_ip}")
    print(f"Time Buffer   : {buffer_seconds} seconds")
    print("===================================================")
    print("ملاحظة:")
    print("- لو تعرف نوع الهجمة اختاره من القائمة.")
    print("- لو لا تعرف نوعها اختار ATTACK.")
    print("- Normal HTTP مهم عشان يظهر TN و FP في التقييم.")
    print("===================================================")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", default=None, help="Run folder. If omitted, latest ids_reports/run_* is used.")
    parser.add_argument("--attacker", default=None, help="Default attacker IP.")
    parser.add_argument("--target", default=None, help="Default target IP.")
    parser.add_argument("--buffer", type=int, default=2, help="Seconds added before/after each recorded window.")
    parser.add_argument("--strict-ip", action="store_true", help="Use strict IP matching when running evaluation.")
    args = parser.parse_args()

    run_dir = args.run or latest_run()

    if not run_dir:
        print("[ERROR] لم أجد أي run داخل ids_reports/. شغل live_zeek_all.py أولاً.")
        return

    gt_path = os.path.join(run_dir, "ground_truth.csv")
    ensure_ground_truth(gt_path)

    attacker_ip = args.attacker
    target_ip = args.target

    if not attacker_ip:
        attacker_ip = input("Attacker IP [مثال 192.168.10.20 أو unknown]: ").strip() or "unknown"

    if not target_ip:
        target_ip = input("Target IP [مثال 192.168.10.10 أو unknown]: ").strip() or "unknown"

    while True:
        print_header(run_dir, gt_path, attacker_ip, target_ip, args.buffer)

        print()
        print("شو بدك تعمل؟")
        print("1. سجل هجمة/فترة جديدة بالضغط عند البداية والنهاية")
        print("2. سجل هجمة/فترة بمدة محددة بالثواني")
        print("3. اعرض الحالات المسجلة")
        print("4. شغل التقييم V3")
        print("5. احذف آخر حالة")
        print("6. امسح كل الحالات لهذا Run")
        print("0. خروج")

        choice = input("اختيارك: ").strip()

        if choice == "1":
            record_window(gt_path, attacker_ip, target_ip, args.buffer)

        elif choice == "2":
            record_duration(gt_path, attacker_ip, target_ip, args.buffer)

        elif choice == "3":
            show_cases(gt_path)

        elif choice == "4":
            run_evaluation(run_dir, gt_path, strict_ip=args.strict_ip)

        elif choice == "5":
            delete_last_case(gt_path)

        elif choice == "6":
            clear_cases(gt_path)

        elif choice == "0":
            print("[EXIT] تم.")
            break

        else:
            print("[WARN] اختيار غير صحيح.")


if __name__ == "__main__":
    main()
