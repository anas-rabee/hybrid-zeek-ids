#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import glob
import subprocess
import sys


def latest_run():
    runs = [r for r in glob.glob("ids_reports/run_*") if os.path.isdir(r)]
    if not runs:
        return None
    return max(runs, key=os.path.getmtime)


def main():
    run_dir = latest_run()

    if not run_dir:
        print("[ERROR] لا يوجد أي run داخل ids_reports")
        return 1

    print(f"[INFO] آخر Run هو: {run_dir}")

    gt_path = os.path.join(run_dir, "ground_truth.csv")
    events_files = glob.glob(os.path.join(run_dir, "ids_events_*.csv"))

    if not os.path.exists(gt_path):
        print(f"[ERROR] ملف Ground Truth غير موجود: {gt_path}")
        print("افتح easy_ground_truth_v3.py وسجل Normal أو هجمة أولاً.")
        return 1

    if not events_files:
        print(f"[ERROR] لا يوجد ids_events داخل: {run_dir}")
        print("شغل live_zeek_all_v3.py أولاً وخليه يلتقط أحداث.")
        return 1

    if not os.path.exists("evaluate_report.py"):
        print("[ERROR] ملف evaluate_report_v3.py غير موجود في مجلد المشروع الحالي.")
        print("حطه بجانب هذا السكربت ثم أعد التشغيل.")
        return 1

    print(f"[INFO] Ground Truth: {gt_path}")
    print(f"[INFO] Events CSV   : {events_files[0]}")

    cmd = [
        sys.executable,
        "evaluate_report_v3.py",
        "--ground-truth",
        gt_path,
        "--run",
        run_dir,
    ]

    print("[RUN] " + " ".join(cmd))
    result = subprocess.run(cmd)

    if result.returncode != 0:
        print("[ERROR] التقييم فشل. اقرأ الخطأ الظاهر فوق.")
        return result.returncode

    report = os.path.join(run_dir, "performance_report.html")
    metrics = os.path.join(run_dir, "performance_metrics.json")

    print()
    if os.path.exists(report):
        print("[OK] التقرير اتولد:")
        print(report)
    else:
        print("[ERROR] لم أجد performance_report.html بعد التقييم.")

    if os.path.exists(metrics):
        print("[OK] ملف المقاييس اتولد:")
        print(metrics)
    else:
        print("[ERROR] لم أجد performance_metrics.json بعد التقييم.")

    print()
    print("افتح التقرير بهذا الأمر:")
    print(f'firefox "{report}"')

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
