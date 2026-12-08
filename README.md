# Hybrid Zeek IDS: AI-Based Network Flow Anomaly Detection

A hybrid intrusion detection system built on Zeek, Deep Isolation Forest (DIF) and a rule-based attack classifier. Graduation project, Cyber Security Engineering, UCAS (Gaza), 2026.

![Architecture](images/architecture.png)
## Overview

Traditional intrusion detection systems rely on predefined signatures: they recognize attacks they have already been told about, and stay silent on anything new. This project takes a different approach. It **learns what normal traffic looks like on a network, then flags activity that deviates from that baseline**, and only then explains what the deviation most likely is.

The system combines three layers:

- **Zeek** turns raw traffic into structured, protocol-aware logs (conn, http, dns, ssh, files).
- **Deep Isolation Forest (DIF)** models normal behavior and assigns each record an anomaly score. Records above a learned threshold are flagged.
- **A rule-based classifier** labels flagged activity (SQL Injection, XSS, Directory Traversal, DoS/Flood, Port Scan, SSH Brute Force, or Unknown) and produces an incident report with confidence, severity, supporting evidence, and a recommended response.

An automated evaluation tool then compares detections against a recorded ground truth and reports TP, TN, FP, FN, Accuracy, Precision, Recall and F1-Score.

### What makes it different

| | Traditional signature-based IDS | This project |
|---|---|---|
| Detection basis | Known attack signatures | Deviation from learned normal behavior |
| Unseen / unknown attacks | Usually missed | Can be flagged as anomalies |
| Maintenance | Constant signature updates | Retrain on new normal traffic |
| Output | Alert for a matched rule | Anomaly score + attack type + confidence + evidence |
| Explainability | Rule ID | Human-readable incident report with recommended action |
| Validation | Often ad hoc | Built-in ground-truth recorder and metrics report |

Two design choices stand out:

1. **Detection and classification are separate stages.** The anomaly model decides *whether* something is abnormal; the rule module decides *what* it is. A new attack can still be detected even if no rule matches it yet (it is reported as Unknown Attack).
2. **One model per log type.** HTTP, DNS, SSH and connection records behave very differently, so each is modeled separately on its own normal baseline.

### Honest scope

This is a research prototype evaluated in an isolated lab. Anomaly detection depends on the quality of the normal training traffic, attack classification depends on rule coverage, and simultaneous high-volume attacks can blur overlapping behaviors. Results should be read as scenario-specific, not as a general benchmark.
## How it works
1. Zeek monitors traffic and produces conn/http/dns/ssh/files logs.
2. `features_zeek_all.py` converts each record into a 64-value feature vector.
3. `train_zeek_all.py` trains one DIF model per log type on normal traffic only.
4. `live_zeek_all.py` scores live records; a score above the threshold means anomaly.
5. `attack_classifier.py` labels the attack type and generates incident reports.
6. `easy_ground_truth_v3.py` and `evaluate_report_v3.py` evaluate results against a recorded ground truth.

## Test environment
Isolated virtual lab: attacker VM, target server, and a dedicated Zeek sensor.

![Environment](images/test_environment.png)

## Experiments

**Normal HTTP traffic**

![Normal HTTP](images/normal_http.png)

**Web scanning**

![Web scan](images/web_scan.png)

**HTTP flood**

![HTTP flood](images/http_flood.png)

**SSH brute force**

![SSH brute force](images/ssh_bruteforce.png)

**Automatically generated incident report**

![Incident report](images/incident_report.png)

## Evaluation
Evaluation outputs (TP/TN/FP/FN, Accuracy, Precision, Recall, F1):

![Run 1](images/results_run1.png)
![Run 2](images/results_run2.png)
![Run 3](images/results_run3.png)

Results are scenario-specific and not a general benchmark.

## Note
The code imports `algorithms.dif` (Deep Isolation Forest by its original authors), which is not included in this repository.

For educational use in an isolated lab only.

## Authors
Anas Mohammed Rabee, Izzaldin Hmdy Muammer, Ahmed Said Mushtaha
Supervisor: Dr. Jawad Y. I. Alzamily
