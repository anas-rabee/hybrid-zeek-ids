# Hybrid Zeek IDS: AI-Based Network Flow Anomaly Detection

A hybrid intrusion detection system built on Zeek, Deep Isolation Forest (DIF) and a rule-based attack classifier. Graduation project, Cyber Security Engineering, UCAS (Gaza), 2026.

![Architecture](images/architecture.png)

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
