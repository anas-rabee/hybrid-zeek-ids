# Hybrid Zeek IDS

AI-based network flow anomaly detection: Zeek logs, Deep Isolation Forest (DIF) anomaly detection, and a rule-based attack classifier. Graduation project, Cyber Security Engineering, UCAS (Gaza), 2026.

## How it works
1. Zeek monitors traffic and produces conn/http/dns/ssh/files logs.
2. `features_zeek_all.py` converts each record into a 64-value feature vector.
3. `train_zeek_all.py` trains one DIF model per log type on normal traffic.
4. `live_zeek_all.py` scores live records; above the threshold means anomaly.
5. `attack_classifier.py` labels the attack type and reports are generated.
6. `easy_ground_truth_v3.py` and `evaluate_report_v3.py` evaluate results against a ground truth.

## Note
The code imports `algorithms.dif` (Deep Isolation Forest by its original authors), which is not included here.

For educational use in an isolated lab only.
