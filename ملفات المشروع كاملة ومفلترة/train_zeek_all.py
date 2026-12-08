import os
import glob
import joblib
import numpy as np
#from sklearn.preprocessing import MinMaxScaler
from sklearn.preprocessing import RobustScaler
from algorithms.dif import DIF
from features_zeek_all import zeek_record_to_fixed_features

LOG_DIR = None
MODELS_DIR = "zeek_models"
MIN_ROWS = 20

def parse_zeek_tsv(path):
    rows = []
    fields = None
    log_name = os.path.basename(path).replace(".log", "")

    with open(path, "r", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")

            if not line:
                continue

            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue

            if line.startswith("#"):
                continue

            if fields is None:
                continue

            parts = line.split("\t")
            if len(parts) != len(fields):
                continue

            rec = dict(zip(fields, parts))
            try:
                feat = zeek_record_to_fixed_features(log_name, rec, fields, max_features=64)
                rows.append(feat)
            except Exception:
                continue

    return np.array(rows, dtype=float), fields

def train_one(log_path):
    log_name = os.path.basename(log_path).replace(".log", "")
    X, fields = parse_zeek_tsv(log_path)

    if len(X) < MIN_ROWS:
        print(f"[SKIP] {log_name}: not enough rows ({len(X)})")
        return

 #   scaler = MinMaxScaler()
     scaler = RobustScaler()
    X_scaled = scaler.fit_transform(X)

    model = DIF(
    n_ensemble=50,
    n_estimators=8,
    max_samples=min(256, len(X_scaled)),
    batch_size=128,
    network_name="mlp",
    data_type="tabular",
    device="cpu",
)
    model.fit(X_scaled)
    scores = model.decision_function(X_scaled)
   # threshold = float(np.percentile(scores, 95))
    threshold = float(np.percentile(scores, 97))
    os.makedirs(MODELS_DIR, exist_ok=True)
    joblib.dump(model, os.path.join(MODELS_DIR, f"{log_name}_model.pkl"))
    joblib.dump(scaler, os.path.join(MODELS_DIR, f"{log_name}_scaler.pkl"))
    joblib.dump(
        {"threshold": threshold, "fields": fields, "log_name": log_name},
        os.path.join(MODELS_DIR, f"{log_name}_meta.pkl")
    )

    print(f"[OK] trained {log_name} rows={len(X)} threshold={threshold:.6f}")

def main():
    import sys
    if len(sys.argv) < 2:
        print("usage: python train_zeek_all.py <log_dir>")
        raise SystemExit(1)

    log_dir = sys.argv[1]
    log_files = sorted(glob.glob(os.path.join(log_dir, "*.log")))

    if not log_files:
        print("No .log files found")
        raise SystemExit(1)

    for path in log_files:
        train_one(path)

if __name__ == "__main__":
    main()
