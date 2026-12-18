"""
detect.py - Core Detection Module (Group 7, Information Security, MNSUAM)
Loads a saved model (XGBoost by default, or Random Forest) and selected features to validate flow CSVs,
classify traffic (Normal, Brute-force, DDoS), and generate alerts/mitigations.

CLI usage:
    python src/detect.py data/splits/demo_sample.csv
"""

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = BASE_DIR / "models"

MITIGATION_MAP = {
    "Normal": "No action; the flow stays in the traffic overview.",
    "DDoS": "Rate limiting, upstream filtering, firewall rules.",
    "Brute-force": (
        "Account lockout or throttling, multi-factor authentication, "
        "authentication monitoring, IP-based controls."
    ),
}


MODEL_FILES = {
    "XGBoost": ("xgb_ids_model.joblib", "model_meta.json"),
    "Random Forest": ("rf_ids_model.joblib", "model_meta_rf.json"),
}


def load_artifacts(models_dir: Path = MODELS_DIR, model_name: str = "XGBoost"):
    """Load the saved model, feature list, and metadata without retraining."""
    model_file, meta_file = MODEL_FILES[model_name]
    model = joblib.load(models_dir / model_file)
    with open(models_dir / "selected_features.json") as f:
        features = json.load(f)["cols_sel_45"]
    with open(models_dir / meta_file) as f:
        meta = json.load(f)
    return model, features, meta


def validate_and_prepare(df: pd.DataFrame, required_features: list[str]) -> pd.DataFrame:
    """Validate input columns and numeric values per the Report 2 data contract."""
    df = df.copy()
    df.columns = df.columns.str.strip()

    missing = [col for col in required_features if col not in df.columns]
    if missing:
        raise ValueError(f"Missing required feature columns ({len(missing)}): {missing[:5]}...")

    X = df[required_features].copy()
    for col in required_features:
        try:
            X[col] = pd.to_numeric(X[col], errors="raise")
        except Exception as exc:
            raise ValueError(f"Column '{col}' contains non-numeric values.") from exc

    if X.isna().any().any() or np.isinf(X.to_numpy()).any():
        bad_rows = int((X.isna().any(axis=1) | np.isinf(X.to_numpy()).any(axis=1)).sum())
        raise ValueError(
            f"Input contains missing or infinite values in {bad_rows} row(s). "
            "Clean the CSV before running detection."
        )
    return df


def _build_alert(predicted_class: str) -> str:
    if predicted_class == "Normal":
        return "Normal traffic"
    return f"Predicted: {predicted_class} (not confirmed). Review the flow indicators before acting."


def detect_flows(
    df: pd.DataFrame, models_dir: Path = MODELS_DIR, model_name: str = "XGBoost"
) -> pd.DataFrame:
    """Run intrusion detection on a DataFrame of flow records and return structured alerts."""
    model, required_features, meta = load_artifacts(models_dir, model_name)
    clean_df = validate_and_prepare(df, required_features)

    X = clean_df[required_features]
    pred_ids = model.predict(X)
    probs = model.predict_proba(X)

    class_names = meta["class_names"]
    predicted_classes = [class_names[i] for i in pred_ids]
    confidences = probs.max(axis=1).round(4)

    result = pd.DataFrame({
        "row_id": clean_df["row_id"] if "row_id" in clean_df.columns else np.arange(len(clean_df)),
        "predicted_class": predicted_classes,
        "confidence": confidences,
        "model_name": meta["model_name"],
        "Destination Port": clean_df["Destination Port"] if "Destination Port" in clean_df.columns else np.nan,
        "Flow Duration": clean_df["Flow Duration"],
        "Flow Packets/s": clean_df["Flow Packets/s"].round(2),
        "Flow Bytes/s": clean_df["Flow Bytes/s"].round(2),
        "alert_text": [_build_alert(c) for c in predicted_classes],
        "suggested_mitigation": [MITIGATION_MAP[c] for c in predicted_classes],
    })
    return result


def summarize_results(results: pd.DataFrame) -> dict:
    """Compute traffic overview and suspicious-flow statistics."""
    counts = results["predicted_class"].value_counts().to_dict()
    total = len(results)
    suspicious = results[results["predicted_class"] != "Normal"]
    return {
        "total_flows": total,
        "normal_flows": counts.get("Normal", 0),
        "ddos_flows": counts.get("DDoS", 0),
        "brute_force_flows": counts.get("Brute-force", 0),
        "suspicious_pct": round((len(suspicious) / total) * 100, 2) if total else 0.0,
    }


if __name__ == "__main__":
    csv_path = Path(sys.argv[1]) if len(sys.argv) > 1 else BASE_DIR / "data/splits/demo_sample.csv"
    input_df = pd.read_csv(csv_path)
    out_df = detect_flows(input_df)
    summary = summarize_results(out_df)

    print("=== Detection Summary ===")
    for k, v in summary.items():
        print(f"  {k}: {v}")

    alerts = out_df[out_df["predicted_class"] != "Normal"]
    print(f"\n=== Sample Alerts (showing first 8 of {len(alerts)}) ===")
    cols_to_show = [
        "row_id", "predicted_class", "confidence",
        "Destination Port", "Flow Packets/s", "alert_text"
    ]
    print(alerts[cols_to_show].head(8).to_string(index=False))

    # Optional accuracy check if demo_truth.csv exists
    truth_path = BASE_DIR / "data/splits/demo_truth.csv"
    if csv_path.name == "demo_sample.csv" and truth_path.exists():
        truth = pd.read_csv(truth_path)
        merged = out_df[["row_id", "predicted_class"]].merge(truth, on="row_id")
        matches = int((merged["predicted_class"] == merged["Class"]).sum())
        print(f"\nVerification against demo_truth.csv: {matches}/{len(merged)} correct.")
        