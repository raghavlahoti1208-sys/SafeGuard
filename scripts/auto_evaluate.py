import csv
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "golden_dataset.csv"
RESULTS = ROOT / "data" / "evaluation_results.csv"
POSITIVE = {"Suspicious", "High Risk"}
NEGATIVE = {"No Strong Warning Signs", "Low Risk"}

def scan_url(url):
    try:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "main.py"), "--json"],
            input=url + "\n",
            capture_output=True,
            text=True,
            timeout=90,
            cwd=ROOT,
        )
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return "Inconclusive", f"Invalid JSON output: {proc.stdout[-500:]}"
        assessment = payload.get("assessment") or {}
        verdict = assessment.get("classification") or payload.get("classification")
        if verdict not in POSITIVE | NEGATIVE | {"Inconclusive"}:
            return "Inconclusive", payload.get("error", "No classification returned.")
        return verdict, payload.get("error", "")
    except subprocess.TimeoutExpired:
        return "Inconclusive", "Scan timed out after 90 seconds."
    except Exception as exc:
        return "Inconclusive", str(exc)

def safe_div(n, d):
    return n / d if d else 0.0

def main():
    if not DATASET.exists():
        raise SystemExit(f"Dataset not found: {DATASET}")
    with DATASET.open(newline="", encoding="utf-8") as f:
        dataset = list(csv.DictReader(f))

    output = []
    print(f"\nSafeGuard batch evaluation: {len(dataset)} URLs\n")
    for index, row in enumerate(dataset, 1):
        url = row["url"]
        print(f"[{index}/{len(dataset)}] {url}", flush=True)
        verdict, error = scan_url(url)
        print(f"    -> {verdict}" + (f" ({error})" if error else ""), flush=True)
        output.append({
            "id": row["id"],
            "url": url,
            "expected_class": row["expected_class"],
            "predicted_verdict": verdict,
            "error": error,
        })

    with RESULTS.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "id", "url", "expected_class", "predicted_verdict", "error"
        ])
        writer.writeheader()
        writer.writerows(output)

    tp = tn = fp = fn = skipped = 0
    for row in output:
        expected = row["expected_class"].strip().lower()
        verdict = row["predicted_verdict"]
        if expected not in {"positive", "negative"} or verdict == "Inconclusive":
            skipped += 1
            continue
        actual_pos = expected == "positive"
        predicted_pos = verdict in POSITIVE
        if actual_pos and predicted_pos: tp += 1
        elif not actual_pos and not predicted_pos: tn += 1
        elif not actual_pos and predicted_pos: fp += 1
        else: fn += 1

    total = tp + tn + fp + fn
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    fpr = safe_div(fp, fp + tn)
    accuracy = safe_div(tp + tn, total)
    f1 = safe_div(2 * precision * recall, precision + recall)

    print("\n========== EVALUATION ==========")
    print(f"TP: {tp}  TN: {tn}  FP: {fp}  FN: {fn}  Skipped: {skipped}")
    print(f"Accuracy : {accuracy:.2%}")
    print(f"Precision: {precision:.2%}")
    print(f"Recall   : {recall:.2%}")
    print(f"FPR      : {fpr:.2%}")
    print(f"F1 score : {f1:.2%}")
    print(f"\nFull results: {RESULTS}")

if __name__ == "__main__":
    main()
