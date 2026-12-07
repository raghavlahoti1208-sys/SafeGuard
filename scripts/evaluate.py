import csv
import sys
from pathlib import Path

DATASET = Path("data/golden_dataset.csv")
RESULTS = Path("data/evaluation_results.csv")

POSITIVE_VERDICTS = {
    "Suspicious",
    "High Risk"
}

NEGATIVE_VERDICTS = {
    "No Strong Warning Signs",
    "Low Risk"
}


def calculate_metrics(tp, tn, fp, fn):
    total = tp + tn + fp + fn

    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    fpr = fp / (fp + tn) if (fp + tn) else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0
    )

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "f1_score": f1
    }


def main():
    if not DATASET.exists():
        print("Golden dataset not found.")
        sys.exit(1)

    with DATASET.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    print(f"Golden dataset contains {len(rows)} URLs.")

    if not RESULTS.exists():
        with RESULTS.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow([
                "id",
                "url",
                "expected_class",
                "predicted_verdict"
            ])

            for row in rows:
                writer.writerow([
                    row["id"],
                    row["url"],
                    row["expected_class"],
                    ""
                ])

        print(f"Created evaluation template: {RESULTS}")
        print("Fill in predicted_verdict after scanning each URL.")
        return

    with RESULTS.open(newline="", encoding="utf-8") as file:
        results = list(csv.DictReader(file))

    tp = tn = fp = fn = 0
    skipped = 0

    for row in results:
        expected = row["expected_class"].strip().lower()
        predicted = row["predicted_verdict"].strip()

        if not predicted or predicted == "Inconclusive":
            skipped += 1
            continue

        actual_positive = expected == "positive"
        predicted_positive = predicted in POSITIVE_VERDICTS
        predicted_negative = predicted in NEGATIVE_VERDICTS

        if not predicted_positive and not predicted_negative:
            print(
                f"Unknown verdict for URL ID {row['id']}: "
                f"{predicted}"
            )
            skipped += 1
            continue

        if actual_positive and predicted_positive:
            tp += 1
        elif not actual_positive and predicted_negative:
            tn += 1
        elif not actual_positive and predicted_positive:
            fp += 1
        elif actual_positive and predicted_negative:
            fn += 1

    metrics = calculate_metrics(tp, tn, fp, fn)

    print("\n========== SAFEGUARD EVALUATION ==========")
    print(f"True Positives : {tp}")
    print(f"True Negatives : {tn}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")
    print(f"Skipped        : {skipped}")

    print("\n--------------- METRICS ------------------")
    print(f"Accuracy : {metrics['accuracy']:.2%}")
    print(f"Precision: {metrics['precision']:.2%}")
    print(f"Recall   : {metrics['recall']:.2%}")
    print(f"FPR      : {metrics['false_positive_rate']:.2%}")
    print(f"F1 Score : {metrics['f1_score']:.2%}")


if __name__ == "__main__":
    main()