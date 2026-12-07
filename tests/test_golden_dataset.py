import csv
from pathlib import Path

DATASET = Path(__file__).resolve().parents[1] / "data" / "golden_dataset.csv"

def test_golden_dataset_has_30_rows():
    with DATASET.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 30

def test_dataset_fields_and_unique_ids():
    with DATASET.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len({r["id"] for r in rows}) == len(rows)
    for row in rows:
        assert row["url"]
        assert row["expected_class"] in {"positive", "negative", "unknown"}
        assert row["category"]

def test_dataset_has_positive_negative_and_unknown_cases():
    with DATASET.open(newline="", encoding="utf-8") as f:
        labels = {r["expected_class"] for r in csv.DictReader(f)}
    assert labels == {"positive", "negative", "unknown"}
