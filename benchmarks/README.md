# SafeGuard Evaluation

## Dataset

The manually curated dataset is located at `data/golden_dataset.csv`.

Evaluation results are stored in `data/evaluation_results.csv`.

## Running Evaluation

```bash
python scripts/auto_evaluate.py
```

## Recorded Results

| Metric | Result |
|---|---:|
| Total examples | 30 |
| Evaluable examples | 27 |
| Skipped / inconclusive | 3 |
| True positives | 12 |
| True negatives | 15 |
| False positives | 0 |
| False negatives | 0 |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1 score | 100% |
| False positive rate | 0% |

These metrics apply only to the 27 evaluable examples in this small, manually curated dataset. They do not establish real-world accuracy.

## Limitations

- Small dataset size.
- Manually selected examples.
- Limited representation of real phishing campaigns.
- Network-dependent DNS, RDAP, TLS and Certificate Transparency checks.
- Domain registration and certificate information can change.
- Results depend on the scoring configuration and brand database.

## Reproducibility

Run `python scripts/auto_evaluate.py` to regenerate the evaluation results. Results may differ because external network information can change.
