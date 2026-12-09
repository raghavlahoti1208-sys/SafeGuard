# SafeGuard Architecture

## Overview

SafeGuard uses a modular pipeline. The scanners analyze different URL characteristics, and the risk engine combines their results into a final assessment.

## Processing Pipeline

```mermaid
flowchart TD
    A[User Input URL] --> B[URL Parsing]
    B --> C[Lexical Analysis]
    B --> D[DNS and RDAP Analysis]
    B --> E[Brand Analysis]
    D --> F[TLS Analysis]
    F --> G[Certificate Transparency]
    C --> H[Risk Engine]
    D --> H
    E --> H
    F --> H
    G --> H
    H --> I[Risk Score and Classification]
    I --> J[Terminal Report]
```

## Components

- `scanners/url_parser.py`: URL parsing and normalization.
- `scanners/lexical_analyzer.py`: URL structure, keywords and encoding indicators.
- `scanners/domain_analyzer.py`: DNS, RDAP and domain registration information.
- `scanners/brand_detector.py`: Possible brand impersonation and confusable-character detection.
- `scanners/tls_analyzer.py`: TLS certificate inspection and Certificate Transparency lookup.
- `core/risk_engine.py`: Signal collection, scoring, coverage and classification.
- `config/risk_weights.json`: Configurable scoring weights and category limits.

## Risk Scoring

| Category | Maximum contribution |
|---|---:|
| Lexical | 20 |
| Domain | 20 |
| Brand | 30 |
| TLS | 15 |
| Transport | 15 |
| Total | 100 |

## Analysis Coverage

DNS, RDAP, TLS and Certificate Transparency checks depend on network availability. Incomplete analysis must not automatically be interpreted as evidence that a URL is safe.

## Output

The terminal report includes the normalized and defanged URL, risk score, classification, analysis coverage, category breakdown and detected indicators.

## Testing

Run the tests from the project root:

```bash
pytest -q
```

## Evaluation

The golden dataset is `data/golden_dataset.csv`. Run `python scripts/auto_evaluate.py` to generate `data/evaluation_results.csv`.
