# SafeGuard

A Python-based terminal URL analysis tool that evaluates suspicious URLs using multiple security indicators.

## Terminal Demo

![SafeGuard terminal demonstration](docs/images/terminal-demo.png)

## Features

- URL parsing and normalization
- Lexical URL analysis
- DNS and RDAP domain intelligence
- Domain age analysis
- Brand impersonation detection
- Typosquatting and homoglyph detection
- TLS/SSL certificate inspection
- Certificate Transparency lookup
- Configurable risk scoring
- Analysis coverage reporting
- Automated testing and dataset evaluation

## Risk Classifications

SafeGuard uses five classifications:

| Classification | Meaning |
|---|---|
| No Strong Warning Signs | No significant configured warning indicators detected |
| Low Risk | Limited warning indicators detected |
| Suspicious | Multiple concerning indicators detected |
| High Risk | Strong warning indicators detected |
| Inconclusive | Insufficient information for a reliable assessment |

A low-risk result does not guarantee that a website is safe.

## Technology Stack

- Python
- dnspython
- tldextract
- RapidFuzz
- Requests
- Cryptography
- Certifi
- Pytest

## Project Structure

- `scanners/` - URL, lexical, domain, brand and TLS analysis
- `core/` - Risk scoring engine
- `analysis/` - Analysis and scoring utilities
- `config/` - Risk scoring configuration
- `data/` - Brand database, keywords and evaluation datasets
- `database/` - Additional database resources
- `docs/` - Architecture documentation
- `scripts/` - Evaluation scripts
- `tests/` - Automated tests
- `benchmarks/` - Evaluation documentation
- `main.py` - Main application

## Installation

Clone the repository:

    git clone https://github.com/raghavlahoti1208-sys/SafeGuard.git
    cd SafeGuard

Create a virtual environment:

    python3 -m venv .venv

Activate it:

    source .venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

## Usage

Run the application:

    python main.py

Enter a URL when prompted.

SafeGuard displays the analysis results and final risk assessment in the terminal.

## Testing

Run the complete test suite:

    python -m pytest -q

## Dataset Evaluation

The manually curated evaluation dataset is located at:

`data/golden_dataset.csv`

Run the evaluation:

    python scripts/auto_evaluate.py

Results are saved to:

`data/evaluation_results.csv`

## Recorded Evaluation

The recorded evaluation contained 30 URLs:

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

These metrics apply only to the 27 evaluable examples in this small, manually curated dataset. They do not represent guaranteed real-world accuracy.

## Limitations

- DNS and RDAP information may be unavailable.
- Network failures can reduce analysis coverage.
- TLS and Certificate Transparency checks depend on external services.
- Brand detection depends on the configured database.
- New phishing techniques may not be detected.
- The evaluation dataset is small and manually curated.
- A low-risk classification is not a guarantee of website safety.

## Disclaimer

SafeGuard is an educational cybersecurity project. Its results are heuristic assessments and should not be treated as a guarantee that a website is safe or malicious.
