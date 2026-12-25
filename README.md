# PhishLens

ML-assisted phishing and malicious URL triage engine combining character n-gram TF-IDF with domain entropy, punycode (`xn--`), IP-literal, and Levenshtein brand-typosquatting features. Built for static inspection with zero external HTTP fetches (SSRF-safe).

## Architecture

```mermaid
flowchart LR
    Input["Candidate URL Input"] --> Norm["Normalize & Parse<br/>(urllib.parse.urlsplit · 0 Network Calls)"]
    Norm --> Lex["17 Lexical, Entropy &<br/>Levenshtein Brand Features"]
    Norm --> Tfidf["Character n-gram TF-IDF<br/>(ngram 3..5)"]
    Lex --> Union["scikit-learn FeatureUnion<br/>+ LogisticRegression"]
    Tfidf --> Union
    Union --> Out["Risk Score (0..100) +<br/>Human-Readable Indicators"]
    Out --> Api["Hardened FastAPI UI<br/>(CSP · X-Frame-Options: DENY)"]
```

## Model Evaluation (`models/metrics.json`)

Evaluated on the included 158-URL baseline dataset (`118` training / `40` stratified test split):

| Candidate Pipeline | Accuracy | Precision | Recall | F1 | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **LogisticRegression (Selected)** | **1.00** | **1.00** | **1.00** | **1.00** | **1.00** |
| RandomForestClassifier | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |

> Baseline metrics reflect the curated 158-URL development corpus; production deployments should be re-evaluated against live feeds such as PhishTank, OpenPhish, and Tranco benign lists.

## Sample CLI Output

```bash
PYTHONPATH=src python -m phishlens scan "http://paypa1-secure-verify.tk/login.php"
```

```text
[MALICIOUS] Risk: 97/100 (ML=97.48%) -> http://paypa1-secure-verify.tk/login.php
  - Uses a high-abuse top-level domain.
  - Elevated hostname Shannon entropy (3.88 bits).
  - Multiple hyphens in hostname (2).
  - Contains 3 credential/account action keywords.
  - Does not enforce HTTPS transport.
```

## Threat Model & Security Controls

- **Zero-Fetch SSRF Prevention:** All URL parsing, entropy math, and edit-distance checks operate purely statically via `urllib.parse.urlsplit`—suspicious URLs never trigger DNS lookups or HTTP connections from the scanner host.
- **Input Bounds & XSS Protection:** FastAPI schemas reject malformed or oversized URLs (`> 2048` characters), enforce `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`, and render results via text-safe DOM nodes.

## Quick Start

```bash
pip install -r requirements.txt

# Train & evaluate models (writes models/phishlens_model.joblib and models/metrics.json)
PYTHONPATH=src python -m phishlens train

# Score a suspicious URL from CLI
PYTHONPATH=src python -m phishlens scan "http://paypa1-secure-verify.tk/login.php"

# Launch FastAPI + web UI on http://127.0.0.1:8000
PYTHONPATH=src python -m phishlens serve
```

## Testing

```bash
pytest -v
```

- Verified `3/3` test suites covering feature extraction, CLI scoring, and FastAPI endpoint validation.

## Author

Abhinav Kumar — B.Tech CSE (Cybersecurity), Quantum University  
[GitHub](https://github.com/hashtagger01) · [Portfolio](https://abhinav-cyber-portfolio.vercel.app/)
