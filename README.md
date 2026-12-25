# PhishLens

ML-assisted phishing and malicious URL triage engine combining character n-gram TF-IDF with domain entropy, punycode (`xn--`), IP-literal, and Levenshtein brand-typosquatting features. Built for static inspection with zero external HTTP fetches (SSRF-safe).

## Architecture

- **Feature Extraction (`src/phishlens/features.py`):** Extracts 17 URL features using `urllib.parse.urlsplit`, Shannon hostname entropy, and edit distance against targeted domains (`paypal`, `microsoft`, `google`, `amazon`, `apple`, `github`, etc.).
- **Model Training & Comparison (`src/phishlens/model.py`):** Evaluates `LogisticRegression` and `RandomForestClassifier` pipelines over `FeatureUnion([lexical + StandardScaler, char_wb TF-IDF])` on a curated 158-URL baseline dataset (`data/urls_dataset.csv`) using a stratified 75/25 split and exports the top model by ROC-AUC. *(Baseline benchmark metrics reflect the included 158-URL corpus and should be re-evaluated against live feeds like PhishTank/OpenPhish for production deployment.)*
- **FastAPI Server & Web UI (`src/phishlens/api.py`, `frontend/`):** Exposes `/health`, `/api/metrics`, `/api/scan`, and `/api/scan-batch` with strict HTTP security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`) plus a dark-mode triage interface.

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

## Author

Abhinav Kumar — B.Tech CSE (Cybersecurity), Quantum University  
[GitHub](https://github.com/hashtagger01) · [Portfolio](https://abhinav-cyber-portfolio.vercel.app/)
