from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phishlens.api import app
from phishlens.features import extract_url_features, levenshtein_distance, shannon_entropy
from phishlens.model import score_url, train_and_evaluate


def test_lexical_security_features() -> None:
    assert levenshtein_distance("paypa1", "paypal") == 1
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("x8f9k2m7q1p4z9v2") > 3.5

    ip_feats = extract_url_features("http://192.168.100.24/paypal/login.php")
    assert ip_feats.has_ip_literal == 1
    assert ip_feats.is_https == 0

    puny_feats = extract_url_features("http://xn--pple-43d.com/icloud/verify")
    assert puny_feats.has_punycode == 1

    typo_feats = extract_url_features("http://paypa1.com/login")
    assert typo_feats.matched_brand == "paypal"
    assert typo_feats.min_brand_distance == 1

    benign_feats = extract_url_features("https://www.paypal.com/in/home")
    assert benign_feats.matched_brand is None
    assert benign_feats.is_https == 1


def test_model_training_metrics_and_inference(tmp_path: Path) -> None:
    model_path = tmp_path / "model.joblib"
    metrics_path = tmp_path / "metrics.json"
    summary = train_and_evaluate(model_path=model_path, metrics_path=metrics_path)

    selected = summary["models"][summary["selected_model"]]
    assert selected["roc_auc"] >= 0.90
    assert selected["f1"] >= 0.85

    phish = score_url("http://paypa1-secure-verify-account.tk/login.php")
    assert phish["verdict"] == "MALICIOUS"
    assert phish["risk_score"] >= 70

    benign = score_url("https://docs.python.org/3/library/urllib.parse.html")
    assert benign["verdict"] == "BENIGN"


def test_fastapi_endpoints_and_security_headers() -> None:
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in health.headers["content-security-policy"]

    scan = client.post("/api/scan", json={"url": "http://192.168.100.24/paypal/login"})
    assert scan.status_code == 200
    body = scan.json()
    assert body["verdict"] == "MALICIOUS"
    assert body["features"]["has_ip_literal"] == 1

    batch = client.post(
        "/api/scan-batch",
        json={
            "urls": [
                "https://github.com/hashtagger01/arxos",
                "http://xn--pple-43d.com/icloud/verify",
            ]
        },
    )
    assert batch.status_code == 200
    assert batch.json()["total"] == 2
