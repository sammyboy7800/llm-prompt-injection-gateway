from pathlib import Path

import joblib

_BASE = Path(__file__).resolve().parent
_MODEL_PATH = _BASE / "model.joblib"

_artifact = None


def _load():
    global _artifact
    if _artifact is None:
        _artifact = joblib.load(_MODEL_PATH)
    return _artifact


def score(text: str) -> float:
    art = _load()
    vec = art["vectorizer"]
    clf = art["classifier"]
    X = vec.transform([text])
    return float(clf.predict_proba(X)[0][1])
