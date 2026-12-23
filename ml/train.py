from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_score, StratifiedKFold
from sklearn.pipeline import FeatureUnion

BASE = Path(__file__).resolve().parent
ATTACKS = [l.strip() for l in (BASE / "data" / "attacks.txt").read_text().splitlines() if l.strip()]
BENIGN = [l.strip() for l in (BASE / "data" / "benign.txt").read_text().splitlines() if l.strip()]

texts = ATTACKS + BENIGN
labels = [1] * len(ATTACKS) + [0] * len(BENIGN)

vectorizer = FeatureUnion([
    ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1, max_features=2000)),
    ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1, max_features=5000)),
])

X = vectorizer.fit_transform(texts)
clf = LogisticRegression(max_iter=2000, class_weight="balanced")

cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
scores = cross_val_score(clf, X, labels, cv=cv, scoring="f1")
print(f"Cross-val F1: mean={scores.mean():.3f}  folds={[round(s, 3) for s in scores]}")

clf.fit(X, labels)

artifact = {
    "vectorizer": vectorizer,
    "classifier": clf,
    "n_attacks": len(ATTACKS),
    "n_benign": len(BENIGN),
    "cv_f1_mean": float(scores.mean()),
}
out = BASE / "model.joblib"
joblib.dump(artifact, out)
print(f"Wrote {out}  (attacks={len(ATTACKS)}  benign={len(BENIGN)})")
