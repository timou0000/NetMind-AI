import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from splits import assign_split

DROP = ["Source IP", "Destination IP", "Source Port", "Timestamp", "Label",
        "source_file", "row_in_file", "is_attack", "split"]
CAP = 50_000

df = pd.read_parquet("data/processed/cicids2017_clean.parquet")
df["split"] = assign_split(df)
features = [c for c in df.columns if c not in DROP]

train_full = df[df["split"] == "train"]
parts = [g.sample(n=min(len(g), CAP), random_state=42)
         for _, g in train_full.groupby("Label", observed=True)]
train = pd.concat(parts)
print(f"Entrainement : {len(train)} flux (plafond {CAP} par classe)")
print(train["Label"].value_counts().to_string())

model = RandomForestClassifier(n_estimators=100, min_samples_leaf=2,
                               class_weight="balanced_subsample", n_jobs=-1, random_state=42)
model.fit(train[features].to_numpy("float32"), train["is_attack"])


def evaluate(name, d):
    X = d[features].to_numpy("float32")
    pred = model.predict(X)
    proba = model.predict_proba(X)[:, 1]
    y = d["is_attack"]
    cm = confusion_matrix(y, pred)
    print(f"\n=== {name} ===")
    print(f"precision={precision_score(y, pred):.4f}  recall={recall_score(y, pred):.4f}  "
          f"F1={f1_score(y, pred):.4f}  ROC-AUC={roc_auc_score(y, proba):.4f}  "
          f"fausses alertes={cm[0, 1] / cm[0].sum():.4f} ({cm[0, 1]})")
    d = d.assign(pred=pred)
    return d[y].groupby("Label", observed=True)["pred"].agg(["count", "mean"])


val_res = evaluate("Validation", df[df["split"] == "val"])
test_res = evaluate("Test", df[df["split"] == "test"])

out = pd.DataFrame({
    "support_val": val_res["count"], "detect_val": val_res["mean"].round(4),
    "support_test": test_res["count"], "detect_test": test_res["mean"].round(4),
})
print("\nDetection par classe d'attaque :")
print(out.to_string())
