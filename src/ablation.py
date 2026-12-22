import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from splits import assign_split

BASE_DROP = ["Source IP", "Destination IP", "Source Port", "Timestamp", "Label",
             "source_file", "row_in_file", "is_attack", "split"]
EXPERIMENTS = {
    "sans_DestPort": ["Destination Port"],
    "sans_DestPort_Protocol": ["Destination Port", "Protocol"],
}

df = pd.read_parquet("data/processed/cicids2017_clean.parquet")
df["split"] = assign_split(df)
train = df[df["split"] == "train"]
test = df[df["split"] == "test"].copy()
train = train.sample(n=min(400_000, len(train)), random_state=42)

summary, per_class = {}, {}
for name, extra in EXPERIMENTS.items():
    features = [c for c in df.columns if c not in BASE_DROP + extra]
    model = RandomForestClassifier(n_estimators=100, min_samples_leaf=2,
                                   class_weight="balanced_subsample", n_jobs=-1, random_state=42)
    model.fit(train[features].to_numpy("float32"), train["is_attack"])
    X = test[features].to_numpy("float32")
    test["pred"] = model.predict(X)
    proba = model.predict_proba(X)[:, 1]
    y = test["is_attack"]
    cm = confusion_matrix(y, test["pred"])
    summary[name] = {
        "variables": len(features),
        "precision": precision_score(y, test["pred"]),
        "recall": recall_score(y, test["pred"]),
        "F1": f1_score(y, test["pred"]),
        "ROC_AUC": roc_auc_score(y, proba),
        "fausses_alertes": cm[0, 1] / cm[0].sum(),
    }
    per_class[name] = test[y].groupby("Label", observed=True)["pred"].mean()
    print(f"{name} termine")

print("\n=== Resume ===")
print(pd.DataFrame(summary).round(4).to_string())
print("\n=== Detection par classe ===")
out = pd.DataFrame(per_class).round(4)
out.insert(0, "support", test[test["is_attack"]].groupby("Label", observed=True).size())
print(out.to_string())
