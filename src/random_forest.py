import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score

from splits import assign_split

DROP = ["Source IP", "Destination IP", "Source Port", "Timestamp", "Label",
        "source_file", "row_in_file", "is_attack", "split"]

df = pd.read_parquet("data/processed/cicids2017_clean.parquet")
df["split"] = assign_split(df)
features = [c for c in df.columns if c not in DROP]
print(f"{len(features)} variables utilisees")

train = df[df["split"] == "train"]
test = df[df["split"] == "test"].copy()
train = train.sample(n=min(400_000, len(train)), random_state=42)

model = RandomForestClassifier(
    n_estimators=100,
    min_samples_leaf=2,
    class_weight="balanced_subsample",
    n_jobs=-1,
    random_state=42,
)
model.fit(train[features].to_numpy("float32"), train["is_attack"])

X_test = test[features].to_numpy("float32")
test["pred"] = model.predict(X_test)
proba = model.predict_proba(X_test)[:, 1]

print("\n=== Random Forest : bloc test ===")
print(classification_report(test["is_attack"], test["pred"], target_names=["BENIGN", "ATTAQUE"], digits=4))
cm = confusion_matrix(test["is_attack"], test["pred"])
print("Matrice de confusion (lignes = reel, colonnes = predit) :")
print(cm)
print(f"ROC-AUC : {roc_auc_score(test['is_attack'], proba):.4f}")
print(f"Taux de fausses alertes : {cm[0, 1] / cm[0].sum():.4f}")

print("\nDetection par classe d'attaque (support = flux de test) :")
res = (test[test["is_attack"]]
       .groupby("Label", observed=True)["pred"]
       .agg(support="count", detection_rate="mean")
       .round(4))
print(res.to_string())

print("\n10 variables les plus importantes :")
imp = pd.Series(model.feature_importances_, index=features).sort_values(ascending=False)
print(imp.head(10).round(4).to_string())
