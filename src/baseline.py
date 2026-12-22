import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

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

model = make_pipeline(
    StandardScaler(),
    LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42),
)
model.fit(train[features].to_numpy("float64"), train["is_attack"])

X_test = test[features].to_numpy("float64")
test["pred"] = model.predict(X_test)
proba = model.predict_proba(X_test)[:, 1]

print("\n=== Regression logistique : bloc test ===")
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
