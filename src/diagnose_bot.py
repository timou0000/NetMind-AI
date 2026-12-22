import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from splits import assign_split

DROP = ["Source IP", "Destination IP", "Source Port", "Timestamp", "Label",
        "source_file", "row_in_file", "is_attack", "split"]

df = pd.read_parquet("data/processed/cicids2017_clean.parquet")
df["split"] = assign_split(df)
features = [c for c in df.columns if c not in DROP]

train_full = df[df["split"] == "train"]
test = df[df["split"] == "test"].copy()
train = train_full.sample(n=min(400_000, len(train_full)), random_state=42)

print("Flux Bot par bloc :")
print(df[df["Label"] == "Bot"].groupby("split").size().to_string())
print("Flux Bot dans l'echantillon d'entrainement :", int((train["Label"] == "Bot").sum()))

model = RandomForestClassifier(n_estimators=100, min_samples_leaf=2,
                               class_weight="balanced_subsample", n_jobs=-1, random_state=42)
model.fit(train[features].to_numpy("float32"), train["is_attack"])
test["proba"] = model.predict_proba(test[features].to_numpy("float32"))[:, 1]

bot = test[test["Label"] == "Bot"]
benign = test[test["Label"] == "BENIGN"]
attacks = test[test["is_attack"]]

print("\nProbabilite d'attaque donnee aux flux Bot du test :")
print(bot["proba"].describe().round(4).to_string())

print("\nSeuil | detection Bot | detection toutes attaques | fausses alertes")
for t in [0.5, 0.3, 0.1, 0.05]:
    print(f"{t:>5} | {(bot['proba'] >= t).mean():.4f} | {(attacks['proba'] >= t).mean():.4f} | {(benign['proba'] >= t).mean():.4f}")
