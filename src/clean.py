from pathlib import Path

import numpy as np
import pandas as pd

RAW = Path("data/raw")
OUT = Path("data/processed")
OUT.mkdir(parents=True, exist_ok=True)

ID_COLS = ["Flow ID", "Source IP", "Destination IP", "Timestamp", "Label"]
INT_COLS = ["Source Port", "Destination Port", "Protocol"]

parts = []
n_read = n_empty = n_bad = 0

for f in sorted(RAW.glob("*.csv")):
    df = pd.read_csv(f, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()
    n_read += len(df)

    # 1. lignes entièrement vides (sans étiquette)
    before = len(df)
    df = df.dropna(subset=["Label"])
    n_empty += before - len(df)

    # 2. colonne dupliquée
    if "Fwd Header Length.1" in df.columns:
        df = df.drop(columns=["Fwd Header Length.1"])

    # 3. étiquettes normalisées
    df["Label"] = (
        df["Label"].astype(str)
        .str.replace(r"[^\x20-\x7e]", "-", regex=True)
        .str.replace(r"\s+", " ", regex=True)
        .str.strip()
    )

    # 4. inf et valeurs manquantes
    num_cols = [c for c in df.columns if c not in ID_COLS]
    df[num_cols] = df[num_cols].apply(pd.to_numeric, errors="coerce")
    df[num_cols] = df[num_cols].replace([np.inf, -np.inf], np.nan)
    before = len(df)
    df = df.dropna(subset=num_cols)
    n_bad += before - len(df)

    # 5. horodatage, origine et types compacts
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], format="mixed", dayfirst=True, errors="coerce")
    df["source_file"] = f.name
    df["row_in_file"] = df.index.astype("int32")
    float_cols = [c for c in num_cols if c not in INT_COLS]
    df[float_cols] = df[float_cols].astype("float32")
    df[INT_COLS] = df[INT_COLS].astype("int32")
    df = df.drop(columns=["Flow ID"])

    parts.append(df)
    print(f"{f.name}: {len(df)} lignes gardées")

data = pd.concat(parts, ignore_index=True)
del parts
for c in ["Source IP", "Destination IP", "Label", "source_file"]:
    data[c] = data[c].astype("category")
data["is_attack"] = data["Label"] != "BENIGN"

print(f"\nLignes lues              : {n_read}")
print(f"Lignes vides supprimées  : {n_empty}")
print(f"Lignes inf/nan supprimées: {n_bad}")
print(f"Lignes finales           : {len(data)}")
print(f"Horodatages illisibles   : {int(data['Timestamp'].isna().sum())}")
print("\nClasses :")
print(data["Label"].value_counts().to_string())

path = OUT / "cicids2017_clean.parquet"
data.to_parquet(path, index=False)
print(f"\nFichier écrit : {path} ({path.stat().st_size / 1e6:.0f} Mo)")

