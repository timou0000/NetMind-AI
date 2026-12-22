from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score, precision_score, recall_score

LAB = Path("data/lab")
FEATURES = ["rtt", "ping_fail", "http_fail"]
RTT_FILL = 1000.0  # ping perdu sur toute la fenetre = delai de 1000 ms


def windows(df):
    df = df.copy()
    if "elapsed_s" in df:
        df["t"] = np.floor(df["elapsed_s"]).astype(int)
    else:
        df["t"] = np.floor(df["timestamp"] - df["timestamp"].min()).astype(int)
    if "fault" not in df:
        df["fault"] = False
    df["ping_fail"] = (~df["ping_ok"]).astype(float)
    df["http_fail"] = (~df["http_ok"]).astype(float)
    g = (df.groupby(["host", "t"])
           .agg(rtt=("rtt_ms", "mean"), ping_fail=("ping_fail", "mean"),
                http_fail=("http_fail", "mean"), fault=("fault", "max"))
           .reset_index())
    g["rtt"] = g["rtt"].fillna(RTT_FILL)
    return g


train = windows(pd.read_csv(LAB / "normal_telemetry.csv"))
tests = []
for s in ["S2", "S3", "S4"]:
    w = windows(pd.read_csv(LAB / f"{s}_telemetry.csv"))
    w["scenario"] = s
    tests.append(w)
test = pd.concat(tests, ignore_index=True)
y = test["fault"].astype(bool)
print(f"Entrainement : {len(train)} fenetres normales | Test : {len(test)} fenetres")

alerts = {}
alerts["Seuils fixes"] = ((test["rtt"] > 5) | (test["ping_fail"] > 0) | (test["http_fail"] > 0)).to_numpy()

model = IsolationForest(n_estimators=200, random_state=42).fit(train[FEATURES])
thr = np.quantile(-model.score_samples(train[FEATURES]), 0.99)
alerts["Isolation Forest"] = (-model.score_samples(test[FEATURES]) > thr)

print("\n=== Resultats globaux (fenetres d'une seconde) ===")
rows = []
for name, a in alerts.items():
    fp = int((a & ~y).sum())
    rows.append({"methode": name,
                 "precision": precision_score(y, a, zero_division=0),
                 "rappel": recall_score(y, a, zero_division=0),
                 "F1": f1_score(y, a, zero_division=0),
                 "fausses_alertes": fp / int((~y).sum()),
                 "nb_fausses_alertes": fp})
print(pd.DataFrame(rows).round(4).to_string(index=False))

print("\n=== Delai de detection (secondes apres le debut de la panne) ===")
for name, a in alerts.items():
    parts = []
    for s in ["S2", "S3", "S4"]:
        m = (test["scenario"] == s).to_numpy()
        t0 = test.loc[m & y.to_numpy(), "t"].min()
        hit = test.loc[m & y.to_numpy() & a, "t"]
        parts.append(f"{s}: {int(hit.min() - t0)} s" if len(hit) else f"{s}: non detecte")
    print(f"{name}: " + " | ".join(parts))

print("\n=== Rappel par scenario ===")
for name, a in alerts.items():
    out = []
    for s in ["S2", "S3", "S4"]:
        m = ((test["scenario"] == s) & y).to_numpy()
        out.append(f"{s}: {a[m].mean():.3f}")
    print(f"{name}: " + " | ".join(out))
