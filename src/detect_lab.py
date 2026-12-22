from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

LAB = Path("data/lab")
HOSTS = ["h10a", "adm30"]
RUNS = ["r1", "r2", "r3"]
SCENARIOS = ["S2", "S3", "S4"]
FILL_MS = 1000.0       # sonde perdue = delai d'attente de 1 s
FEATURES = ["rtt", "http_ms"]
FAULT_END = 40         # la panne dure de 20 s a 40 s
GRACE = 3              # secondes ignorees apres la fin de la panne


def windows(df):
    df = df[df["host"].isin(HOSTS)].copy()
    if "elapsed_s" in df:
        df["t"] = np.floor(df["elapsed_s"]).astype(int)
    else:
        df["t"] = np.floor(df["timestamp"] - df["timestamp"].min()).astype(int)
    if "fault" not in df:
        df["fault"] = False
    df["ping_fail"] = (~df["ping_ok"]).astype(float)
    df["http_fail"] = (~df["http_ok"]).astype(float)
    df["rtt_ms"] = df["rtt_ms"].fillna(FILL_MS)
    df["http_ms"] = df["http_ms"].where(df["http_ok"], FILL_MS).fillna(FILL_MS)
    return (df.groupby(["host", "t"])
              .agg(rtt=("rtt_ms", "mean"), http_ms=("http_ms", "mean"),
                   ping_fail=("ping_fail", "mean"), http_fail=("http_fail", "mean"),
                   fault=("fault", "max"))
              .reset_index())


train = windows(pd.read_csv(LAB / "normal_telemetry.csv"))
parts = []
for s in SCENARIOS:
    for r in RUNS:
        w = windows(pd.read_csv(LAB / f"{s}_{r}_telemetry.csv"))
        w["scenario"], w["run"] = s, r
        parts.append(w)
test = pd.concat(parts, ignore_index=True)
test["fault"] = test["fault"].astype(bool)
grace = (~test["fault"]) & (test["t"] >= FAULT_END) & (test["t"] < FAULT_END + GRACE)
test = test[~grace].reset_index(drop=True)
y = test["fault"].to_numpy()
print(f"Entrainement : {len(train)} fenetres normales | Test : {len(test)} fenetres "
      f"({int(y.sum())} en panne, {int((~y).sum())} normales)")

q_rtt = train["rtt"].quantile(0.999)
q_http = train["http_ms"].quantile(0.999)
print(f"Seuils statiques calibres sur le normal : RTT > {q_rtt:.2f} ms ou HTTP > {q_http:.2f} ms")

iso = IsolationForest(n_estimators=200, random_state=42).fit(train[FEATURES])
scores_train = -iso.score_samples(train[FEATURES])
thr99 = np.quantile(scores_train, 0.99)
thr999 = np.quantile(scores_train, 0.999)

alerts = {
    "Seuils statiques (normal q99.9)": ((test["rtt"] > q_rtt) | (test["http_ms"] > q_http)).to_numpy(),
    "Regle disponibilite (echec)": ((test["ping_fail"] > 0) | (test["http_fail"] > 0)).to_numpy(),
    "Isolation Forest (q99)": (-iso.score_samples(test[FEATURES]) > thr99),
    "Isolation Forest (q99.9)": (-iso.score_samples(test[FEATURES]) > thr999),
}

print("\n=== Resultats globaux (9 executions, fenetres d'une seconde) ===")
rows = []
for name, a in alerts.items():
    tp, fp, fn = int((a & y).sum()), int((a & ~y).sum()), int((~a & y).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn)
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    rows.append({"methode": name, "precision": prec, "rappel": rec, "F1": f1,
                 "fausses_alertes": fp / int((~y).sum()), "nb_fa": fp})
print(pd.DataFrame(rows).round(4).to_string(index=False))

print("\n=== Rappel par scenario (moyenne +/- ecart-type sur 3 executions) ===")
for name, a in alerts.items():
    out = []
    for s in SCENARIOS:
        vals = []
        for r in RUNS:
            m = ((test["scenario"] == s) & (test["run"] == r) & y).to_numpy()
            vals.append(a[m].mean())
        out.append(f"{s}: {np.mean(vals):.3f} +/- {np.std(vals):.3f}")
    print(f"{name}: " + " | ".join(out))

print("\n=== Delai de detection (s apres le debut de la panne, par execution) ===")
for name, a in alerts.items():
    out = []
    for s in SCENARIOS:
        ds = []
        for r in RUNS:
            m = ((test["scenario"] == s) & (test["run"] == r)).to_numpy()
            t0 = test.loc[m & y, "t"].min()
            hit = test.loc[m & y & a, "t"]
            ds.append(str(int(hit.min() - t0)) if len(hit) else "ND")
        out.append(f"{s}: " + "/".join(ds))
    print(f"{name}: " + " | ".join(out))

