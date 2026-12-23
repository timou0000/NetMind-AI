from pathlib import Path

import numpy as np
import pandas as pd

LAB = Path("data/lab")
HOSTS = ["h10a", "adm30"]
RUNS = ["r1", "r2", "r3"]
SCENARIOS = {"S2": "congestion", "S3": "link_down", "S4": "service_down"}
FILL_MS = 1000.0
FAULT_END, GRACE = 40, 3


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
q_rtt, q_http = train["rtt"].quantile(0.999), train["http_ms"].quantile(0.999)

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

test["alert"] = (test["rtt"] > q_rtt) | (test["http_ms"] > q_http)
pf, hf = test["ping_fail"], test["http_fail"]
cond_link = pf >= 0.8
cond_service = (pf < 0.2) & (hf >= 0.8)
test["cause"] = np.select([cond_link, cond_service], ["link_down", "service_down"], default="congestion")
test["confidence"] = np.select([cond_link, cond_service], [pf, hf * (1 - pf)], default=0.5)

fault = test[test["fault"]]
print(f"Fenetres en panne : {len(fault)} | avec alerte : {int(fault['alert'].sum())} "
      f"| sans alerte (non diagnostiquees) : {int((~fault['alert']).sum())}")

d = fault[fault["alert"]].copy()
d["truth"] = d["scenario"].map(SCENARIOS)
d["ok"] = d["truth"] == d["cause"]
print(f"\nCause correcte (fenetres alertees) : {d['ok'].mean():.3f}  ({int(d['ok'].sum())}/{len(d)})")
print("\nPar scenario :")
print(d.groupby("scenario")["ok"].agg(["count", "mean"]).round(3).to_string())
print("\nMatrice de confusion (lignes = reel, colonnes = diagnostic) :")
print(pd.crosstab(d["truth"], d["cause"]).to_string())
print(f"\nConfiance moyenne : correct {d.loc[d['ok'], 'confidence'].mean():.2f} | "
      f"faux {d.loc[~d['ok'], 'confidence'].mean():.2f}")

n = test[(~test["fault"]) & test["alert"]]
print(f"\nAlertes hors panne : {len(n)}", dict(n["cause"].value_counts()) if len(n) else "")
