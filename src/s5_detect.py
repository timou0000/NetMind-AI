"""NetMind AI - detection du pic de connexions (S5) par seuil calibre sur le trafic normal.

Seuil : centile 99,9 des requetes par seconde et par source, sur les 20 premieres secondes
(avant toute rafale). Fausses alertes : fenetres normales hors calibration.
Usage : python src/s5_detect.py
"""
from pathlib import Path

import numpy as np
import pandas as pd

LAB = Path("data/lab")
PHASE_S, GRACE = 20, 3
files = sorted(LAB.glob("S5_rate*_run*_flows.csv"))
if not files:
    raise SystemExit("Aucun fichier S5_rate*_flows.csv dans data/lab/")
df = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
df["attack"] = df["attack"].astype(str).str.lower().eq("true")

calib = df[df["phase"] == "normal"]
thr = calib["requests"].quantile(0.999)
print(f"{len(files)} executions | seuil : plus de {thr:.0f} requetes/s par source "
      f"(centile 99,9 de {len(calib)} fenetres normales)")
df["alert"] = df["requests"] > thr

eval_mask = (~df["attack"]) & (df["phase"] != "normal") & ~df["t"].between(2 * PHASE_S, 2 * PHASE_S + GRACE - 1)
fa, n_fa = int((df["alert"] & eval_mask).sum()), int(eval_mask.sum())
print(f"Fausses alertes (hors calibration) : {fa}/{n_fa} fenetres")

rows = []
for rate, g in df.groupby("rate"):
    att = g[g["attack"]]
    delays = []
    for _, gr in att.groupby("run"):
        hit = gr[gr["alert"]]["t"]
        delays.append(hit.min() - PHASE_S if len(hit) else np.nan)
    ok = []
    for run in sorted(g["run"].unique()):
        t = pd.read_csv(LAB / f"S5_rate{rate}_run{run}_telemetry.csv")
        f = t[(t["host"] == "h10a") & t["elapsed_s"].between(PHASE_S, 2 * PHASE_S - 0.01)]
        ok.append(f["http_ok"].astype(str).str.lower().eq("true").mean())
    rows.append({"debit_requis": rate, "debit_reel": att["requests"].mean(),
                 "executions": g["run"].nunique(), "rappel": att["alert"].mean(),
                 "delai_median_s": (np.nan if np.isnan(delays).all() else float(np.nanmedian(delays))),
                 "h10a_http_ok": float(np.mean(ok))})
table = pd.DataFrame(rows).sort_values("debit_requis", ascending=False)
print("\n=== Detection du pic de connexions par debit ===")
print(table.round(3).to_string(index=False))
table.to_csv(LAB / "s5_detection.csv", index=False)
