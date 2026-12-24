"""NetMind AI - detection du pic de connexions (S5) sur trafic normal variable.

Seuils regles uniquement sur les executions de calibration (centile 99,9). Deux detecteurs :
comptage par seconde, et moyenne glissante sur 5 s. Fausses alertes mesurees hors calibration.
Usage : python src/s5v_detect.py
"""
from pathlib import Path

import numpy as np
import pandas as pd

LAB = Path("data/lab")
PHASE_S, W, GRACE = 20, 5, 3
KEYS = ["mode", "rate", "run", "source"]


def load(pattern):
    files = sorted(LAB.glob(pattern))
    if not files:
        raise SystemExit(f"Aucun fichier {pattern} dans data/lab/")
    df = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
    df["attack"] = df["attack"].astype(str).str.lower().eq("true")
    df = df.sort_values(KEYS + ["t"]).reset_index(drop=True)
    df["mean5"] = df.groupby(KEYS)["requests"].transform(lambda s: s.rolling(W, min_periods=1).mean())
    return df, len(files)


calib, n_calib = load("S5V_calib_*_flows.csv")
att, n_att = load("S5V_attack_*_flows.csv")
calib = calib[calib["t"] >= W - 1]
thr1, thr5 = calib["requests"].quantile(0.999), calib["mean5"].quantile(0.999)
print(f"Calibration : {n_calib} executions, {len(calib)} fenetres normales")
print(f"  requetes/s : moyenne {calib['requests'].mean():.2f}, max {calib['requests'].max()}")
print(f"Seuils : 1 s > {thr1:.1f} | moyenne 5 s > {thr5:.2f}")

att["a1"] = att["requests"] > thr1
att["a5"] = att["mean5"] > thr5

fa_mask = (~att["attack"]) & ~att["t"].between(2 * PHASE_S, 2 * PHASE_S + W + GRACE - 1)
n_fa = int(fa_mask.sum())
print(f"\nFausses alertes (hors calibration, {n_fa} fenetres) : "
      f"1 s = {int((att['a1'] & fa_mask).sum())} | 5 s = {int((att['a5'] & fa_mask).sum())}")

rows = []
for rate, g in att.groupby("rate"):
    a = g[g["attack"]]
    d1, d5 = [], []
    for _, gr in a.groupby("run"):
        for col, d in (("a1", d1), ("a5", d5)):
            hit = gr[gr[col]]["t"]
            d.append(hit.min() - PHASE_S if len(hit) else np.nan)
    rows.append({"debit": rate, "reel": a["requests"].mean(), "runs": a["run"].nunique(),
                 "rappel_1s": a["a1"].mean(), "rappel_5s": a["a5"].mean(),
                 "delai_1s": np.nan if np.isnan(d1).all() else float(np.nanmedian(d1)),
                 "delai_5s": np.nan if np.isnan(d5).all() else float(np.nanmedian(d5)),
                 "runs_detectes_1s": int(np.sum(~np.isnan(d1))), "runs_detectes_5s": int(np.sum(~np.isnan(d5)))})
table = pd.DataFrame(rows).sort_values("debit", ascending=False)
print("\n=== Detection d'un pic de connexions sur trafic normal variable ===")
print(table.round(3).to_string(index=False))
table.to_csv(LAB / "s5v_detection.csv", index=False)
