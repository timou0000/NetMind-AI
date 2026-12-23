"""NetMind AI - diagnostic de la cause : effet de la longueur de fenetre.

Compare des fenetres glissantes (passe uniquement) de 1, 3 et 5 s.
Les seuils sont regles sur toutes les executions sauf une, puis testes sur
l'execution restante (leave-one-run-out). Les alertes sont les memes pour
toutes les variantes : seul le diagnostic change.

Usage (racine du projet) : python src/diagnose_windows.py
"""
from itertools import product
from pathlib import Path

import numpy as np
import pandas as pd

LAB = Path("data/lab")
OUT = LAB / "diagnosis_windows_results.csv"
HOSTS = ["h10a", "adm30"]
SCENARIOS = {"S2": "congestion", "S3": "link_down", "S4": "service_down"}
WIDTHS = [1, 3, 5]
FILL_MS = 1000.0
FAULT_END, GRACE = 40, 3
CURRENT = (0.8, 0.2, 0.8)  # link_pf_min, service_pf_max, service_hf_min
GRID = list(product([0.5, 0.6, 0.7, 0.8, 0.9, 1.0],
                    [0.1, 0.2, 0.3, 0.4],
                    [0.5, 0.6, 0.7, 0.8, 0.9, 1.0]))


def load(path):
    df = pd.read_csv(path)
    df = df[df["host"].isin(HOSTS)].copy()
    df["t"] = np.floor(df.get("elapsed_s", df["timestamp"] - df["timestamp"].min())).astype(int)
    for col in ("ping_ok", "http_ok"):
        df[col] = df[col].astype(str).str.lower().eq("true")
    df["ping_fail"] = (~df["ping_ok"]).astype(float)
    df["http_fail"] = (~df["http_ok"]).astype(float)
    df["rtt"] = df["rtt_ms"].fillna(FILL_MS)
    df["http"] = df["http_ms"].where(df["http_ok"], FILL_MS).fillna(FILL_MS)
    if "fault" in df:
        df["fault"] = df["fault"].astype(str).str.lower().eq("true")
    else:
        df["fault"] = False
    return df


def one_second(df):
    return df.groupby(["host", "t"], as_index=False).agg(
        rtt=("rtt", "mean"), http=("http", "mean"), fault=("fault", "max"))


def trailing(df, base, width):
    """Taux d'echec sur les `width` dernieres secondes, pour chaque fenetre."""
    probes = {h: g for h, g in df.groupby("host")}
    pf, hf = [], []
    for row in base.itertuples():
        g = probes[row.host]
        sel = g[(g["t"] > row.t - width) & (g["t"] <= row.t)]
        pf.append(sel["ping_fail"].mean())
        hf.append(sel["http_fail"].mean())
    return np.array(pf), np.array(hf)


def diagnose(pf, hf, thresholds):
    link_min, service_pf_max, service_hf_min = thresholds
    return np.select(
        [pf >= link_min, (pf < service_pf_max) & (hf >= service_hf_min)],
        ["link_down", "service_down"], default="congestion")


def balanced_accuracy(truth, pred):
    """Moyenne des taux de cause correcte : chaque scenario pese pareil."""
    return float(np.mean([(pred[truth == c] == c).mean()
                          for c in np.unique(truth)]))


def tune(data, width):
    truth = data["truth"].to_numpy()
    pf, hf = data[f"pf{width}"].to_numpy(), data[f"hf{width}"].to_numpy()

    def key(th):
        distance = sum(abs(a - b) for a, b in zip(th, CURRENT))
        return (balanced_accuracy(truth, diagnose(pf, hf, th)), -distance)

    return max(GRID, key=key)


def build_dataset():
    normal = one_second(load(LAB / "normal_telemetry.csv"))
    q_rtt, q_http = normal["rtt"].quantile(0.999), normal["http"].quantile(0.999)
    parts = []
    for scenario, cause in SCENARIOS.items():
        for path in sorted(LAB.glob(f"{scenario}_r*_telemetry.csv")):
            df = load(path)
            base = one_second(df)
            for width in WIDTHS:
                base[f"pf{width}"], base[f"hf{width}"] = trailing(df, base, width)
            grace = (~base["fault"]) & base["t"].between(
                FAULT_END, FAULT_END + GRACE - 1)
            base = base[~grace].copy()
            base["alert"] = (base["rtt"] > q_rtt) | (base["http"] > q_http)
            base["scenario"], base["truth"] = scenario, cause
            base["run"] = path.stem.split("_")[1]
            base["onset"] = df.loc[df["fault"], "elapsed_s"].min()
            parts.append(base)
    if not parts:
        raise SystemExit("Aucun fichier S*_r*_telemetry.csv dans data/lab/")
    return pd.concat(parts, ignore_index=True)


def median_delay(d):
    """Delai median entre le debut de panne et le 1er diagnostic correct."""
    ok = d[d["pred"] == d["truth"]]
    first = ok.groupby(["scenario", "run", "host"]).agg(
        t=("t", "min"), onset=("onset", "first"))
    delay = (first["t"] + 1 - first["onset"]).clip(lower=0)
    total = d.groupby(["scenario", "run", "host"]).ngroups
    return float(delay.median()), total - len(first)


def main():
    data = build_dataset()
    faults = data[data["fault"] & data["alert"]].copy()
    runs = sorted(faults["run"].unique())
    if len(runs) < 2:
        raise SystemExit("Il faut au moins 2 executions par scenario.")
    print(f"Executions : {', '.join(runs)} | fenetres en panne alertees : "
          f"{len(faults)}")

    variants = [("Reference actuelle (1 s, seuils fixes)", 1, False)]
    variants += [(f"Fenetre {w} s, seuils regles", w, True) for w in WIDTHS]

    rows = []
    for name, width, tuned in variants:
        folds, chosen = [], []
        for run in runs:
            train = faults[faults["run"] != run]
            test = faults[faults["run"] == run].copy()
            th = tune(train, width) if tuned else CURRENT
            chosen.append(th)
            test["pred"] = diagnose(test[f"pf{width}"].to_numpy(),
                                    test[f"hf{width}"].to_numpy(), th)
            folds.append(test)
        res = pd.concat(folds)
        ok = res["pred"] == res["truth"]
        per_scenario = ok.groupby(res["scenario"]).mean()
        per_run = ok.groupby(res["run"]).mean()
        delay, missed = median_delay(res)
        row = {"variante": name, "global": ok.mean(),
               "equilibre": balanced_accuracy(res["truth"].to_numpy(),
                                              res["pred"].to_numpy()),
               "ecart_type_runs": per_run.std()}
        row.update({s: per_scenario.get(s, np.nan) for s in SCENARIOS})
        row.update({"delai_median_s": delay, "jamais_diagnostiques": missed})
        rows.append(row)

        print(f"\n=== {name} ===")
        print(f"Cause correcte : {ok.mean():.3f} ({int(ok.sum())}/{len(ok)})")
        print(pd.crosstab(res["truth"], res["pred"]).to_string())
        if tuned:
            for run, th in zip(runs, chosen):
                print(f"  test {run} : lien pf>={th[0]} | "
                      f"service pf<{th[1]} et hf>={th[2]}")

    table = pd.DataFrame(rows)
    print("\n=== Comparaison ===")
    print(table.round(3).to_string(index=False))
    table.to_csv(OUT, index=False)
    print(f"\nResultats enregistres dans {OUT}")


if __name__ == "__main__":
    main()

