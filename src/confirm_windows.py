"""NetMind AI - confirmation sur les executions r4 a r10, seuils figes.

Aucun reglage ici : les seuils viennent des executions r1 a r3.
Usage (racine du projet) : python src/confirm_windows.py
"""
import pandas as pd

from diagnose_windows import (LAB, SCENARIOS, balanced_accuracy,
                              build_dataset, diagnose, median_delay)

NEW_RUNS = [f"r{i}" for i in range(4, 11)]
FROZEN = {1: (0.8, 0.2, 0.8), 3: (0.8, 0.2, 0.6)}
OUT = LAB / "diagnosis_confirmation.csv"


def main():
    missing = [f"{s}_{r}" for s in SCENARIOS for r in NEW_RUNS
               if not (LAB / f"{s}_{r}_telemetry.csv").exists()]
    if missing:
        raise SystemExit("Executions manquantes : " + ", ".join(missing))

    data = build_dataset()
    faults = data[data["fault"] & data["alert"] & data["run"].isin(NEW_RUNS)]
    print(f"Fenetres en panne alertees (r4-r10) : {len(faults)}")

    per_run, rows = {}, []
    for width, thresholds in FROZEN.items():
        res = faults.copy()
        res["pred"] = diagnose(res[f"pf{width}"].to_numpy(),
                               res[f"hf{width}"].to_numpy(), thresholds)
        res["ok"] = res["pred"] == res["truth"]
        by_run = res.groupby(["run", "scenario"])["ok"].mean().unstack()
        per_run[width] = res.groupby("run")["ok"].mean()
        delay, missed = median_delay(res)
        row = {"fenetre_s": width, "global": res["ok"].mean(),
               "equilibre": balanced_accuracy(res["truth"].to_numpy(),
                                              res["pred"].to_numpy())}
        for s in SCENARIOS:
            row[f"{s}_moy"] = by_run[s].mean()
            row[f"{s}_ecart"] = by_run[s].std()
        row.update({"delai_median_s": delay, "jamais_diagnostiques": missed})
        rows.append(row)
        print(f"\n=== Fenetre {width} s ===")
        print(pd.crosstab(res["truth"], res["pred"]).to_string())

    table = pd.DataFrame(rows).set_index("fenetre_s")
    print("\n=== Confirmation (moyenne et ecart-type sur 7 executions) ===")
    print(table.T.round(3).to_string())
    diff = per_run[3] - per_run[1]
    print(f"\n3 s moins 1 s, par execution : moyenne {diff.mean():+.3f}, "
          f"ecart-type {diff.std():.3f}")
    print(f"3 s meilleure : {(diff > 0).sum()} | egale : {(diff == 0).sum()} "
          f"| moins bonne : {(diff < 0).sum()}")
    table.to_csv(OUT)


if __name__ == "__main__":
    main()
