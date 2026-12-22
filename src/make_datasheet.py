from pathlib import Path

import pandas as pd

df = pd.read_parquet("data/processed/cicids2017_clean.parquet", columns=["Label", "Timestamp"])
n_final = len(df)
counts = df["Label"].astype(str).value_counts()
ts = df["Timestamp"].dropna()

RAW_LINES, EMPTY = 3_119_345, 288_602
LABELLED = RAW_LINES - EMPTY

lines = [
    "# Datasheet : CIC-IDS2017",
    "",
    "| Champ | Valeur |",
    "|---|---|",
    "| Rôle dans NetMind AI | Jeu principal (classification d'intrusions) |",
    "| Origine | Canadian Institute for Cybersecurity, Université du Nouveau-Brunswick |",
    "| Page officielle | https://www.unb.ca/cic/datasets/ids-2017.html |",
    "| Version utilisée | GeneratedLabelledFlows.zip (8 CSV, 85 colonnes, avec identifiants et horodatage) |",
    "| Date de téléchargement | 21/12/2026 |",
    "| Licence / conditions | À COMPLÉTER depuis la page officielle |",
    "| Citation | À COPIER depuis la page officielle (Sharafaldin, Lashkari, Ghorbani, ICISSP 2018) |",
    "",
    "## Contenu",
    f"- Lignes brutes lues : {RAW_LINES:,}, dont {EMPTY:,} lignes entièrement vides (fichier du jeudi matin) : {LABELLED:,} flux étiquetés.",
    f"- Après nettoyage : {n_final:,} flux ({LABELLED - n_final:,} supprimés pour valeurs infinies ou manquantes).",
    f"- Période couverte : du {ts.min()} au {ts.max()}.",
    "",
    "## Répartition des classes après nettoyage",
    "",
    "| Classe | Flux |",
    "|---|---|",
]
for name, c in counts.items():
    lines.append(f"| {name} | {c:,} |")
lines += [
    "",
    "## Limites connues",
    "- Trafic généré en laboratoire : il ne représente pas toutes les entreprises.",
    "- Valeurs infinies et manquantes, colonne dupliquée, étiquettes mal encodées dans les CSV d'origine.",
    "- Des travaux publiés signalent des erreurs d'étiquetage dans ce jeu ; une version corrigée existe (Engelen et al., 2021).",
    "- Classes très rares (Infiltration, Web Attack Sql Injection, Heartbleed) : évaluation peu fiable pour ces classes.",
    "",
    "## Traitements appliqués (src/clean.py)",
    "1. Suppression des lignes sans étiquette.",
    "2. Suppression de la colonne dupliquée Fwd Header Length.1 et de Flow ID.",
    "3. Normalisation des étiquettes.",
    "4. Remplacement des inf par des valeurs manquantes, puis suppression de ces lignes.",
    "5. Conversion des types (float32, int32) et ajout de source_file, row_in_file et is_attack.",
]
Path("docs/datasheets/CIC-IDS2017.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
