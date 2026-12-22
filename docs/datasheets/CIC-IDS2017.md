# Datasheet : CIC-IDS2017

| Champ | Valeur |
|---|---|
| Rôle dans NetMind AI | Jeu principal (classification d'intrusions) |
| Origine | Canadian Institute for Cybersecurity, Université du Nouveau-Brunswick |
| Page officielle | https://www.unb.ca/cic/datasets/ids-2017.html |
| Version utilisée | GeneratedLabelledFlows.zip (8 CSV, 85 colonnes, avec identifiants et horodatage) |
| Date de téléchargement | 21/12/2026 |
| Licence / conditions | À COMPLÉTER depuis la page officielle |
| Citation | À COPIER depuis la page officielle (Sharafaldin, Lashkari, Ghorbani, ICISSP 2018) |

## Contenu
- Lignes brutes lues : 3,119,345, dont 288,602 lignes entièrement vides (fichier du jeudi matin) : 2,830,743 flux étiquetés.
- Après nettoyage : 2,827,876 flux (2,867 supprimés pour valeurs infinies ou manquantes).
- Période couverte : du 2017-07-03 01:00:01 au 2017-07-07 12:59:00.

## Répartition des classes après nettoyage

| Classe | Flux |
|---|---|
| BENIGN | 2,271,320 |
| DoS Hulk | 230,124 |
| PortScan | 158,804 |
| DDoS | 128,025 |
| DoS GoldenEye | 10,293 |
| FTP-Patator | 7,935 |
| SSH-Patator | 5,897 |
| DoS slowloris | 5,796 |
| DoS Slowhttptest | 5,499 |
| Bot | 1,956 |
| Web Attack - Brute Force | 1,507 |
| Web Attack - XSS | 652 |
| Infiltration | 36 |
| Web Attack - Sql Injection | 21 |
| Heartbleed | 11 |

## Limites connues
- Trafic généré en laboratoire : il ne représente pas toutes les entreprises.
- Valeurs infinies et manquantes, colonne dupliquée, étiquettes mal encodées dans les CSV d'origine.
- Des travaux publiés signalent des erreurs d'étiquetage dans ce jeu ; une version corrigée existe (Engelen et al., 2021).
- Classes très rares (Infiltration, Web Attack Sql Injection, Heartbleed) : évaluation peu fiable pour ces classes.

## Traitements appliqués (src/clean.py)
1. Suppression des lignes sans étiquette.
2. Suppression de la colonne dupliquée Fwd Header Length.1 et de Flow ID.
3. Normalisation des étiquettes.
4. Remplacement des inf par des valeurs manquantes, puis suppression de ces lignes.
5. Conversion des types (float32, int32) et ajout de source_file, row_in_file et is_attack.
