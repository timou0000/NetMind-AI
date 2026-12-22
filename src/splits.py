import numpy as np
import pandas as pd

TRAIN_END, VAL_START, VAL_END, TEST_START = 0.60, 0.62, 0.80, 0.82


def assign_split(df):
    """Blocs contigus par fichier ET par classe : train 0-60 %, val 62-80 %, test 82-100 %.
    Chaque classe est presente dans chaque bloc ; les zones de 2 % entre blocs sont ecartees."""
    g = df.groupby(["source_file", "Label"], observed=True)["row_in_file"]
    pos = (g.rank(method="first") - 1) / g.transform("count")
    split = np.select(
        [pos < TRAIN_END, (pos >= VAL_START) & (pos < VAL_END), pos >= TEST_START],
        ["train", "val", "test"],
        default="gap",
    )
    return pd.Series(split, index=df.index)


if __name__ == "__main__":
    df = pd.read_parquet(
        "data/processed/cicids2017_clean.parquet",
        columns=["Label", "source_file", "row_in_file"],
    )
    df["split"] = assign_split(df)
    print(pd.crosstab(df["Label"], df["split"]).to_string())
