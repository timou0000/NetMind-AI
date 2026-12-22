from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

files = sorted(Path("data/raw").rglob("*.csv"))
print(f"{len(files)} fichiers CSV trouvés\n")

labels = Counter()
for f in files:
    df = pd.read_csv(f, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()
    num = df.select_dtypes(include=[np.number])
    n_inf = int(np.isinf(num).sum().sum())
    n_nan = int(df.isna().sum().sum())
    print(f"{f.name}: {df.shape[0]} lignes, {df.shape[1]} colonnes, inf={n_inf}, nan={n_nan}")
    labels.update(df["Label"].value_counts().to_dict())

print("\nRépartition des classes :")
for name, count in labels.most_common():
    print(f"  {name}: {count}")
