import shutil
import zipfile
from pathlib import Path

zip_path = Path.home() / "Downloads" / "GeneratedLabelledFlows.zip"
out = Path("data/raw")
out.mkdir(parents=True, exist_ok=True)

with zipfile.ZipFile(zip_path) as z:
    for info in z.infolist():
        if info.is_dir() or not info.filename.lower().endswith(".csv"):
            continue
        name = Path(info.filename).name.strip()
        with z.open(info) as src, open(out / name, "wb") as dst:
            shutil.copyfileobj(src, dst)
        print("extrait :", name)
