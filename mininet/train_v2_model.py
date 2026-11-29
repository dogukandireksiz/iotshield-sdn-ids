"""v2 veri setiyle final 4 sınıflı modeli bir kez eğitir ve kaydeder (Faz 7, Mininet testi için).

Tarif app/train_final_model.py ile aynı, sadece veri değişiyor (Berat, 29 Kasım 2026):
clean(raw, keep_cols=META_COLS) -> drop_conflicts(df, F_FULL) -> LGBMClassifier(random_state=42, verbose=-1), F_FULL.
Bu bir değerlendirme DEĞİL; bu kurulumun skoru oturum gruplu CV'den gelir (reports/v2/results_v2.csv, 0,876).
Proje kökünden çalıştırılır:
    .venv/bin/python mininet/train_v2_model.py
Çıktı: models/final_lgbm_v2.joblib ve yanında final_lgbm_v2.joblib.sha256 (Drive'a yüklemek için).
"""
import hashlib
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))
sys.path.append(str(ROOT / "scripts" / "pcap"))

import joblib
import pandas as pd
from lightgbm import LGBMClassifier

from src.config import F_FULL, LABEL
from src.cv import drop_conflicts
from src.preprocessing import clean
from build_v2 import META_COLS   # v2 meta sütunları tek kaynaktan (asla özellik değil)

DATA_PATH = ROOT / "data" / "ASEADOS_SDN_IoT_v2.csv"
MODEL_PATH = ROOT / "models" / "final_lgbm_v2.joblib"
RANDOM_STATE = 42
EXPECTED_CLASSES = ["Benign", "DDoS", "Dos", "Prob"]   # v2'de Bot yok
HASH_CHUNK_BYTES = 1024 * 1024


def load_training_data():
    """v2 CSV'yi okur, temizler ve çelişkili satırları atar; eğitim tablosunu döndürür."""
    raw = pd.read_csv(DATA_PATH, low_memory=False)
    df = clean(raw, keep_cols=META_COLS)
    # Kural 4 ile aynı: çelişkili satırlar sadece eğitim verisinden atılır.
    before = len(df)
    df = drop_conflicts(df, F_FULL, LABEL)
    print(f"dropped {before - len(df)} conflicting rows, {len(df)} rows left")
    print(df[LABEL].value_counts())
    return df


def write_sha256(path):
    """Dosyanın SHA-256 özetini `sha256sum -c` ile okunabilir biçimde yanına yazar; özeti döndürür."""
    digest = hashlib.sha256()
    with open(path, "rb") as model_file:
        chunk = model_file.read(HASH_CHUNK_BYTES)
        while chunk:
            digest.update(chunk)
            chunk = model_file.read(HASH_CHUNK_BYTES)
    hex_digest = digest.hexdigest()
    sha_path = Path(str(path) + ".sha256")
    sha_path.write_text(f"{hex_digest}  {path.name}\n")
    return hex_digest


def main():
    """Modeli eğitir, models/final_lgbm_v2.joblib'e kaydeder ve .sha256 dosyasını yazar."""
    df = load_training_data()

    model = LGBMClassifier(random_state=RANDOM_STATE, verbose=-1)
    start = time.perf_counter()
    model.fit(df[F_FULL], df[LABEL])
    print(f"fit time: {time.perf_counter() - start:.1f} s")
    assert list(model.classes_) == EXPECTED_CLASSES, f"beklenmeyen sınıflar: {list(model.classes_)}"

    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"saved: {MODEL_PATH.relative_to(ROOT)}")
    print(f"classes: {list(model.classes_)}")
    print(f"sha256: {write_sha256(MODEL_PATH)}")


if __name__ == "__main__":
    main()
