"""WP-R1 Faz 2 / pilot: yeniden çevrilmiş akışları orijinal CSV satırlarıyla karşılaştırır.

Eşleştirme anahtarı (devir dosyası Faz 2.3): Src IP + Src Port + Dst IP + Dst Port +
Protocol + Timestamp. Anahtarı iki tarafta da tek olan satırlar sütun sütun karşılaştırılır.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/pilot_compare.py <cfm çıktı klasörü> <Label> <gg/aa/yyyy>
    ör. .venv/bin/python scripts/pilot_compare.py data/pcap/cfm_out/pilot_ether Dos 22/11/2023
"""
import glob
import os
import sys

import numpy as np
import pandas as pd

DATA_CSV = os.path.join("data", "ASEADOS_SDN_IoT.csv")
KEY_COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"]
# Sayılar CSV'de metin olarak farklı yazılabilir (ör. 1.19E8 / 119000000); bu yüzden
# sayısal karşılaştırma göreli tolerans ile yapılır.
RELATIVE_TOLERANCE = 1e-9
N_EXAMPLES = 3


def load_original(label, date_text):
    """Orijinal CSV'den verilen sınıf ve tarihteki satırları okur (Timestamp 'gg/aa/yyyy ...')."""
    raw = pd.read_csv(DATA_CSV, dtype=str)
    rows = (raw["Label"] == label) & raw["Timestamp"].str.startswith(date_text)
    original = raw[rows].reset_index(drop=True)
    print("Orijinal satır:", len(original))
    return original


def load_new(folder):
    """CICFlowMeter çıktı klasöründeki bütün *_Flow.csv dosyalarını birleştirir."""
    parts = []
    for path in sorted(glob.glob(os.path.join(folder, "*_Flow.csv"))):
        part = pd.read_csv(path, dtype=str)
        print("  ", os.path.basename(path), len(part))
        parts.append(part)
    new = pd.concat(parts, ignore_index=True)
    print("Yeni satır:", len(new))
    return new


def add_key(df):
    """KEY_COLS'u tek bir metin anahtarında birleştirir."""
    df["key"] = df[KEY_COLS[0]]
    for column in KEY_COLS[1:]:
        df["key"] = df["key"] + "|" + df[column]
    return df


def unique_key_rows(df):
    """Anahtarı tabloda sadece bir kez geçen satırları, anahtar index'iyle döndürür."""
    counts = df["key"].value_counts()
    single_keys = counts[counts == 1].index
    return df[df["key"].isin(single_keys)].set_index("key")


def values_equal(old_values, new_values):
    """İki metin sütununu karşılaştırır: ikisi de sayıysa toleranslı, değilse birebir.
    Her satır için True/False dizisi döndürür."""
    old_numbers = pd.to_numeric(old_values, errors="coerce")
    new_numbers = pd.to_numeric(new_values, errors="coerce")
    both_numeric = old_numbers.notna() & new_numbers.notna()
    numeric_equal = np.isclose(old_numbers, new_numbers, rtol=RELATIVE_TOLERANCE, atol=0)
    text_equal = old_values.values == new_values.values
    return np.where(both_numeric, numeric_equal, text_equal)


def compare_columns(old, new):
    """Ortak anahtarlı satırlarda her sütunun eşleşme oranını hesaplar ve farklı sütunları gösterir."""
    common = old.index.intersection(new.index)
    old = old.loc[common]
    new = new.loc[common]
    print("Karşılaştırılan satır (anahtar iki tarafta da tek):", len(common))
    columns = [column for column in old.columns if column not in KEY_COLS + ["Label"]]
    results = []
    for column in columns:
        equal = values_equal(old[column], new[column])
        results.append({"column": column, "match_share": round(float(equal.mean()), 5)})
        if not equal.all():
            bad = np.where(~equal)[0][:N_EXAMPLES]
            print("  FARK", column, "örnek (orijinal -> yeni):",
                  list(zip(old[column].values[bad], new[column].values[bad])))
    table = pd.DataFrame(results)
    print("Tam tutan sütun:", int((table["match_share"] == 1.0).sum()), "/", len(table))
    return table


def main():
    """Pilot karşılaştırmasını çalıştırır."""
    folder, label, date_text = sys.argv[1], sys.argv[2], sys.argv[3]
    original = add_key(load_original(label, date_text))
    new = add_key(load_new(folder))

    print("Başlık aynı mı (sıra dahil):", list(original.columns) == list(new.columns))
    print("Label değerleri (yeni):", new["Label"].value_counts().to_dict())

    old_keys = set(original["key"])
    new_keys = set(new["key"])
    print("Farklı anahtar: orijinal", len(old_keys), "yeni", len(new_keys),
          "ortak", len(old_keys & new_keys))
    print("Sadece orijinalde:", len(old_keys - new_keys), " sadece yenide:", len(new_keys - old_keys))

    # Ek kontrol: satırların tamamı (Label hariç) metin olarak aynı mı? Çoklu küme karşılaştırması.
    value_cols = [column for column in original.columns if column not in ["Label", "key"]]
    old_rows = original[value_cols].astype(str).agg(",".join, axis=1).value_counts()
    new_rows = new[value_cols].astype(str).agg(",".join, axis=1).value_counts()
    same_rows = old_rows.align(new_rows, fill_value=0)
    print("Metin olarak birebir aynı satır:", int(np.minimum(same_rows[0], same_rows[1]).sum()),
          "/", len(original))

    compare_columns(unique_key_rows(original), unique_key_rows(new))


if __name__ == "__main__":
    main()
