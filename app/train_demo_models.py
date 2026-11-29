"""Demo modelleri: v1 (eski veri, 5 sınıf) ve v2 (yeniden üretilen veri, 4 sınıf), dürüst örneklerle.

Demoda gösterilen örnek akışlar modelin eğitimde görmediği oturumlardan gelmeli; yoksa ekrandaki skor
iyimser olur (app/train_final_model.py bütün veriyle eğitiyor). Bu script her veri seti için:
  1. clean() + oturum grupları (v1: make_groups, v2: orijinal oturum adı),
  2. get_folds() ile değerlendirmedeki katları alır; **kat 0'ın test oturumları** dışarıda bırakılır,
  3. modeli kat 0'ın eğitim satırlarıyla eğitir (çelişkiler atılır; final kurulum: LightGBM, F_FULL, varsayılan),
  4. dışarıda bırakılan oturumlardan sınıf başına en fazla SAMPLE_PER_CLASS ham satırı örnek dosyası olarak yazar,
  5. modelin bilgisini (oturumlar, satır sayıları, kat 0 skoru) JSON'a yazar.
Ayrıca v2 için **final modeli** (bütün veriyle) üretir: models/final_lgbm_v2.joblib. Tarif app/train_final_model.py ile
aynı (clean -> drop_conflicts -> LightGBM varsayılan, F_FULL); demoda yüklenen yeni dosyalar (ör. Mininet) bununla tahmin edilir.
v1'in final modeli app/train_final_model.py'den gelir (models/final_lgbm.joblib), burada tekrar üretilmez.
Son olarak demo için "eski (bozuk) satır / yeniden üretilen akışlar" karşılaştırma tablosunu yazar (app/samples/v1_vs_v2.csv):
bozuk satırların IP/port alanları anlamsız olduğu için satır satır eşleşme yapılamaz; her sınıf için eski CSV'deki ilk bozuk
satırın zaman damgası (saniye; v2'de akışı olan ilk saniye) alınır, aynı sınıfın v2'deki o saniyedeki akışlarından ilk
COMPARE_V2_ROWS tanesi yanına konur.
Kat 0 kullanıldığı için demodaki skor, CV'deki kat 0 skoruyla aynı mantıkta (aynı model, aynı test oturumları).

Çalıştırma (proje kökünden, ~2 dk):
    .venv/bin/python app/train_demo_models.py
"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier

from src.config import F_FULL, LABEL, RANDOM_STATE
from src.cv import class_list, drop_conflicts, get_folds, group_names, subset_macro_f1
from src.preprocessing import clean

DEMO_FOLD = 0            # dışarıda bırakılan oturumlar = bu katın test oturumları
SAMPLE_PER_CLASS = 200   # örnek dosyasında sınıf başına en fazla satır
COMPARE_CLASSES = ["DDoS", "Prob", "Dos", "Bot"]   # eski veride bozuk satırı olan sınıflar (Benign de var ama hikâye için yeterli)
COMPARE_V2_ROWS = 3      # karşılaştırmada her sınıf için gösterilen v2 akışı
# WP-R1'de ölçülen çöp satırların kaynak "IP"leri: ARP (8.6.0.1 -> 8.0.6.4) ve LLDP (137.66.2.7 -> 4.0.0.0) çerçevelerinden
# üretilmiş satırlar. SLL kaymasını göstermedikleri için karşılaştırmaya alınmaz.
NON_IP_JUNK_SOURCES = ["8.6.0.1", "137.66.2.7"]
COMPARE_COLS = ["Timestamp", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Flow Duration", "Tot Fwd Pkts",
                "Tot Bwd Pkts", "TotLen Fwd Pkts", "Fwd Header Len", "SYN Flag Cnt", "ACK Flag Cnt", "Init Bwd Win Byts"]
ROW_ID = "row_id"        # ham satırın numarası; clean() sonrası ham satıra geri dönmek için
V2_META_COLS = ("source_file", "source_linktype", "capture_complete", "session")

DATASETS = {
    "v1": {"csv": ROOT / "data" / "ASEADOS_SDN_IoT.csv", "groups": None, "meta": (),
           "title": "Old data (v1), 5 classes", "cv_macro_f1": "0.499 ± 0.052"},
    "v2": {"csv": ROOT / "data" / "ASEADOS_SDN_IoT_v2.csv", "groups": "session", "meta": V2_META_COLS,
           "title": "Rebuilt data (v2), 4 classes", "cv_macro_f1": "0.876 ± 0.107"},
}
MODEL_DIR = ROOT / "models"
SAMPLE_DIR = ROOT / "app" / "samples"
INFO_PATH = ROOT / "app" / "demo_models.json"
COMPARE_PATH = SAMPLE_DIR / "v1_vs_v2.csv"
FINAL_V1_PATH = MODEL_DIR / "final_lgbm.joblib"      # app/train_final_model.py üretir
FINAL_V2_PATH = MODEL_DIR / "final_lgbm_v2.joblib"   # bu script üretir


def load(name):
    """Ham CSV'yi okur, her satıra numara verir ve clean() uygular. (ham, temiz) döndürür."""
    settings = DATASETS[name]
    raw = pd.read_csv(settings["csv"], low_memory=False)
    raw[ROW_ID] = np.arange(len(raw))
    df = clean(raw, keep_cols=settings["meta"] + (ROW_ID,))
    if name == "v2":
        # v2'de alt küme = eksik kayıt (v2/01_v2_eval ile aynı); Protocol == 0 v2'de sadece ICMP.
        df["broken"] = df["capture_complete"] == "eksik"
    return raw, df


def held_out_table(df, groups, test_idx):
    """Dışarıda bırakılan oturumların sınıf, oturum ve satır sayısı tablosunu döndürür."""
    # v2'de oturum sütunu zaten "Benign_12" gibi; group_names'in başa eklediği sınıf adı tabloda tekrar etmesin.
    names = df[groups] if groups is not None else group_names(df, LABEL, groups)
    names = names.iloc[test_idx]
    table = names.groupby(df[LABEL].iloc[test_idx]).value_counts().rename("rows").reset_index()
    table.columns = ["class", "session", "rows"]
    return table


def train_model(train):
    """Final kurulumla (LightGBM varsayılan, F_FULL) eğitir; çelişkili satırlar önce atılır."""
    train = drop_conflicts(train, F_FULL, LABEL)
    model = LGBMClassifier(random_state=RANDOM_STATE, verbose=-1)
    model.fit(train[F_FULL], train[LABEL])
    return model, len(train)


def sample_raw_rows(raw, test):
    """Dışarıda bırakılan satırlardan sınıf başına en fazla SAMPLE_PER_CLASS satır seçer; ham satırları döndürür."""
    picked = []
    for label, part in test.groupby(LABEL):
        count = min(SAMPLE_PER_CLASS, len(part))
        picked.append(part.sample(n=count, random_state=RANDOM_STATE))
    ids = pd.concat(picked)[ROW_ID].to_numpy()
    sample = raw[raw[ROW_ID].isin(ids)].drop(columns=[ROW_ID])
    return sample


def build_final_v2(df):
    """v2'nin final modelini bütün veriyle eğitir ve kaydeder (app/train_final_model.py ile aynı tarif); bilgi döndürür."""
    model, train_rows = train_model(df)
    joblib.dump(model, FINAL_V2_PATH)
    # Aynı tarifle başka bir makinede eğitilen modelle karşılaştırma için: dosya özeti (SHA-256) kullanılamaz, çünkü
    # LightGBM çok iş parçacığıyla yaprak değerlerinde ~1e-15'lik farklar üretiyor (iki koşu: tahminler %100 aynı,
    # olasılık farkı en fazla 1,3e-15). Bu yüzden bütün v2 satırlarındaki tahmin sayıları saklanır.
    counts = pd.Series(model.predict(df[F_FULL])).value_counts().sort_index()
    print(f"final v2: {FINAL_V2_PATH.relative_to(ROOT)} | train rows {train_rows:,} | predictions on all rows {counts.to_dict()}")
    return {"model": str(FINAL_V2_PATH.relative_to(ROOT)), "train_rows": int(train_rows),
            "classes": [str(c) for c in model.classes_],
            "predicted_counts_all_rows": {str(k): int(v) for k, v in counts.items()}}


def build(name):
    """Bir veri seti için modeli, örnek dosyasını ve bilgi sözlüğünü üretir; bilgi sözlüğünü döndürür."""
    settings = DATASETS[name]
    print(f"===== {name}")
    raw, df = load(name)
    folds = get_folds(df, LABEL, settings["groups"])
    train_idx, test_idx = folds[DEMO_FOLD]
    held_out = held_out_table(df, settings["groups"], test_idx)
    print(held_out.to_string(index=False))

    start = time.perf_counter()
    model, train_rows = train_model(df.iloc[train_idx])
    fit_seconds = time.perf_counter() - start
    test = df.iloc[test_idx]
    # Kat F1'i run_cv ile aynı yardımcıyla (Kural 2): sadece testte bulunan sınıfların ortalaması.
    y_true = test[LABEL].to_numpy()
    fold_f1 = subset_macro_f1(y_true, model.predict(test[F_FULL]), class_list(y_true))

    sample = sample_raw_rows(raw, test)
    sample_path = SAMPLE_DIR / f"sample_flows_{name}.csv"
    sample.to_csv(sample_path, index=False)
    model_path = MODEL_DIR / f"demo_lgbm_{name}.joblib"
    joblib.dump(model, model_path)
    print(f"train rows {train_rows:,} | held-out rows {len(test):,} | held-out macro F1 {fold_f1:.4f} | fit {fit_seconds:.1f} s")
    print(f"sample: {sample_path.relative_to(ROOT)} {sample.shape} {sample[LABEL].value_counts().to_dict()}")
    final = build_final_v2(df) if name == "v2" else {"model": str(FINAL_V1_PATH.relative_to(ROOT)),
                                                     "made_by": "app/train_final_model.py"}
    return {"final_model": final, "title": settings["title"], "model": str(model_path.relative_to(ROOT)),
            "sample": str(sample_path.relative_to(ROOT)), "classes": [str(c) for c in model.classes_],
            "train_rows": int(train_rows), "held_out_rows": int(len(test)),
            "held_out_macro_f1": round(float(fold_f1), 4), "cv_macro_f1": settings["cv_macro_f1"],
            "held_out_sessions": held_out.to_dict(orient="records"), "features": len(F_FULL)}


def read_compare_columns(path):
    """Karşılaştırma için sadece gereken sütunları okur (sütun adlarındaki boşluklar atılır)."""
    wanted = set(COMPARE_COLS + [LABEL])
    frame = pd.read_csv(path, low_memory=False, usecols=lambda column: column.strip() in wanted)
    frame.columns = frame.columns.str.strip()
    return frame


def build_comparison():
    """Her sınıf için eski CSV'deki ilk bozuk satır + v2'de aynı saniyedeki ilk akışlar; tabloyu yazar ve döndürür."""
    old = read_compare_columns(DATASETS["v1"]["csv"])
    new = read_compare_columns(DATASETS["v2"]["csv"])
    parts = []
    for label in COMPARE_CLASSES:
        broken = old[(old[LABEL] == label) & (old["Protocol"] == 0) & ~old["Src IP"].isin(NON_IP_JUNK_SOURCES)]
        if broken.empty:
            continue
        # v2'de akışı olan ilk saniye seçilir (ör. eski Dos'un ilk bozuk satırı bir ARP çerçevesinden üretilmiş
        # anlamsız satır; v2'de bunlar ayrıldı). Bot v2'de yok: o zaman sadece eski satır gösterilir.
        new_class = new[new[LABEL] == label]
        has_flows = broken["Timestamp"].isin(set(new_class["Timestamp"]))
        second = broken.loc[has_flows, "Timestamp"].iloc[0] if has_flows.any() else broken["Timestamp"].iloc[0]
        broken = broken[broken["Timestamp"] == second]
        same_second = new_class[new_class["Timestamp"] == second]
        old_row = broken.head(1).assign(data="old CSV (v1)", rows_in_this_second=len(broken))
        new_rows = same_second.head(COMPARE_V2_ROWS).assign(data="rebuilt (v2)", rows_in_this_second=len(same_second))
        parts.append(old_row)
        parts.append(new_rows)
        print(f"compare {label}: {second} | old broken rows {old_row['rows_in_this_second'].iloc[0]} | v2 flows {len(same_second)}")
    table = pd.concat(parts)[["data", LABEL, "rows_in_this_second"] + COMPARE_COLS]
    table.to_csv(COMPARE_PATH, index=False)
    return table


def main():
    """İki veri seti için demo modellerini ve örnek dosyalarını üretir, bilgileri JSON'a yazar."""
    MODEL_DIR.mkdir(exist_ok=True)
    SAMPLE_DIR.mkdir(exist_ok=True)
    info = {}
    for name in DATASETS:
        info[name] = build(name)
    build_comparison()
    INFO_PATH.write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("written:", INFO_PATH.relative_to(ROOT))


if __name__ == "__main__":
    main()
