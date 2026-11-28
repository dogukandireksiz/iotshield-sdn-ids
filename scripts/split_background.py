"""WP-R1 Faz 4 sonrası: saldırı dosyalarındaki arka plan akışlarını v2'den ayırır (SİLMEZ).

Kullanıcı kararı: Dos / DDoS / Prob akışlarından ölçülen saldırgan IP'sini (check_background_flows.py,
MEASURED_ATTACKERS) ne kaynakta ne hedefte içermeyenler (Faz 4'te 162 akış) v2'den çıkarılır ve
data/pcap/excluded/v2/background.csv'ye taşınır. Önce background.csv yazılır, sonra v2 geçici
dosyaya yazılıp eskisinin yerine konur (os.replace). önce = kalan + arka plan assert edilir.

Çalıştırma (proje kökünden):
    .venv/bin/python scripts/split_background.py
"""
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_background_flows import MEASURED_ATTACKERS   # noqa: E402

V2_CSV = os.path.join("data", "ASEADOS_SDN_IoT_v2.csv")
TEMP_CSV = V2_CSV + ".tmp"
BACKGROUND_CSV = os.path.join("data", "pcap", "excluded", "v2", "background.csv")
EXPECTED_BACKGROUND = 162   # Faz 4 ölçümü (F4.6)


def background_mask(v2):
    """Saldırı sınıfındaki ve ölçülen saldırgan IP'si içermeyen satırlar True."""
    flags = []
    for label, src_ip, dst_ip in zip(v2["Label"], v2["Src IP"], v2["Dst IP"]):
        attackers = MEASURED_ATTACKERS.get(label)
        flags.append(attackers is not None and src_ip not in attackers and dst_ip not in attackers)
    return pd.Series(flags, index=v2.index)


def main():
    """Arka plan akışlarını ayırır ve v2'yi kalan satırlarla yeniden yazar."""
    if os.path.exists(BACKGROUND_CSV) or os.path.exists(TEMP_CSV):
        sys.exit("Zaten var, üzerine yazılmadı: " + BACKGROUND_CSV + " / " + TEMP_CSV)
    v2 = pd.read_csv(V2_CSV, dtype=str, keep_default_na=False)
    background = background_mask(v2)
    kept = v2[~background]
    print("v2:", len(v2), " arka plan:", int(background.sum()), " kalan:", len(kept))
    print(v2.loc[background, "Label"].value_counts().to_dict())
    assert len(v2) == len(kept) + int(background.sum())
    assert int(background.sum()) == EXPECTED_BACKGROUND, "Beklenen 162 değil, dur ve sor"
    v2[background].to_csv(BACKGROUND_CSV, index=False)
    kept.to_csv(TEMP_CSV, index=False)
    os.replace(TEMP_CSV, V2_CSV)
    print("Yazıldı:", BACKGROUND_CSV, "ve", V2_CSV)


if __name__ == "__main__":
    main()
