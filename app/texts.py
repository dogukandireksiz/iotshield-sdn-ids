"""User-visible texts of the IoTShield demo in English and Turkish.

Every text on screen is looked up by a short key with t(key, lang, **values). A key missing in Turkish falls back
to English; a key missing in English too raises KeyError, so a typo in app.py fails at once instead of showing nothing.
"""

import re
import string

DEFAULT_LANG = "en"
LANGUAGES = {"en": "English", "tr": "Türkçe"}
# Turkish writes 0,634 and 4.481; English writes 0.634 and 4,481. Only number texts are changed.
SWAP_SEPARATORS = str.maketrans({",": ".", ".": ","})
NUMBER_TEXT = re.compile(r"[+−-]?\d[\d.,]*( ± \d[\d.,]*)?( ms)?%?")

TEXTS = {
    "en": {
        # Sidebar
        "language": "Language",
        "panel_classes": "Classes: {classes}",
        "panel_model": "Model: LightGBM, default parameters, {features} features (F_FULL)",
        "panel_sample": (
            "Sample flows: evaluation model of fold 0, trained on {rows:,} flows; "
            "its score on the held-out sessions is **{score:.3f}**"
        ),
        "no_bot_v2": "No Botnet class in v2: Bot traffic exists only as SDN controller captures.",
        "held_out_expander": "Sessions held out of training (sample flows come from these)",
        # Start
        "missing_files": (
            "Missing demo files: {files}. Run `.venv/bin/python app/train_final_model.py` and "
            "`.venv/bin/python app/train_demo_models.py` once (needs both dataset CSVs in `data/`)."
        ),
        "intro": (
            "Intrusion detection for SDN-IoT traffic. Upload a CICFlowMeter flow CSV "
            "and the model predicts one of {n} classes for each flow: {classes}."
        ),
        # Why v2?
        "why_v2_expander": "Why v2? The same second in the old CSV and in the rebuilt data",
        "why_v2_missing": "Run `.venv/bin/python app/train_demo_models.py` to create `{path}`.",
        "why_v2_text": (
            "In the old CSV every Bot, DDoS and Prob row is broken: the captures are in Linux cooked (SLL) format and "
            "CICFlowMeter read the IP header 2 bytes too early, so addresses are garbled (e.g. `…192.168` at the end), "
            "ports and Protocol are 0 and the byte counts are 0. v2 converts the same captures to Ethernet first and "
            "runs the same CICFlowMeter version (commit 844e3fa). The broken rows cannot be matched flow by flow, so the "
            "table shows the first broken row of a class and the rebuilt flows of the same class in the same second."
        ),
        "class_select": "Class",
        "why_v2_no_bot": "Bot has no rebuilt flows: only SDN controller captures exist for Bot, so it is not in v2.",
        "why_v2_rows_note": "`rows_in_this_second`: how many rows of this class the old CSV / v2 has in that second.",
        # Input
        "uploader": "Flow CSV (CICFlowMeter format)",
        "info_final_model": (
            "**Final model** (trained once on all data). If this file comes from the dataset itself, "
            "the model has seen these flows and the score below is optimistic. For new traffic (e.g. Mininet), "
            "extract the flows with CICFlowMeter 844e3fa, the version that produced the dataset."
        ),
        "info_eval_model": (
            "**Evaluation model of CV fold 0.** The sample flows come from sessions that were left out of its "
            "training, so the score below is a held-out score (macro F1 on all held-out flows: {score:.3f}; "
            "over the 3 folds: {cv})."
        ),
        "info_start": "Upload a CICFlowMeter CSV to start.",
        # Cleaning
        "error_clean_columns": "The file is missing columns that the cleaning step expects: {error}",
        "error_feature_columns": "The file is missing {n} feature columns, for example: {examples}",
        "clean_caption": (
            "**{source}**: {read:,} flows read, {removed:,} removed by cleaning "
            "(rows with NaN/inf values), {kept:,} flows predicted. "
            "Negative duration/IAT values are set to 0, not removed."
        ),
        "warning_empty": "No flows left after cleaning.",
        # Summary
        "metric_flows": "Flows",
        "metric_attacks": "Predicted attacks",
        "metric_time": "Prediction time",
        "metric_per_flow": "Per flow",
        "predicted_classes": "Predicted classes",
        "metric_accuracy": "Accuracy",
        "metric_macro_f1": "Macro F1",
        "metric_accuracy_4class": "Accuracy (4 classes, Bot rows excluded)",
        "metric_macro_f1_4class": "Macro F1 (4 classes, Bot rows excluded)",
        "metric_recall_for": "Recall for {label}",
        "metric_top_pred": "Most frequent prediction",
        "caption_single_class": "This file has one true class ({label}), so macro F1 and the gap to the promised score are not shown: both need several classes to mean something. The headline is the share of flows found as {label}.",
        "no_true_labels": "No true labels",
        "no_label_text": "The file has no `Label` column, so only predictions are shown.",
        # Per-flow table
        "per_flow": "Predictions per flow",
        "attacks_only": "Show predicted attacks only",
        "download": "Download predictions as CSV",
        "capture_complete": "complete",
        "capture_incomplete": "incomplete",
        # Tabs (WP-R6)
        "leak_note_v1_random": "81.3% of these sample rows are also in its training data",
        "clean_caption_old": (
            "**{source}**: {read:,} flows read, {removed:,} removed by the old cleaning "
            "(NaN/inf values or a negative duration), {kept:,} flows predicted. "
            "Other negative values are kept, as in the first model's training."
        ),
        "tab_story": "1. Story",
        "tab_try": "2. Try a model",
        "tab_compare": "3. Compare the three models",
        # Tab 1: Story
        "story_intro": (
            "How the score changed, step by step: the first model, an honest evaluation, the rebuilt data, and a test "
            "on a network the models never saw. Every number below is read from the result files in `reports/`."
        ),
        "story_na": "n/a",
        "app_subtitle": (
            "Intrusion detection for SDN-IoT traffic, and how far each model's score holds on data it never saw."
        ),
        "lang_label": "Language / Dil",
        "theme_label": "Theme",
        "theme_light": "Light",
        "theme_dark": "Dark",
        "mark_good": "Found",
        "mark_weak": "Partly",
        "mark_missed": "Missed",
        "model_tiny_v1_random": "① 80/20",
        "model_tiny_v1": "② v1 final",
        "model_tiny_v2": "③ v2 final",
        "story_bot_label": "Botnet capture:",
        "mark_no_class": "No such class",
        "col_result": "Result",
        "note_label": "Note:",
        "scope_4class": "4 classes, Bot rows excluded",
        "scope_all": "all classes in the file",
        "cmp_col_scope": "Scored on",
        "cmp_col_f1_all": "Macro F1 with Bot rows",
        "metric_f1_all": "Macro F1 with Bot rows (counted as wrong)",
        "cmp_change_4class": "{model}: promised {claimed:.3f}, measured {measured:.3f} on 4 classes, Bot rows excluded ({gap:+.3f}).",
        "summary_no_class": "This model has no **{label}** class; it called these flows {said}.",
        "scores_scope_4class": "Scored on 4 classes, Bot rows excluded ({n:,} flows), like the promise.",
        "chart_count": "Flows",
        "story_bot_line": (
            "Second Mininet capture ({flows:,} flows, 5 classes, measured in this demo): macro F1 "
            "① {f1} · ② {f2} · ③ {f3} (③ on 4 classes, Bot rows excluded, like its promise). Botnet flows found by "
            "① {b1:.0%} and by ② {b2:.0%}; v2 has no Botnet class."
        ),
        "story_chart_title": "Promised and measured macro F1",
        "chart_promised": "promised at selection",
        "chart_measured": "measured on the Mininet mixed capture",
        "story_step1_title": "① First model",
        "story_step1_method": "Random 80/20 split, tuned Random Forest, old data (5 classes) · macro F1, one split",
        "story_step1_metric": "Macro F1 (one random split)",
        "story_step1_why": (
            "Flows of the same recording session were in both training and test, so the model could recognise the "
            "session instead of the attack. The score is inflated."
        ),
        "story_step2_title": "② Honest measurement",
        "story_step2_method": "Session-grouped 3-fold CV, LightGBM, old data (5 classes) · macro F1, mean ± std",
        "story_step2_metric": "Macro F1 (grouped CV, mean ± std)",
        "story_step2_why": (
            "Whole sessions are held out, so the leakage is removed (random CV on the same setup: {random}). "
            "Bot, DDoS and Probe rows are all broken in the old CSV, which makes Bot and DDoS hard to separate."
        ),
        "story_step3_title": "③ Fixed the data (v2)",
        "story_step3_method": "Original PCAPs re-processed with CICFlowMeter 844e3fa (4 classes, no Bot) · macro F1, mean ± std",
        "story_step3_metric": "Macro F1 (grouped CV, mean ± std)",
        "story_step3_why": (
            "No broken rows: byte, flag and port information is back. On the same 4 classes the old data gives "
            "{old4}, so the comparison is {old4} → this score."
        ),
        "story_step3_detail": "Step ③ in detail: the same second in the old CSV and in the rebuilt data",
        "story_step4_title": "④ Real network test",
        "story_step4_method": "Mininet mixed capture (normal traffic and attacks together), never used for training · macro F1",
        "story_step4_metric": "Macro F1: ① / ② / ③",
        "story_step4_why": (
            "Both old-data models score about the same, whatever the selection method; the rebuilt data gives the "
            "largest gain. DDoS caveat: v2 finds DDoS with a 32-byte SYN payload ({d32}) but not without it ({d0})."
        ),
        "story_sources": (
            "Sources: ① reports/results_strong.csv · ② reports/results_final.csv · ③ reports/v2/results_v2.csv · "
            "④ reports/results_mininet.csv (① on Mininet is measured in this demo)."
        ),
        "story_promised_title": "Promised vs measured on a network the model never saw",
        "story_col_model": "Model",
        "story_col_selected": "Selected with",
        "story_col_promised": "Promised macro F1",
        "story_col_measured": "Mininet mixed capture",
        "story_col_gap": "Difference",
        "story_selected_v1_random": "random 80/20 split",
        "story_selected_v1": "session-grouped CV",
        "story_selected_v2": "session-grouped CV",
        "story_promised_caption": (
            "Promised: the score the model showed when it was selected. Mininet: the score on our own mixed capture, "
            "4 classes, one capture (not CV). ① on Mininet is measured in this demo; ② and ③ come from "
            "reports/results_mininet.csv."
        ),
        "story_first_missing": "① on Mininet: n/a, because data/mininet/mixed_labeled.csv is not on this computer.",
        "story_lim_title": "Limitations",
        "story_lim_bot": "v2 has no Bot class: the Bot sessions exist only as SDN controller captures.",
        "story_lim_capture": (
            "Part of the v2 score may come from recognising the capture point (complete vs incomplete capture), "
            "not only the attack."
        ),
        "story_lim_ddos": (
            "In the dataset every DDoS flow carries a 32-byte SYN payload; on Mininet v2 finds DDoS only with that "
            "payload. The DDoS score depends on the attack tool's setting."
        ),
        "story_lim_folds": (
            "The score depends on the fold assignment: over {count} shuffled session-to-fold assignments the v1 final "
            "model scores {score} (range {low}–{high})."
        ),
        "story_lim_folds_plain": "The score depends on how sessions are assigned to folds.",
        "story_lim_mininet": "The Mininet test is a single capture on a small virtual network, not a cross-validation.",
        "story_try_it": "Try it yourself in tab 2 (one model) and tab 3 (the three models side by side).",
        # Model choice
        "model_radio": "Model",
        "model_title_v1_random": "① First model: random 80/20 split, tuned Random Forest (old data, 5 classes)",
        "model_title_v1": "② v1 final: session-grouped CV, LightGBM (old data, 5 classes)",
        "model_title_v2": "③ v2 final: session-grouped CV, LightGBM (rebuilt data, 4 classes)",
        "model_info_expander": "About this model",
        "panel_model_rf": "Model: tuned Random Forest, {features} features, old cleaning (negative values are not set to 0)",
        "info_selected_by": "Selected with: **{how}**",
        "info_claimed": "Score it promised when it was selected: macro F1 **{f1}**",
        "info_claimed_acc": ", accuracy **{acc}**",
        "method_random": "a single random 80/20 split",
        "method_grouped": "session-grouped 3-fold CV",
        "info_use_sample_eval": "Dataset sample → evaluation model of CV fold 0 (the sample sessions were not in its training)",
        "info_use_sample_self": "Dataset sample → the model itself (there is no fold model for it)",
        "info_use_other": "Mininet files and uploads → the final model, trained on all data",
        # Test data choice
        "data_radio": "Test data",
        "data_missing_suffix": " (not available yet)",
        "data_missing_info": (
            "This file is not here yet: `{path}`. It will come from Doğukan (Faz 7c). "
            "Put it into `data/mininet/` with this name and reload the page."
        ),
        "data_hash_mismatch": "The file `{path}` does not match its expected SHA-256; it is not used.",
        "info_first_model_file": (
            "**First model** (trained once on a random 80% of the old data). Mininet flows were never in its training."
        ),
        # Warnings
        "warn_leak": (
            "**Leakage:** this model was selected with a random 80/20 split, and {note}. The score below is "
            "therefore optimistic. Compare it with the same model on the Mininet files."
        ),
        "warn_v2_bot": (
            "v2 has no Botnet class. Its score and its gap to the promise use the 4 other classes (Bot rows left "
            "out), like its promise; counting every Bot flow as wrong gives the lower score marked “with Bot rows”."
        ),
        "warn_d32": (
            "The `ddos_d32` phase copies the dataset's DDoS tool setting (32-byte SYN payload). "
            "Compare it with `ddos_d0`: the same attack without payload."
        ),
        # Scores
        "scores_header": "Score on this file",
        "metric_claimed": "Promised macro F1 ({how})",
        "metric_claimed_acc": "Promised accuracy",
        "delta_vs_claimed": "{gap:+.3f} vs promised",
        "how_random_short": "random 80/20",
        "how_grouped_short": "grouped CV",
        "four_class_header": "Without the Bot rows (4 classes, {n:,} flows)",
        # Plain-language summary
        "summary_header": "In plain words",
        "summary_overall": "The model labelled **{acc:.0%}** of the flows correctly (macro F1 {f1:.3f}).",
        "summary_best": "It recognised **{label}** best: {recall:.0%} of these flows.",
        "summary_missed": "It missed most **{labels}** flows (less than {limit:.0%} found).",
        "summary_none_missed": "Every class was found at least partly ({limit:.0%} or more of its flows).",
        "summary_false_alarm": "**{share:.0%}** of the normal (Benign) flows were flagged as an attack.",
        # Phase table
        "phase_header": "Phase by phase",
        "single_caption": (
            "Each row is one recording that contained only this traffic, so every flow gets the scenario's class. "
            "Each cell: share of flows found as the expected class · result, then what the model said most often. "
            "Found: at least {good:.0%} of the flows; partly: {weak:.0%}–{good:.0%}; missed: below {weak:.0%}."
        ),
        "phase_caption": (
            "In an attack phase only the attack flows are counted; the normal traffic that runs at the same time "
            "is left out. Found: at least {good:.0%} of the flows; partly: {weak:.0%}–{good:.0%}; missed: below {weak:.0%}."
        ),
        "col_phase": "Phase",
        "col_expected": "Expected",
        "col_flows": "Flows",
        "col_recall": "Found",
        "col_mark": " ",
        "col_said": "The model said",
        "summary_missed_phases": "In these phases it missed most of the attack flows: **{phases}** (less than {limit:.0%} found).",
        # Compare tab (step 5)
        "model_short_v1_random": "① First model (80/20)",
        "model_short_v1": "② v1 final",
        "model_short_v2": "③ v2 final",
        "cmp_intro": (
            "The same test data, all three models. Each model is shown with the score it promised when it was "
            "selected and the score it gets here."
        ),
        "cmp_running": "Running the three models…",
        "cmp_error_columns": "{model}: the file is missing columns this model needs: {error}",
        "cmp_scores_header": "Promised vs measured",
        "cmp_col_model": "Model",
        "cmp_col_how": "Selected with",
        "cmp_col_flows": "Flows",
        "cmp_col_claimed": "Promised macro F1",
        "cmp_col_gap": "Gap to promise",
        "cmp_col_acc4": "Accuracy without Bot",
        "cmp_col_f1_4": "Macro F1 without Bot",
        "cmp_col_class": "Class",
        "cmp_no_class": "no such class",
        "cmp_chart_header": "Macro F1: promised and measured",
        "cmp_bar_claimed": "promised at selection",
        "cmp_bar_measured": "measured on this file",
        "cmp_best": "On this file **{model}** scores best (macro F1 {f1:.3f}).",
        "cmp_change": "{model}: promised {claimed:.3f}, measured {measured:.3f} ({gap:+.3f}).",
        "cmp_sample_note": (
            "Dataset sample: each model is tested on a sample of its own dataset (v1 models on old-data sessions, "
            "v2 on rebuilt sessions), so the rows are not the same for all three models."
        ),
        "cmp_no_labels": "The file has no true labels: only the share of each predicted class is shown.",
        # Single-scenario recordings (Faz 7)
        "scenario_select": "Scenario",
        "single_label_note": "Label comes from the recording's scenario: the capture contained only this traffic.",
        "single_headline": "It put **{found_pct:.0f}%** of these flows into the expected class **{label}**; "
                           "most common answers: {said}.",
        "single_header": "Single scenarios × three models",
        "single_intro": (
            "Each row is one recording that contained a single kind of traffic. Each cell: share of the flows "
            "the model put into the expected class, its label, and what the model said most."
        ),
        "single_col_scenario": "Scenario",
        "single_running": "Running three models on eight recordings (the first time takes up to about 30 s)…",
        "single_takeaway": (
            "{model}: on **{plain}** (empty SYN) it put {plain_pct:.0f}% of the flows into DDoS and called most of "
            "them {plain_said}; on **{payload}** (32-byte SYN payload) {payload_pct:.0f}%. The two recordings "
            "differ only in that payload."
        ),
        # Charts
        "recall_header": "Share found per class (recall)",
        "confusion_header": "Confusion matrix",
        "axis_true": "True class",
        "axis_pred": "Predicted class",
    },
    "tr": {
        # Sidebar
        "language": "Dil",
        "panel_classes": "Sınıflar: {classes}",
        "panel_model": "Model: LightGBM, varsayılan parametreler, {features} özellik (F_FULL)",
        "panel_sample": (
            "Örnek akışlar: 0. katın değerlendirme modeli, {rows:,} akışla eğitildi; "
            "eğitimde kullanılmayan oturumlardaki skoru **{score:.3f}**"
        ),
        "no_bot_v2": "v2'de Botnet sınıfı yok: Bot trafiği sadece SDN kontrolcüsü kayıtlarında bulunuyor.",
        "held_out_expander": "Eğitimde kullanılmayan oturumlar (örnek akışlar bunlardan alınır)",
        # Start
        "missing_files": (
            "Eksik demo dosyaları: {files}. `.venv/bin/python app/train_final_model.py` ve "
            "`.venv/bin/python app/train_demo_models.py` komutlarını bir kez çalıştırın "
            "(iki veri seti CSV'si de `data/` altında olmalı)."
        ),
        "intro": (
            "SDN-IoT trafiği için saldırı tespiti. Bir CICFlowMeter akış CSV'si yükleyin; "
            "model her akış için {n} sınıftan birini tahmin eder: {classes}."
        ),
        # Why v2?
        "why_v2_expander": "Neden v2? Eski CSV'de ve yeniden üretilen veride aynı saniye",
        "why_v2_missing": "`{path}` dosyasını oluşturmak için `.venv/bin/python app/train_demo_models.py` çalıştırın.",
        "why_v2_text": (
            "Eski CSV'de Bot, DDoS ve Prob satırlarının hepsi bozuk: kayıtlar Linux cooked (SLL) biçiminde ve "
            "CICFlowMeter IP başlığını 2 bayt erken okumuş. Bu yüzden adresler bozuk (ör. sonda `…192.168`), "
            "portlar ve Protocol 0, bayt sayıları da 0. v2 aynı kayıtları önce Ethernet biçimine çeviriyor ve "
            "aynı CICFlowMeter sürümünü (commit 844e3fa) çalıştırıyor. Bozuk satırlar akış akış eşleştirilemediği için "
            "tablo, bir sınıfın ilk bozuk satırını ve aynı saniyedeki aynı sınıftan yeniden üretilmiş akışları gösteriyor."
        ),
        "class_select": "Sınıf",
        "why_v2_no_bot": (
            "Bot için yeniden üretilmiş akış yok: Bot'un sadece SDN kontrolcüsü kayıtları var, bu yüzden v2'de yer almıyor."
        ),
        "why_v2_rows_note": "`rows_in_this_second`: eski CSV'de / v2'de o saniyede bu sınıftan kaç satır olduğu.",
        # Input
        "uploader": "Akış CSV'si (CICFlowMeter biçimi)",
        "info_final_model": (
            "**Final model** (verinin tamamıyla bir kez eğitildi). Bu dosya veri setinin kendisinden geliyorsa "
            "model bu akışları görmüştür ve aşağıdaki skor iyimserdir. Yeni trafik için (ör. Mininet) akışları, "
            "veri setini üreten sürüm olan CICFlowMeter 844e3fa ile çıkarın."
        ),
        "info_eval_model": (
            "**0. CV katının değerlendirme modeli.** Örnek akışlar, eğitiminde kullanılmayan oturumlardan geliyor; "
            "bu yüzden aşağıdaki skor eğitimde kullanılmayan veride ölçülmüş bir skor (eğitimde kullanılmayan tüm "
            "akışlarda macro F1: {score:.3f}; 3 katta: {cv})."
        ),
        "info_start": "Başlamak için bir CICFlowMeter CSV'si yükleyin.",
        # Cleaning
        "error_clean_columns": "Dosyada temizleme adımının beklediği sütunlar eksik: {error}",
        "error_feature_columns": "Dosyada {n} özellik sütunu eksik, örneğin: {examples}",
        "clean_caption": (
            "**{source}**: {read:,} akış okundu, temizlemede {removed:,} akış atıldı "
            "(NaN/inf değerli satırlar), {kept:,} akış tahmin edildi. "
            "Negatif süre/IAT değerleri atılmıyor, 0'a çekiliyor."
        ),
        "warning_empty": "Temizlemeden sonra hiç akış kalmadı.",
        # Summary
        "metric_flows": "Akış",
        "metric_attacks": "Saldırı tahmini",
        "metric_time": "Tahmin süresi",
        "metric_per_flow": "Akış başına",
        "predicted_classes": "Tahmin edilen sınıflar",
        "metric_accuracy": "Doğruluk (accuracy)",
        "metric_macro_f1": "Macro F1",
        "metric_accuracy_4class": "Doğruluk (4 sınıf, Bot satırları hariç)",
        "metric_macro_f1_4class": "Macro F1 (4 sınıf, Bot satırları hariç)",
        "metric_recall_for": "{label} için doğru bulma oranı (recall)",
        "metric_top_pred": "En sık verilen cevap",
        "caption_single_class": "Bu dosyada tek bir gerçek sınıf var ({label}); macro F1 ve vaat edilen skorla fark birden çok sınıf gerektirdiği için gösterilmiyor. Ana sayı, akışların {label} olarak bulunan payı.",
        "no_true_labels": "Gerçek etiket yok",
        "no_label_text": "Dosyada `Label` sütunu yok, bu yüzden sadece tahminler gösteriliyor.",
        # Per-flow table
        "per_flow": "Akış başına tahminler",
        "attacks_only": "Sadece saldırı tahminlerini göster",
        "download": "Tahminleri CSV olarak indir",
        "capture_complete": "tam",
        "capture_incomplete": "eksik",
        # Sekmeler (WP-R6)
        "leak_note_v1_random": "bu örnek satırların %81,3'ü onun eğitim verisinde de var",
        "clean_caption_old": (
            "**{source}**: {read:,} akış okundu, eski temizlemede {removed:,} akış atıldı "
            "(NaN/inf değerli ya da süresi negatif satırlar), {kept:,} akış tahmin edildi. "
            "Diğer negatif değerler, ilk modelin eğitimindeki gibi olduğu gibi kalıyor."
        ),
        "tab_story": "1. Hikâye",
        "tab_try": "2. Modeli dene",
        "tab_compare": "3. Üç modeli karşılaştır",
        # Sekme 1: Hikâye
        "story_intro": (
            "Skorun adım adım nasıl değiştiği: ilk model, dürüst ölçüm, yeniden üretilen veri ve modellerin hiç "
            "görmediği bir ağda test. Aşağıdaki bütün sayılar `reports/` altındaki sonuç dosyalarından okunuyor."
        ),
        "story_na": "yok",
        "app_subtitle": "SDN-IoT trafiğinde saldırı tespiti ve her modelin skorunun hiç görmediği veride ne kadar tuttuğu.",
        "lang_label": "Language / Dil",
        "theme_label": "Tema",
        "theme_light": "Açık",
        "theme_dark": "Koyu",
        "mark_good": "Bulundu",
        "mark_weak": "Kısmen",
        "mark_missed": "Kaçırıldı",
        "model_tiny_v1_random": "① 80/20",
        "model_tiny_v1": "② v1 final",
        "model_tiny_v2": "③ v2 final",
        "story_bot_label": "Botnet kaydı:",
        "mark_no_class": "Böyle bir sınıf yok",
        "col_result": "Sonuç",
        "note_label": "Not:",
        "scope_4class": "Bot satırları hariç, 4 sınıf",
        "scope_all": "dosyadaki tüm sınıflar",
        "cmp_col_scope": "Ölçülen sınıflar",
        "cmp_col_f1_all": "Bot satırlarıyla macro F1",
        "metric_f1_all": "Bot satırlarıyla macro F1 (yanlış sayılarak)",
        "cmp_change_4class": "{model}: vaat edilen {claimed:.3f}, Bot satırları hariç 4 sınıfta ölçülen {measured:.3f} ({gap:+.3f}).",
        "summary_no_class": "Bu modelde **{label}** sınıfı yok; bu akışlara şunu dedi: {said}.",
        "scores_scope_4class": "Vaadi gibi, Bot satırları hariç 4 sınıf üzerinden ölçüldü ({n:,} akış).",
        "chart_count": "Akış",
        "story_bot_line": (
            "İkinci Mininet kaydı ({flows:,} akış, 5 sınıf, bu demoda ölçüldü): macro F1 "
            "① {f1} · ② {f2} · ③ {f3} (③ vaadi gibi Bot satırları hariç 4 sınıfta). Botnet akışlarının "
            "① %{b1_pct:.0f}'ini, ② %{b2_pct:.0f}'ini buldu; v2'de Botnet sınıfı yok."
        ),
        "story_chart_title": "Vaat edilen ve ölçülen macro F1",
        "chart_promised": "seçilirken vaat edilen",
        "chart_measured": "Mininet karışık kayıtta ölçülen",
        "story_step1_title": "① İlk model",
        "story_step1_method": "Rastgele 80/20 bölme, ayarlanmış Random Forest, eski veri (5 sınıf) · macro F1, tek bölme",
        "story_step1_metric": "Macro F1 (tek rastgele bölme)",
        "story_step1_why": (
            "Aynı kayıt oturumunun akışları hem eğitimde hem testteydi; model saldırıyı değil oturumu tanıyabiliyordu. "
            "Skor şişik."
        ),
        "story_step2_title": "② Dürüst ölçüm",
        "story_step2_method": "Oturum gruplu 3 katlı CV, LightGBM, eski veri (5 sınıf) · macro F1, ortalama ± std",
        "story_step2_metric": "Macro F1 (gruplu CV, ortalama ± std)",
        "story_step2_why": (
            "Oturumlar bütün olarak dışarıda tutuluyor, sızıntı kalkıyor (aynı kurulumda rastgele CV: {random}). "
            "Eski CSV'de Bot, DDoS ve Probe satırlarının hepsi bozuk; bu yüzden Bot ile DDoS zor ayrılıyor."
        ),
        "story_step3_title": "③ Veriyi düzelttik (v2)",
        "story_step3_method": "Orijinal PCAP'ler CICFlowMeter 844e3fa ile yeniden çevrildi (4 sınıf, Bot yok) · macro F1, ortalama ± std",
        "story_step3_metric": "Macro F1 (gruplu CV, ortalama ± std)",
        "story_step3_why": (
            "Bozuk satır yok: bayt, bayrak ve port bilgisi geri geldi. Aynı 4 sınıfta eski veri {old4} veriyor; "
            "karşılaştırma {old4} → bu skor."
        ),
        "story_step3_detail": "③. adımın ayrıntısı: eski CSV'de ve yeniden üretilen veride aynı saniye",
        "story_step4_title": "④ Gerçek ağ testi",
        "story_step4_method": "Mininet karışık kayıt (normal trafik ve saldırılar birlikte), eğitimde hiç kullanılmadı · macro F1",
        "story_step4_metric": "Macro F1: ① / ② / ③",
        "story_step4_why": (
            "Eski veriyle eğitilen iki model, seçim yöntemi ne olursa olsun benzer skor alıyor; en büyük kazanç "
            "yeniden üretilen veriden geliyor. DDoS notu: v2, DDoS'u 32 baytlık SYN yüküyle buluyor ({d32}), "
            "yük olmadan bulamıyor ({d0})."
        ),
        "story_sources": (
            "Kaynaklar: ① reports/results_strong.csv · ② reports/results_final.csv · ③ reports/v2/results_v2.csv · "
            "④ reports/results_mininet.csv (①'in Mininet skoru bu demoda ölçülüyor)."
        ),
        "story_promised_title": "Vaat edilen ve modelin hiç görmediği bir ağda ölçülen",
        "story_col_model": "Model",
        "story_col_selected": "Seçim yöntemi",
        "story_col_promised": "Vaat edilen macro F1",
        "story_col_measured": "Mininet karışık kayıt",
        "story_col_gap": "Fark",
        "story_selected_v1_random": "rastgele 80/20 bölme",
        "story_selected_v1": "oturum gruplu CV",
        "story_selected_v2": "oturum gruplu CV",
        "story_promised_caption": (
            "Vaat edilen: modelin seçilirken gösterdiği skor. Mininet: kendi karışık kaydımızdaki skor; 4 sınıf, "
            "tek kayıt (CV değil). ①'in Mininet skoru bu demoda ölçülüyor; ② ve ③ reports/results_mininet.csv'den."
        ),
        "story_first_missing": "①'in Mininet skoru: yok, çünkü data/mininet/mixed_labeled.csv bu bilgisayarda yok.",
        "story_lim_title": "Sınırlılıklar",
        "story_lim_bot": "v2'de Bot sınıfı yok: Bot oturumları sadece SDN kontrolcü kayıtlarında var.",
        "story_lim_capture": (
            "v2 skorunun bir kısmı saldırıdan değil, kaydın alındığı noktayı (tam / eksik kayıt) tanımaktan "
            "geliyor olabilir."
        ),
        "story_lim_ddos": (
            "Veri setinde her DDoS akışında 32 baytlık SYN yükü var; Mininet'te v2 DDoS'u sadece bu yük varken "
            "buluyor. DDoS skoru saldırı aracının ayarına bağlı."
        ),
        "story_lim_folds": (
            "Skor kat atamasına bağlı: oturumların katlara {count} farklı karıştırılmış atamasında v1 final modeli "
            "{score} alıyor (aralık {low}–{high})."
        ),
        "story_lim_folds_plain": "Skor, oturumların katlara nasıl atandığına bağlı.",
        "story_lim_mininet": "Mininet testi küçük bir sanal ağda alınmış tek bir kayıt; çapraz doğrulama değil.",
        "story_try_it": "Kendin dene: 2. sekmede tek model, 3. sekmede üç model yan yana.",
        # Model seçimi
        "model_radio": "Model",
        "model_title_v1_random": "① İlk model: rastgele 80/20 bölme, ayarlanmış Random Forest (eski veri, 5 sınıf)",
        "model_title_v1": "② v1 final: oturum gruplu CV, LightGBM (eski veri, 5 sınıf)",
        "model_title_v2": "③ v2 final: oturum gruplu CV, LightGBM (yeniden üretilen veri, 4 sınıf)",
        "model_info_expander": "Bu model hakkında",
        "panel_model_rf": "Model: ayarlanmış Random Forest, {features} özellik, eski temizleme (negatif değerler 0'a çekilmiyor)",
        "info_selected_by": "Seçim yöntemi: **{how}**",
        "info_claimed": "Seçilirken vaat ettiği skor: macro F1 **{f1}**",
        "info_claimed_acc": ", doğruluk **{acc}**",
        "method_random": "tek bir rastgele 80/20 bölme",
        "method_grouped": "oturum gruplu 3 katlı CV",
        "info_use_sample_eval": "Veri seti örneği → 0. CV katının değerlendirme modeli (örnek oturumlar eğitiminde yoktu)",
        "info_use_sample_self": "Veri seti örneği → modelin kendisi (bu model için kat modeli yok)",
        "info_use_other": "Mininet dosyaları ve yüklenen dosyalar → verinin tamamıyla eğitilmiş final model",
        # Test verisi seçimi
        "data_radio": "Test verisi",
        "data_missing_suffix": " (henüz yok)",
        "data_missing_info": (
            "Bu dosya henüz burada değil: `{path}`. Doğukan'dan gelecek (Faz 7c). "
            "Dosyayı bu adla `data/mininet/` klasörüne koyup sayfayı yenileyin."
        ),
        "data_hash_mismatch": "`{path}` dosyası beklenen SHA-256 ile eşleşmiyor; kullanılmıyor.",
        "info_first_model_file": (
            "**İlk model** (eski verinin rastgele %80'iyle bir kez eğitildi). Mininet akışları eğitiminde hiç yoktu."
        ),
        # Uyarılar
        "warn_leak": (
            "**Sızıntı:** bu model rastgele 80/20 bölmeyle seçildi ve {note}. Bu yüzden aşağıdaki skor "
            "iyimser. Aynı modelin Mininet dosyalarındaki skoruyla karşılaştırın."
        ),
        "warn_v2_bot": (
            "v2'de Botnet sınıfı yok. Skoru ve vaatten farkı, vaadi gibi diğer 4 sınıf üzerinden (Bot satırları "
            "hariç) hesaplanıyor; her Bot akışını yanlış sayınca çıkan düşük skor “Bot satırlarıyla” diye gösteriliyor."
        ),
        "warn_d32": (
            "`ddos_d32` aşaması, veri setindeki DDoS aracının ayarını taklit ediyor (32 baytlık SYN yükü). "
            "`ddos_d0` ile karşılaştırın: aynı saldırı, yük olmadan."
        ),
        # Skorlar
        "scores_header": "Bu dosyadaki skor",
        "metric_claimed": "Vaat edilen macro F1 ({how})",
        "metric_claimed_acc": "Vaat edilen doğruluk",
        "delta_vs_claimed": "vaat edilene göre {gap:+.3f}",
        "how_random_short": "rastgele 80/20",
        "how_grouped_short": "gruplu CV",
        "four_class_header": "Bot satırları olmadan (4 sınıf, {n:,} akış)",
        # Düz dilde özet
        "summary_header": "Kısaca",
        "summary_overall": "Doğru etiketlenen akış oranı: **%{acc_pct:.0f}** (macro F1 {f1:.3f}).",
        "summary_best": "En iyi tanıdığı sınıf **{label}**: bu akışlarda bulma oranı %{recall_pct:.0f}.",
        "summary_missed": "**{labels}** akışlarının çoğunu kaçırdı (bulma oranı < %{limit_pct:.0f}).",
        "summary_none_missed": "Her sınıfı en az kısmen buldu (her sınıfta bulma oranı ≥ %{limit_pct:.0f}).",
        "summary_false_alarm": "Normal (Benign) akışlarda yanlış alarm oranı: **%{share_pct:.0f}**.",
        # Aşama tablosu
        "phase_header": "Aşama aşama",
        "single_caption": (
            "Her satır, içinde sadece bu trafik olan bir kayıt; bu yüzden her akış senaryonun sınıfını alıyor. "
            "Her hücre: beklenen sınıf olarak bulunan akış payı · sonuç, ardından modelin en sık verdiği cevap. "
            "Bulundu: akışların en az %{good_pct:.0f}'i; kısmen: %{weak_pct:.0f}–%{good_pct:.0f}; kaçırıldı: %{weak_pct:.0f}'in altı."
        ),
        "phase_caption": (
            "Saldırı aşamalarında sadece saldırı akışları sayılıyor; aynı anda akan normal trafik dışarıda bırakılıyor. "
            "Bulundu: akışların en az %{good_pct:.0f}'i; kısmen: %{weak_pct:.0f}–%{good_pct:.0f}; kaçırıldı: %{weak_pct:.0f}'in altı."
        ),
        "col_phase": "Aşama",
        "col_expected": "Beklenen",
        "col_flows": "Akış",
        "col_recall": "Bulunan",
        "col_mark": " ",
        "col_said": "Modelin dediği",
        "summary_missed_phases": "Şu aşamalarda saldırı akışlarının çoğunu kaçırdı: **{phases}** (bulma oranı < %{limit_pct:.0f}).",
        # Karşılaştırma sekmesi (adım 5)
        "model_short_v1_random": "① İlk model (80/20)",
        "model_short_v1": "② v1 final",
        "model_short_v2": "③ v2 final",
        "cmp_intro": (
            "Aynı test verisi, üç model. Her model, seçilirken vaat ettiği skorla ve burada aldığı skorla "
            "birlikte gösteriliyor."
        ),
        "cmp_running": "Üç model çalıştırılıyor…",
        "cmp_error_columns": "{model}: dosyada bu modelin ihtiyaç duyduğu sütunlar eksik: {error}",
        "cmp_scores_header": "Vaat edilen ve ölçülen",
        "cmp_col_model": "Model",
        "cmp_col_how": "Seçim yöntemi",
        "cmp_col_flows": "Akış",
        "cmp_col_claimed": "Vaat edilen macro F1",
        "cmp_col_gap": "Vaatten fark",
        "cmp_col_acc4": "Bot olmadan doğruluk",
        "cmp_col_f1_4": "Bot olmadan macro F1",
        "cmp_col_class": "Sınıf",
        "cmp_no_class": "bu sınıf yok",
        "cmp_chart_header": "Macro F1: vaat edilen ve ölçülen",
        "cmp_bar_claimed": "seçilirken vaat edilen",
        "cmp_bar_measured": "bu dosyada ölçülen",
        "cmp_best": "Bu dosyada en iyi skoru **{model}** alıyor (macro F1 {f1:.3f}).",
        "cmp_change": "{model}: vaat edilen {claimed:.3f}, ölçülen {measured:.3f} ({gap:+.3f}).",
        "cmp_sample_note": (
            "Veri seti örneği: her model kendi veri setinin örneğinde sınanıyor (v1 modelleri eski verinin "
            "oturumlarında, v2 yeniden üretilen verinin oturumlarında); yani üç model aynı satırlara bakmıyor."
        ),
        "cmp_no_labels": "Dosyada gerçek etiket yok: sadece her sınıfın tahmin edilme oranı gösteriliyor.",
        # Tek senaryolu kayıtlar (Faz 7)
        "scenario_select": "Senaryo",
        "single_label_note": "Etiket kaydın senaryosundan geliyor: kayıtta yalnızca bu trafik vardı.",
        "single_headline": "Bu akışların **%{found_pct:.0f}** kadarını beklenen sınıf olan **{label}** olarak "
                           "buldu; en sık verdiği cevaplar: {said}.",
        "single_header": "Tek senaryolar × üç model",
        "single_intro": (
            "Her satır, içinde tek tür trafik olan bir kayıt. Her hücrede: modelin akışların ne kadarını beklenen "
            "sınıfa koyduğu, bunun etiketi ve modelin en çok verdiği cevap."
        ),
        "single_col_scenario": "Senaryo",
        "single_running": "Üç model sekiz kayıtta çalışıyor (ilk seferde yaklaşık 30 saniyeye kadar sürer)…",
        "single_takeaway": (
            "{model}: **{plain}** kaydında (boş SYN) akışların %{plain_pct:.0f} kadarını DDoS buldu, çoğuna "
            "{plain_said} dedi; **{payload}** kaydında (32 bayt SYN yükü) %{payload_pct:.0f}. İki kayıt arasındaki "
            "tek fark bu yük."
        ),
        # Grafikler
        "recall_header": "Sınıf başına bulunan oran (recall)",
        "confusion_header": "Confusion matrix",
        "axis_true": "Gerçek sınıf",
        "axis_pred": "Tahmin edilen sınıf",
    },
}


def fmt(value, spec, lang):
    """Formats one number (or a number text like "0.499 ± 0.052") for lang.

    English keeps Python's format; Turkish swaps the decimal and thousands separators (0,634 / 4.481).
    Other texts are returned unchanged.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return format(value, spec)
    if isinstance(value, str):
        text = value
        if lang == "tr" and NUMBER_TEXT.fullmatch(text.strip()):
            return text.translate(SWAP_SEPARATORS)
        return text
    text = format(value, spec)
    if lang == "tr":
        return text.translate(SWAP_SEPARATORS)
    return text


def t(key, lang, **values):
    """Returns the text for key in lang, filled with values; numbers go through fmt(), so Turkish uses commas.

    A key missing in lang falls back to English; a key missing in English raises KeyError.
    """
    if key in TEXTS.get(lang, {}):
        text = TEXTS[lang][key]
    else:
        text = TEXTS[DEFAULT_LANG][key]   # KeyError here means the key does not exist at all
    parts = []
    for literal, field, spec, conversion in string.Formatter().parse(text):
        parts.append(literal)
        if field is not None:
            parts.append(fmt(values[field], spec or "", lang))
    return "".join(parts)
