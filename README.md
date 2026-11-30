# IoTShield: Machine Learning-Based Intrusion Detection for SDN-IoT Networks

Course project for **SE3513 Introduction to Machine Learning**, Muğla Sıtkı Koçman University.

We test whether **classical machine learning models** can detect attacks in SDN-IoT network traffic on the ASEADOS-SDN-IoT dataset, in two settings:

- **Multi-class classification:** Benign, DoS, DDoS, Botnet, Probe (main task)
- **Binary classification:** Benign vs. Attack

While analysing the data we found that a large part of it was parsed incorrectly and that every attack was recorded in a few short sessions (see [Key findings](#key-findings) and [Known issues](#known-issues)). Most of the project therefore focuses on a **fair evaluation design** and on measuring **what the data can and cannot separate**.

We also build a small SDN network with **Mininet + Ryu**, generate our own traffic, and check how a trained model behaves on a different network.

> **Status:** Data analysis, cleaning, the shared evaluation code, all experiments and the final evaluation are done (see [Results](#results)). We also rebuilt the dataset from the original PCAP files (**v2**, see [Rebuilt dataset (v2)](#rebuilt-dataset-v2)). The Streamlit demo (v1 / v2 model selector) and the Mininet test (see [Mininet test](#mininet-test)) use the final models.

---

## Team

| Name | Main contributions |
| --- | --- |
| Doğukan Direksiz | Repository and shared setup; cleaning pipeline (`clean()`) and column lists; EDA, overlap and problem-formulation analyses; combined results table and final figures; Mininet + Ryu test (own SDN traffic, mixed captures with and without Bot); additional experiments |
| Berat Kaan Akcan | Random Forest and LightGBM models, class imbalance and tuning experiments; session-grouped cross-validation (`src/cv.py`); feature-set and final evaluation; rebuilt dataset (v2) from the original PCAPs; Streamlit demo (v1/v2) |
| Yaşar Kaki | Baseline models: Logistic Regression and Decision Tree (first version; re-run under grouped CV in the final repository); project report and presentation |
| Umut Şiar Demir | First version of the Streamlit demo; class-weight and probability-scaling experiment (first version); project report and presentation |

---

## Dataset

**ASEADOS-SDN-IoT** (Yasarathna & Le-Khac, 2026). It was collected from a hybrid SDN-IoT testbed with physical IoT devices (Raspberry Pi, Amazon Echo), virtual Mininet nodes, an ONOS controller and Open vSwitch.

- 457,044 labelled network flows, 83 flow features (extracted with CICFlowMeter)
- Labels in the CSV: `Benign`, `Dos`, `DDoS`, `Bot`, `Prob`
- Download: <https://aseados.ucd.ie/datasets/SDN-IoT/>
- Paper: <https://doi.org/10.1016/j.iot.2026.101891>

| Class | Flows (raw) | % | After `clean()` | Broken rows (`Protocol == 0`) |
| --- | --- | --- | --- | --- |
| Benign | 260,797 | 57.06 | 233,747 | 17.9% |
| DoS | 127,772 | 27.96 | 126,506 | 12.4% |
| DDoS | 51,465 | 11.26 | 50,269 | 100% |
| Botnet | 9,090 | 1.99 | 8,957 | 100% |
| Probe | 7,920 | 1.73 | 7,565 | 100% |
| **Total** | **457,044** | | **427,044** | **124,421 (29.1%)** |

⚠️ The CSV is **not** stored in this repository (231 MB). Download it (a copy is also in the submission archive `IoTShield_datasets.zip`) and save it as **`data/ASEADOS_SDN_IoT.csv`** (the notebooks and `src/config.py` expect this exact name).

⚠️ Label spellings in the CSV are `Dos` and `Prob` (not `DoS` / `Probe`). Use the constants in `src/config.py` instead of typing them.

---

## Key findings

All numbers come from the notebooks below. The main experiments and the baselines are collected in `reports/results_all.csv`; additional checks are in `reports/results_extra.csv` and `reports/v2/`.

- **Broken parsing (`01_EDA`, section 4).** 127,290 raw rows (27.9%) have `Protocol == 0`. In these rows the byte, header, flag, port and TCP-window fields are 0 / −1 (in 99.6–100% of the rows, depending on the column). All Bot, DDoS and Probe flows are broken, and so are 42,740 Benign and 16,075 DoS flows. "Zero bytes" is not the same as "broken": 44% of the zero-byte rows (`Flow Byts/s == 0`) are healthy.
- **Attacks were recorded in a few short sessions (`01_EDA`, section 5).** Bot has 3 sessions in 6 active minutes and DDoS has 4 sessions in 11 active minutes. DoS comes from two recording periods (2023 and 2025) with different traffic.
- **A random split inflates the score.** On the same rows, random 3-fold CV gives a macro F1 **0.15–0.21 higher** than session-grouped CV (LightGBM: 0.646 vs 0.499 with F_full, 0.630 vs 0.418 with F_timing).
- **Timing features still reveal broken rows.** With byte features removed, the timing features alone predict the broken flag with OOF AUC **0.998** (`01_EDA`, 8.4).
- **Bot and DDoS overlap in broken rows (`05_overlap`).** Duration alone gives the same Bot-vs-DDoS F1 as all 15 timing features (0.487 vs 0.495). Balancing only shifts the boundary (Bot recall 0.07 → 0.66, DDoS recall 0.95 → 0.58). Across sessions, Bot points have more DDoS than Bot neighbours.

---

## Method

### Cleaning: `src/preprocessing.clean(df, drop_duplicates=True)`

The notebooks, the experiments, the Streamlit demo and the Mininet test all call the same function. In this order, it:

1. Strips column names and creates `broken` (`Protocol == 0`) and `minute` (used for evaluation, not as features).
2. Drops ID / IP / port / `Protocol` / `Timestamp`, 14 constant columns and 3 exact duplicate columns.
3. Drops rows with inf / NaN (70 rows with duration 0). They are not filled with 0.
4. Clips negative duration / IAT values to 0. `Init Bwd Win Byts` is **not** clipped (−1 means "no information").
5. Removes duplicate rows (features + label). Conflicting rows (same features, different label) are **kept**, because they are removed only from training folds.
6. Adds `label_binary` (Benign = 0, attack = 1).

It returns the 59 feature columns (`FEATS`) plus `Label`, `label_binary`, `broken` and `minute`. All column lists (`FEATS`, `F_TIMING` (15), `F_FULL` (33), `ARTIFACT_COLS`, `TIMING_COLS`, `FEATURE_FAMILIES`) are fixed lists in `src/config.py`.

### Evaluation: `src/cv.py`

- **Session-grouped 3-fold CV** (`get_folds`). A session is a run of consecutive minutes of one class, and a session is never split between training and test. Each class's sessions are spread over the folds, so every class appears in every test fold. Every row is tested exactly once. There is no separate hold-out test set and no hyperparameter search.
- Every result is written by **`run_cv()`** as mean ± std over the folds and reported with three scores: **all rows**, **healthy subset** (Benign/DoS) and **broken subset** (5 classes).
- Samplers, scalers and PCA are fitted only on the training fold (`imblearn.pipeline.Pipeline`). Conflicting rows are dropped only from the training fold.
- The fixed experiment model is `LGBMClassifier(random_state=42, verbose=-1)` with default parameters. The experiments use **F_timing** as the main feature set, because it has no byte columns (consistent across experiments, closer to what Mininet traffic will look like), and **F_full** as the comparison set. The final evaluation then picks the best setup by the rules in `08_final_eval` (see [Results](#results)).

### Experiments

| Notebook | Question | Results file |
| --- | --- | --- |
| `01_eda_and_preprocessing` | What is wrong with the data, and how do we split it? | — |
| `03_models` | How do classical baselines (logistic regression, decision tree) score on the same folds? | `results_baseline.csv` |
| `04_imbalance` | Do sampling / class weights / threshold tuning help? (E0–E9) | `results_imbalance.csv` |
| `05_overlap` | Why can't broken Bot and DDoS be separated? | `results_overlap.csv` |
| `06_features` | Which feature families matter? (ablation A–G, binary task) | `results_features.csv` |
| `07_formulation` | Does a different problem setup help? (OvR/OvO, PCA, subset models, hierarchical, 4 classes) | `results_formulation.csv` |
| `08_final_eval` | Final comparison: selected setups with grouped and random CV, confusion matrices | `results_final.csv` |
| `09_final_figures` | Combined table and presentation figures | `results_all.csv`, `figures/final_*.png` |
| `10_additional_experiments` | Robustness checks: chance level, seeds, nested search, other model families, ensembles | `results_extra.csv` |

`notebooks/archive/` holds the first EDA and preprocessing notebooks. `03b` / `03c` are earlier experiments with the old random split, kept for reference only.

---

## Repository structure

```
iotshield/
├── data/          # dataset CSV (not in git)
├── notebooks/     # 01, 03–10 (see table above), 13 = Mininet test; v2/ = rebuilt dataset; archive/ = old notebooks
├── src/           # config.py (column lists), preprocessing.py (clean()), cv.py (folds, run_cv, metrics), features.py
├── models/        # saved models (.joblib, not in git)
├── app/           # Streamlit demo
├── mininet/       # topology and traffic scripts (separate Ryu env, see mininet/README.md)
├── reports/       # results_*.csv, results_all.csv, figures/; v2/ = rebuilt dataset results
├── requirements.txt
└── README.md
```

---

## Setup

Use **Python 3.11–3.14**. Package versions in `requirements.txt` are pinned.

**From the submission archive:** unzip `IoTShield.zip`, open the `IoTShield/` folder and skip the `git clone` line below. The trained models and the Mininet test files are already in place, so the demo runs without the dataset (see [Demo data and models](#demo-data-and-models)).

```bash
git clone https://github.com/<username>/iotshield.git
cd iotshield
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Then download the dataset CSV and save it as `data/ASEADOS_SDN_IoT.csv`.

### Run the demo with Docker

With Docker installed, the demo runs without a local Python setup. From the `IoTShield/` folder of the submission archive:

```bash
docker compose up --build
```

Then open <http://localhost:8501>. The first build downloads the Python image and installs the packages (a few minutes); later starts are fast. Stop it with `Ctrl+C`.

The image contains only the demo: `app/`, `src/`, `reports/`, the trained models in `models/` and the Mininet test files in `data/mininet/`. The notebooks are not run in the container, because they need the datasets; use the Python setup above for them.

## Running the experiments

Run the notebooks from the `notebooks/` folder (paths in `src/config.py` are relative to it). Each experiment notebook rewrites its own `reports/results_*.csv` from scratch, so it can be re-run safely.

```bash
# run one notebook end to end and save its outputs
jupyter nbconvert --to notebook --execute --inplace notebooks/04_imbalance.ipynb

# after the experiment notebooks: rebuild results_all.csv and the figures
jupyter nbconvert --to notebook --execute --inplace notebooks/09_final_figures.ipynb

# Streamlit demo: the model files are not in git, so build them once before the first start
# (not needed with the submission archive, which already contains them).
# Needs data/ASEADOS_SDN_IoT.csv and data/ASEADOS_SDN_IoT_v2.csv.
.venv/bin/python app/train_final_model.py   # models/final_lgbm.joblib (v1 final model)
.venv/bin/python app/train_demo_models.py   # models/demo_lgbm_v1.joblib, demo_lgbm_v2.joblib, final_lgbm_v2.joblib (~40 s)
streamlit run app/app.py
```

Both scripts keep a model file that already exists; pass `--force` to retrain and overwrite it. `app/train_demo_models.py` still rewrites the tracked files `app/samples/*.csv` and `app/demo_models.json` on every run. If only the model files were needed, these changes do not have to be committed.

### Demo data and models

The demo needs files that are not in git because of their size. The submission archive `IoTShield.zip` contains all of them at the paths below.

| Path | Used for |
| --- | --- |
| `models/best_model.joblib` (~196 MB) | Model ① "first model": the tuned Random Forest selected on a random 80/20 split (notebook `03b_strong_models`). Re-running that notebook is not guaranteed to give a byte-identical file. Check it with `sha256sum -c best_model.joblib.sha256` in `models/`. |
| `models/final_lgbm.joblib`, `models/final_lgbm_v2.joblib` | Final models ② and ③. They can also be built with the two scripts above. |
| `models/demo_lgbm_v1.joblib`, `models/demo_lgbm_v2.joblib` | Models trained without the held-out sessions, used for the dataset sample flows. Built by `app/train_demo_models.py`. |
| `data/mininet/mixed_labeled.csv` | Mininet mixed capture, 4 classes |
| `data/mininet/mixed_bot_labeled.csv` | Mininet mixed capture with Bot, 5 classes |
| `data/mininet/single/<scenario>.pcap_Flow.csv` (8 files) | Single-scenario recordings: `normal`, `probe`, `dos_slow`, `dos_slowbody`, `ddos_single`, `ddos_multi`, `ddos_multi_d32`, `ddos_multi_d64` |

The datasets are not needed by the demo. Because of the upload size limit, the original dataset and the rebuilt dataset (v2) are in a second archive, `IoTShield_datasets.zip`, with their own README (see [Dataset](#dataset) and [Rebuilt dataset (v2)](#rebuilt-dataset-v2)).

`app/test_data.json` stores the expected SHA-256 of every test file. When a file is missing or does not match its SHA-256, the demo marks that test data option as "not available yet" and does not use the file; selecting it shows where the file should go, or a SHA-256 warning. The other options keep working.

Compare model files by their predictions, not by their file hash: two LightGBM fits with the same recipe give identical predictions but not identical bytes.

Note: when LightGBM is trained on resampled or filtered data (for example ENN in E7), scores can change by about ±0.01 between runs because of multi-threaded histogram building. This is smaller than the fold-to-fold std.

---

## Results

Session-grouped 3-fold CV, macro F1 (mean ± std over folds). Every row of the tables below is in `reports/results_all.csv`, and the figures are in `reports/figures/final_*.png` (figure 6a: final table, 6b: confusion matrices).

### Final evaluation (`08_final_eval`)

| Setup | Task | Features | All rows | Healthy | Broken | Random CV (inflated) |
| --- | --- | --- | --- | --- | --- | --- |
| **Set B: LightGBM** (final 5-class model) | 5 classes | F_full | **0.499 ± 0.052** | 0.837 | 0.339 | 0.646 |
| E0: LightGBM (experiment reference) | 5 classes | F_timing | 0.418 ± 0.119 | 0.512 | 0.324 | 0.630 |
| E9: LightGBM + threshold tuning | 5 classes | F_timing | 0.430 ± 0.124 | 0.516 | 0.340 | 0.639 |
| Subset models, routed by `broken` ⚠️ | 5 classes | F_full / F_timing | 0.504 ± 0.045 | 0.842 | 0.343 | 0.650 |
| Bot + DDoS merged | 4 classes | F_timing | 0.533 ± 0.144 | 0.522 | 0.410 | 0.786 |
| Binary, LightGBM | Benign vs. Attack | F_full | 0.817 ± 0.058 | 0.840 | 0.653 | 0.931 |

- **Final 5-class model: Set B (LightGBM, F_full).** Set B, the feature sets A and G, subset routing and E9 are all within 0.01 of each other on the broken subset. Set B was chosen because it is a single model with no extra step and does not use the `broken` flag.
- ⚠️ The subset model routes rows by the `broken` flag, which is a recording artifact and may be meaningless on real traffic. Its gain over E0 also comes almost entirely from using F_full on healthy rows (a single F_full model scores 0.499).
- Rows with a different task (4 classes, binary) are not comparable with the 5-class rows.
- **Where the final model fails** (figure 6b, row-normalised):
  - Healthy rows: 37% of DoS flows are predicted as Benign.
  - Broken rows: 86% of Bot flows are predicted as DDoS (only 3% correct), and 50% of broken DoS flows are predicted as DDoS.
- **The drop from earlier results comes from the evaluation, not the model.** Our first notebooks reported about 0.65 (5 classes) and 0.93 (binary) for LightGBM from a single random split. With random CV, Set B gives almost the same (0.646 / 0.931). With session-grouped CV it gives 0.499 / 0.817.
- **The score depends on the fold assignment.** Over 10 shuffled session-to-fold assignments, the same model scores 0.467 ± 0.035 (0.378–0.494); the default assignment (0.499) is above all ten (`notebooks/v2/02_rule_checks.ipynb`).
- Prediction time is roughly 0.0004–0.002 ms per flow (batch prediction). It depends on machine load, so treat it as an order of magnitude.

### Other experiments

| Setup (5 classes, F_timing unless noted) | All rows | Healthy | Broken |
| --- | --- | --- | --- |
| Logistic regression (log1p + scaling) | 0.352 ± 0.057 | 0.581 | 0.254 |
| Logistic regression (log1p + scaling), F_full | 0.424 ± 0.033 | 0.804 | 0.278 |
| Decision tree, F_full | 0.422 ± 0.049 | 0.640 | 0.307 |
| Logistic regression (log1p + scaling), F_full, binary task | 0.779 ± 0.028 | 0.805 | 0.580 |
| Decision tree, F_full, binary task | 0.733 ± 0.117 | 0.693 | 0.603 |
| Hierarchical (Benign/Attack → type) | 0.423 ± 0.117 | 0.521 | 0.327 |
| Only `Flow Duration` | 0.258 ± 0.038 | 0.512 | 0.189 |

Without an imbalance method (`sampler = none`), Bot recall is at most 0.042 in every 5-class LightGBM setup, because most Bot flows are predicted as DDoS. Class weights and oversampling (E1, E3–E6) raise Bot recall to 0.52–0.67, but they lower DDoS recall to 0.33–0.41, so the macro F1 does not improve.

---

## Rebuilt dataset (v2)

**What it is.** `data/ASEADOS_SDN_IoT_v2.csv` is the dataset rebuilt from the published PCAPs: 1,385,192 flows, 4 classes
(Benign, Dos, DDoS, Prob), the 84 original columns plus 4 meta columns (`source_file`, `source_linktype`, `capture_complete`, `session`)
that are never used as features. It is not in git (776 MB). It is submitted in a separate archive, `IoTShield_datasets.zip`:
unzip it into `data/` and check it with `sha256sum -c ASEADOS_SDN_IoT_v2.csv.sha256`.

**Why it was rebuilt.** In the original CSV, 127,290 rows (all Bot, DDoS and Prob rows) have `Protocol == 0` and zeros in the byte, port
and flag columns. We traced this to captures in "Linux cooked capture" format (SLL/SLL2): CICFlowMeter reads them as Ethernet and reads
the IP header 2 bytes too early.

**How it was rebuilt.**
- The tool that produced the original CSV was identified: CICFlowMeter-4.0, `ahlashkari/CICFlowMeter` commit `844e3fa` (Java 8, `TZ=UTC`).
  It reproduces the original healthy rows column by column (77/77 columns on ~60k compared rows).
- SLL captures were converted to Ethernet with `tcprewrite --dlt=enet` (checked packet by packet: lossless) and then converted with the
  same CICFlowMeter version. Controller captures, loopback traffic and a few other groups of flows were set aside (not deleted).
- Scripts: `scripts/pcap/`; evaluation notebooks: `notebooks/v2/`; result tables and figures: `reports/v2/`.

**Main results** (session-grouped 3-fold CV, LightGBM with default parameters, F_FULL):

| | Old data, 5 classes | Old data, 4 classes (no Bot) | v2, 4 classes |
|---|---|---|---|
| Macro F1 | 0.499 ± 0.052 | 0.628 ± 0.064 | 0.876 ± 0.107 |

On the same folds and features, the 4-class old data (without Bot) scores 0.628 and v2 scores 0.876; 5-class and 4-class scores are not directly comparable. Part of this difference may come from the capture point (see Limitations).
Logistic regression and a decision tree also score higher on v2 (0.763 and 0.881). On these folds the decision tree and LightGBM
differ by less than one fold standard deviation.

**Limitations.**
- **No Bot class:** Bot traffic exists only as SDN controller captures; flows extracted from the controller messages differed from all
  other classes, so Bot was left out of v2.
- **Capture point:** some captures miss most of the other side's packets (`capture_complete = eksik`), and this overlaps with the classes.
  The features predict this flag with AUC 0.986, so v2 results are reported as all / complete / incomplete capture.
  A model trained only on complete captures scores 0.44 ± 0.22 macro F1 on the incomplete captures (0.93 with the normal model on
  the same rows; `notebooks/v2/01_v2_eval.ipynb`, section 7), so part of the v2 score may come from recognising the capture point.
- **CICFlowMeter 844e3fa direction bug:** the first packet of every flow is counted as backward (`Init Fwd Win Byts` is always -1).
  This affects the old data and v2 in the same way (`notebooks/v2/06_init_bwd_win.ipynb`).
- **DDoS signature:** every DDoS SYN in v2 carries a 32-byte payload, and no other class has it. In the Mininet test the v2 model
  recognised DDoS only when our hping3 traffic carried a SYN payload (recall 0 without it, 1.0 with 32 or 64 bytes;
  `notebooks/13_mininet_test.ipynb`). In this test, the high DDoS score in CV appears to depend on how the attack tool was set up.
- Few sessions per class (DDoS: 3), so scores move with the fold assignment (10 assignments on v2: 0.773–0.941).

---

## Mininet test

We built a small SDN network (Mininet, Open vSwitch, Ryu `simple_switch_13`; h1 = victim, h2–h4 = clients / attackers), recorded one PCAP per scenario
and tested both final models on it: **v1** (Set B, trained on the original data, 5 classes) and **v2** (same recipe on the rebuilt v2 data, 4 classes, no Bot).
This is **not cross-validation**: the models are trained on the whole dataset and tested on our own captures, so the numbers hold for these captures only.
Details: `notebooks/13_mininet_test.ipynb`, `reports/results_mininet.csv`, setup in `mininet/README.md`.

- **Labels** were fixed before looking at the results, by the tool used for each class in the dataset: `hping3` SYN flood → DDoS (from 1 host and from 3 hosts),
  `slowhttptest` slowloris and slow body → Dos, `nmap` SYN scan → Prob, `wget` + `iperf` → Benign. All captures are Ethernet and complete (both directions seen).
- **Flows are made with the dataset's own tool**, Java CICFlowMeter commit `844e3fa`. On a dataset PCAP it reproduces the original rows (783 flows, 77/77 columns).

Recall of the expected class (Java 844e3fa flows, 6 main scenarios):

| Scenario (expected) | Flows | v1 | v2 |
| --- | --- | --- | --- |
| normal (Benign) | 124 | 1.00 | 0.75 |
| ddos_single / ddos_multi (DDoS) | 65,536 / 118,121 | 0 / 0 | 0 / 0 |
| dos_slow / dos_slowbody (Dos) | 259 / 262 | 0.88 / 0.88 | 0.87 / 0.86 |
| probe (Prob) | 909 | 0.00 | 0.99 |
| **macro F1** (4 classes in the test) | 185,211 | 0.233 | 0.228 |
| **binary macro F1** | | 0.003 | 0.416 |

- **The flow tool changes the result.** The same PCAPs converted with the Python `cicflowmeter` give macro F1 0.076 (v1) and 0.099 (v2).
  Java 844e3fa counts the first packet of every flow as backward (a bug that is also in the dataset); Python does not, so forward/backward columns differ.
- **Neither model predicted DDoS for our SYN floods.** v1 called them Benign; all DDoS rows in its training data are broken rows.
  For v2, the column that pushed the DDoS score down most was `TotLen Bwd Pkts`: in v2 it is exactly 32 in 100% of DDoS flows and in no other class,
  because every attack SYN in the dataset carries a 32-byte payload and 844e3fa counts that SYN as backward. Our `hping3` SYNs had no payload.
- **Direct test:** the same multi-host flood with `hping3 -d 32` (32-byte payload) raised v2's DDoS recall from 0 to 1.00; `-d 64` also gave 1.00.
  Setting only the duration / IAT columns to the dataset's DDoS medians changed nothing (0 → 0). In this test, v2 recognises DDoS by the SYN payload of the attack tool.
- **Mixed capture:** one 4-minute PCAP with normal traffic the whole time and the attacks one after another (separate attacker hosts, rate-limited SYNs),
  labelled by IP and time with rules written before the results (4,481 flows; `mininet/README.md`, notebook 13 section 13).
  Macro F1 0.264 (v1) and 0.634 (v2). v2 detected the 32-byte-payload SYNs (recall 1.00, as in the separate capture) and missed the 0-byte ones (0.00);
  Dos recall was lower than in the separate captures (about 0.5); most of the missed Dos flows were very short flows at the moment the attack stopped.
  The labelled CSV can be uploaded to the Streamlit demo to see the same scores.
- Limitations: the normal capture is small and uniform (124 flows), Dos and Prob have a few hundred flows each, and the network is 1 switch, 4 hosts, 10 Mbit/s.

---

## Known issues

These points update the "Known issues" and data-split parts of our proposal.

1. **Broken parsing.** 27.9% of the raw rows (`Protocol == 0`) were parsed incorrectly by CICFlowMeter in some recording sessions. Byte, header, flag, port and window fields are 0 / −1, and IP addresses look as if their 16-bit halves were swapped. The cause was later traced in the published PCAPs: these sessions were recorded as Linux cooked captures (SLL), and CICFlowMeter read them as Ethernet, 2 bytes off (see [Rebuilt dataset (v2)](#rebuilt-dataset-v2)). All Bot, DDoS and Probe flows are affected. Byte features therefore act as a "broken?" flag, and even timing features predict the flag (AUC 0.998). We report every score on all rows, the healthy subset and the broken subset.
2. **Session mixing.** Each attack was recorded in a few short sessions (Bot: 3 sessions, DDoS: 4). A random split puts flows of the same session in both training and test and inflates macro F1 by 0.15–0.21. DoS comes from two recording periods (2023 and 2025), and one 2025 session alone has 93,313 rows, so DoS results depend on the fold.
3. **Conflicting labels.** Some rows have identical features but different labels (7,951 rows in the F_timing space after `clean()`). This sets an upper bound on accuracy. These rows are removed only from training folds, never from test folds.
4. **Split.** The stratified 80/20 train/test split in the proposal is replaced by **session-grouped 3-fold cross-validation** (`src/cv.get_folds`). Results are reported as mean ± std, with no separate test set and no hyperparameter search.

---

## Citation and license

The dataset is published under **CC BY 4.0**. If you use it, cite:

> T. L. Yasarathna and N.-A. Le-Khac, "ASEADOS-SDN-IoT: A novel SDN-IoT network intrusion detection dataset and framework," *Internet of Things*, 2026. https://doi.org/10.1016/j.iot.2026.101891

This repository contains course project code only. The dataset belongs to its authors.
