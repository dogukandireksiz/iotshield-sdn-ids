# Mininet + Ryu test

Goal: train on ASEADOS-SDN-IoT, test on our own SDN traffic, and measure the drop (domain shift).
Evaluation notebook: `notebooks/13_mininet_test.ipynb` (v1 and v2 models, Java and Python flows); results in
`reports/results_mininet.csv`.

## Environment

Separate environments. None of them is the main `.venv`.

| What | Where | Versions |
| --- | --- | --- |
| Mininet, Open vSwitch, `hping3`, `nmap`, `slowhttptest`, `tcpdump`, `ethtool`, `tshark` | system (Ubuntu VM), `sudo apt install ...` | from apt |
| Ryu controller | `~/ryu-env` | Python 3.8, `ryu==4.34`, `eventlet==0.30.2` |
| **Java CICFlowMeter 844e3fa** (main flow tool) | `~/tools/cicflowmeter-844e3fa/` | `openjdk-8-jre-headless`, `libpcap-dev` |
| Python cicflowmeter (comparison only) | `~/cicflow-env` | Python 3.14, `cicflowmeter==0.4.2`, `scapy==2.8.0` |

**Java 844e3fa** (`ahlashkari/CICFlowMeter` commit `844e3fa`) is the tool that built the dataset (v1 clean rows and all of v2).
The models are trained on its output, so test flows are made with it too. A compiled package is shared within the team
(`cicflowmeter-844e3fa.tar.gz` + `.sha256`); unpack it to `~/tools`. The wrapper `cfm` sets `TZ=UTC`,
`JAVA_HOME` (Java 8; newer Java was not tested) and `-Dlog4j2.formatMsgNoLookups=true` (the package ships log4j-core 2.11.0;
the tool runs offline on our own PCAPs, the flag is an extra precaution and does not change the output).
Smoke test: `data/h3-normal.pcap` → 783 flows, same values as the original dataset rows (77/77 columns).

```bash
python3.8 -m venv ~/ryu-env
~/ryu-env/bin/pip install ryu==4.34 eventlet==0.30.2

python3 -m venv ~/cicflow-env
~/cicflow-env/bin/pip install cicflowmeter==0.4.2 scapy==2.8.0
```

> **Keep `cicflowmeter==0.4.2`.** `pcap_to_csv.py` replaces some of its internal functions at runtime.
> Another version may have different internals, and the patch could silently do the wrong thing.
> After any change, run `check_flows.py` and make sure all checks pass.

## Rules

- Attack tools (`hping3`, `nmap`) are run **only inside Mininet**, never on a school or home network.
- Record normal and attack traffic to **separate** PCAP files, so labelling is easy (one scenario = one label).
- Capture on `h1-eth0` (Ethernet). **Never use `tcpdump -i any`**: that writes Linux cooked (SLL) captures, and
  CICFlowMeter reads them 2 bytes off (Protocol 0, bytes/ports/flags 0) — the same damage as the broken rows in the dataset.
- PCAP and CSV files are gitignored. Keep them on your own machine.

## Pipeline

Topology (`topology.py`): one OVS switch `s1` (OpenFlow 1.3), 10 Mbit/s links,
h1 `10.0.0.1` server / victim, h2 and h3 normal clients, h4 attacker.

```bash
# 1. Start the controller (separate terminal, keep it running)
source ~/ryu-env/bin/activate
ryu-manager ryu.app.simple_switch_13

# 2. Capture one scenario per PCAP -> mininet/captures/<scenario>.pcap  (run `sudo mn -c` between runs)
cd mininet
sudo python3 run_capture.py --scenario normal       --duration 120  # h2 wget + h3 iperf          -> Benign
sudo python3 run_capture.py --scenario ddos_single  --duration 10   # h4 hping3 SYN flood          -> DDoS
sudo python3 run_capture.py --scenario ddos_multi   --duration 10   # h2+h3+h4 hping3 SYN flood    -> DDoS
sudo python3 run_capture.py --scenario ddos_multi_d32 --duration 10 # same, hping3 -d 32 (32-byte SYN payload) -> DDoS
sudo python3 run_capture.py --scenario ddos_multi_d64 --duration 10 # same, hping3 -d 64 (control)              -> DDoS
sudo python3 run_capture.py --scenario dos_slow     --duration 120  # h4 slowhttptest -H (slowloris) -> Dos
sudo python3 run_capture.py --scenario dos_slowbody --duration 120  # h4 slowhttptest -B (slow body)  -> Dos
sudo python3 run_capture.py --scenario probe        --duration 30   # h4 nmap SYN scan             -> Prob
cd ..

# 3. Python flows for the comparison -> mininet/captures/flows_python/<scenario>.csv  (~7 min)
~/cicflow-env/bin/python mininet/pcap_to_csv.py

# 4. Sanity checks on the Python flows (expected: 5 x PASS)
python3 mininet/check_flows.py

# 5. v2 model (once): models/final_lgbm_v2.joblib + .sha256  (v1 = models/final_lgbm.joblib, app/train_final_model.py)
.venv/bin/python mininet/train_v2_model.py
```

6. `notebooks/13_mininet_test.ipynb` converts every PCAP with Java 844e3fa (`captures/flows_java/`),
   checks linktype and capture completeness, predicts with both models and writes `reports/results_mininet.csv`.

`ddos_multi_d32` / `_d64` are diagnostic captures: every DDoS SYN in v2 carries a 32-byte payload (measured on v2), so they test whether the v2 model keys on that payload. The notebook reports them per scenario only; totals use the 6 main scenarios.

Why these labels: in the dataset, `hping3` traffic is labelled **DDoS** (also from one host here), Dos is slow HTTP
(slowloris, torshammer → `slowhttptest -B`), Prob is `nmap`. h1 runs `post_server.py` (GET like `http.server`, and POST that
reads the body; `http.server` answers POST with 501 at once, so the slow-body attack would never hold a connection).

**PCAP owner and tshark.** `sudo` captures are owned by root. Ubuntu 26.04's AppArmor profile for `tshark` does not let it
read files in the home folder at all, so the notebook copies each PCAP to `/tmp` for tshark and deletes the copy.

`run_capture.py` turns off TSO/GSO/GRO on every host interface before it captures.
The log shows the result for each interface (`tcp-segmentation-offload: off ...`).

## Mixed capture

One PCAP with normal traffic and attacks together, labelled by IP and time. Used for the demo (a file with real labels)
and to test the models on mixed traffic.

Topology `IDSTopo(mixed=True)`: h2 and h3 send **only normal traffic**, attackers are separate hosts
(h4: probe, DoS and DDoS; h5, h6: DDoS only).

```bash
# Ryu running (see Pipeline). `mn -c` also kills ryu-manager: run it before starting Ryu, not after.
cd mininet
sudo python3 run_mixed.py                 # ~4 min -> captures/mixed.pcap + captures/mixed_phases.csv
~/tools/cicflowmeter-844e3fa/cfm "$(readlink -f captures)/mixed.pcap" "$(readlink -f captures)/flows_java/"
cd ..
.venv/bin/python mininet/label_mixed.py   # -> captures/mixed_labeled.csv + .sha256
```

Timeline (seconds; normal traffic h2 wget + h3 iperf from 0 to 240, 10 s gap between attacks):

| Phase | Time | Hosts | Command | Label |
|---|---|---|---|---|
| warmup | 0–30 | h2, h3 | normal only | Benign |
| probe | 30–60 | h4 | `nmap -sS` (finishes in < 1 s) | Prob |
| dos_slow | 70–110 | h4 | `slowhttptest -H` | Dos |
| dos_slowbody | 120–160 | h4 | `slowhttptest -B` | Dos |
| ddos_d32 | 170–185 | h4, h5, h6 | `hping3 -S -p 80 -s 10000 -i u60000 -d 32` | DDoS |
| ddos_d0 | 195–210 | h4, h5, h6 | same, `-s 20000`, no `-d` (0-byte SYN) | DDoS |
| ending | 210–240 | h2, h3 | normal only | Benign |

Settings chosen to keep the file small and DDoS below half of the rows: iperf `-b 500K` (unlimited iperf filled the
10 Mbit/s link, `normal.pcap` was 112 MB for 120 s), h2 wget every 0.5 s, hping3 `-i u60000` (~17 SYN/s per host, not `--flood`).
Fixed hping3 base ports (`-s`) per phase: without them both runs used close low ports and CICFlowMeter merged a
ddos_d32 SYN and a ddos_d0 SYN with the same 5-tuple into one flow.

**Labelling rules** (`label_mixed.py`, written before looking at model results):

1. Phase times come from `mixed_phases.csv` (recorded start / end, UTC), not from the planned timeline.
2. Window of an attack phase: recorded start − 2 s … recorded end + 5 s (CICFlowMeter `Timestamp` has 1 s resolution).
   The script asserts that the windows do not overlap, so a timestamp falls into at most one window.
3. Src IP **or** Dst IP is an attacker (10.0.0.4, 10.0.0.5, 10.0.0.6) → label of the phase whose window contains the
   flow `Timestamp` (flow start). Both IPs are checked because 844e3fa counts the first packet as backward.
4. Attacker flow outside every window → **removed** from the file and counted (the demo shows scores only if every
   `Label` is a class name).
5. No attacker IP (h2/h3 ↔ h1) → `Benign`, phase from the time (warmup / … / ending).
6. Non-IP junk rows (Protocol 0, addresses outside 10.0.0.0/24, e.g. from ARP/LLDP) → removed and counted.

Output `captures/mixed_labeled.csv`: the 84 columns of 844e3fa with `Label` replaced (Benign / Dos / DDoS / Prob), plus
`phase`. `phase` is not a model feature; `clean()` drops it.

**Results** (notebook 13, section 13; not CV, numbers hold for this capture only):

| | v1 | v2 |
|---|---|---|
| macro F1 (4 classes) / binary macro F1 | 0.264 / 0.323 | 0.634 / 0.587 |
| recall Benign (warmup / ending) | 1.00 / 1.00 | 0.57 / 0.57 |
| recall Prob (probe) | 0.00 | 0.99 |
| recall Dos (dos_slow / dos_slowbody) | 0.49 / 0.45 | 0.50 / 0.45 |
| recall DDoS (ddos_d32 / ddos_d0) | 0.00 / 0.00 | 1.00 / 0.00 |

Label shares: Benign 24.4 %, Dos 19.8 %, DDoS 33.5 %, Prob 22.3 % (4,481 flows, none removed). The Dos flows that v2 called Benign start at the end of
the 40 s `slowhttptest` run and last ~4 ms; the v2 Benign flows called Dos are all `wget` flows (section 13.6).

**Demo file.** `mixed_labeled.csv` and `mixed_labeled.csv.sha256` are shared on Drive (`mininet_flows_java/`), not in git.
Uploaded to the demo (final model, same cleaning) it should show accuracy 0.336 / macro F1 0.264 (v1) and 0.622 / 0.634 (v2).

## Differences from the dataset's Java CICFlowMeter

| Problem | Effect if not fixed | Fixed in |
| --- | --- | --- |
| Time unit: Python gives seconds, the dataset uses microseconds | durations and IATs are 10⁶ times too small | `src/cicflow_adapter.py` (× 1,000,000) |
| Column names: Python uses `flow_byts_s`, the dataset uses `Flow Byts/s` | columns don't match | `src/cicflow_adapter.py` (snake_case → `FEATURE_COLS`) |
| Packet length: Python counts `len(packet)` (Ethernet + IP + TCP/UDP headers), Java counts payload only | an empty SYN is 54 bytes instead of 0; all length and byte features are too big | `pcap_to_csv.py` |
| Offload (TSO/GSO/GRO) on Mininet veth interfaces | tcpdump sees merged "packets" of up to ~65,000 bytes | `run_capture.py` |
| cicflowmeter 0.4.2 bug: the first packet of every flow is added twice | packet counts +1, a fake 0 in the IATs | `pcap_to_csv.py` |
| Java 844e3fa direction bug: the first packet of every flow is counted as **backward** (`Init Fwd Win Byts` always -1, `Tot Bwd Pkts` >= 1; see `notebooks/v2/06_init_bwd_win.ipynb`) | Python flows stay systematically different from the dataset in forward/backward columns | not fixable in Python; this is why the main result uses Java 844e3fa |

Payload length is computed from header fields, not from Scapy's `.payload`, because `.payload`
can also count Ethernet padding:

```
payload = IP total length - IP header length (IHL x 4) - TCP header (data offset x 4) or UDP header (8)
```

## Sanity checks (`check_flows.py`)

| Check | Why |
| --- | --- |
| ddos_single, ddos_multi and probe: every flow has `TotLen Fwd Pkts = 0` and `Flow Byts/s = 0` | SYN packets carry no payload. Not 0 means headers are still counted. |
| normal: no packet length above 1460 | MTU 1500 - IP 20 - TCP 20. Larger means offload is still on. (With TCP timestamps the max is 1448.) |
| one normal HTTP flow recomputed by hand from the raw PCAP bytes (no Scapy) | an independent second calculation must give the same 14 feature values |
