# Mininet + Ryu test (Faz 7)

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
The models are trained on its output, so test flows are made with it too. Berat shares a compiled package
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

`ddos_multi_d32` / `_d64` are diagnostic captures: every DDoS SYN in v2 carries a 32-byte payload (Berat), so they test whether the v2 model keys on that payload. The notebook reports them per scenario only; totals use the 6 main scenarios.

Why these labels: in the dataset, `hping3` traffic is labelled **DDoS** (also from one host here), Dos is slow HTTP
(slowloris, torshammer → `slowhttptest -B`), Prob is `nmap`. h1 runs `post_server.py` (GET like `http.server`, and POST that
reads the body; `http.server` answers POST with 501 at once, so the slow-body attack would never hold a connection).

**PCAP owner and tshark.** `sudo` captures are owned by root. Ubuntu 26.04's AppArmor profile for `tshark` does not let it
read files in the home folder at all, so the notebook copies each PCAP to `/tmp` for tshark and deletes the copy.

`run_capture.py` turns off TSO/GSO/GRO on every host interface before it captures.
The log shows the result for each interface (`tcp-segmentation-offload: off ...`).

## Differences from the dataset's Java CICFlowMeter

| Problem | Effect if not fixed | Fixed in |
| --- | --- | --- |
| Time unit: Python gives seconds, the dataset uses microseconds | durations and IATs are 10⁶ times too small | `src/cicflow_adapter.py` (× 1,000,000) |
| Column names: Python uses `flow_byts_s`, the dataset uses `Flow Byts/s` | columns don't match | `src/cicflow_adapter.py` (snake_case → `FEATURE_COLS`) |
| Packet length: Python counts `len(packet)` (Ethernet + IP + TCP/UDP headers), Java counts payload only | an empty SYN is 54 bytes instead of 0; all length and byte features are too big | `pcap_to_csv.py` |
| Offload (TSO/GSO/GRO) on Mininet veth interfaces | tcpdump sees merged "packets" of up to ~65,000 bytes | `run_capture.py` |
| cicflowmeter 0.4.2 bug: the first packet of every flow is added twice | packet counts +1, a fake 0 in the IATs | `pcap_to_csv.py` |
| Java 844e3fa direction bug: the first packet of every flow is counted as **backward** (`Init Fwd Win Byts` always -1, `Tot Bwd Pkts` >= 1; Berat, `notebooks/v2/06_init_bwd_win.ipynb`) | Python flows stay systematically different from the dataset in forward/backward columns | not fixable in Python; this is why the main result uses Java 844e3fa |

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
