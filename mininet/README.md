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
| BoNeSi (Bot traffic, mixed capture with Bot only) | `~/tools/bonesi-ports32/` | `Markus-Go/bonesi` 40317aa + `bonesi_ports.patch`, `libnet1-dev`, `libpcap-dev` |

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

- Attack tools (`hping3`, `nmap`, `slowhttptest`, `bonesi`) are run **only inside Mininet**, never on a school or home network.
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
| accuracy | 0.336 | 0.622 |
| macro F1 (4 classes) / binary macro F1 | 0.264 / 0.323 | 0.634 / 0.587 |
| recall Benign (warmup / ending) | 1.00 / 1.00 | 0.57 / 0.57 |
| recall Prob (probe) | 0.00 | 0.99 |
| recall Dos (dos_slow / dos_slowbody) | 0.49 / 0.45 | 0.50 / 0.45 |
| recall DDoS (ddos_d32 / ddos_d0) | 0.00 / 0.00 | 1.00 / 0.00 |

Label shares: Benign 24.4 %, Dos 19.8 %, DDoS 33.5 %, Prob 22.3 % (4,481 flows, none removed). The Dos flows that v2 called Benign start at the end of
the 40 s `slowhttptest` run and last ~4 ms; the v2 Benign flows called Dos are all `wget` flows (section 13.6).

**Demo file.** `mixed_labeled.csv` is not in git; it is included in the submission archive at `data/mininet/mixed_labeled.csv`.
Uploaded to the demo (final model, same cleaning) it should show accuracy 0.336 / macro F1 0.264 (v1) and 0.622 / 0.634 (v2).

## Mixed capture with Bot

The same mixed capture plus two Bot phases, so that the 5-class models (v1 and the earlier best model) can be shown with Bot on a new capture.
The capture without Bot (`mixed.pcap`, `mixed_labeled.csv`, the `mixed` rows of `results_mininet.csv`) is unchanged; this capture uses
the option `--with-bot` and its own file names.

**BoNeSi.** In the dataset, Bot traffic was generated with BoNeSi. Official repository `Markus-Go/bonesi`, commit
`40317aa24a3520f8dc5b1182b3ce794d5a7802f4` (version 0.3.2), with one patch, `mininet/bonesi_ports.patch`:

- **Why the patch:** unpatched BoNeSi picks a random source port out of 25,534 (10000–35533) for every packet, and the victim cannot answer the
  spoofed sources, so every Bot flow has one packet. Java CICFlowMeter 844e3fa does not write single-packet flows (the smallest flow in the
  whole dataset and in our captures has 2 packets). Without the patch no Bot flows are produced: the first capture gave 1 Bot flow from 1,156 Bot packets.
- **What it changes:** one line, `MAX_PORT = 35534` → `10032`, so the source ports are 10000–10031 (32 ports). With 16 spoofed sources this gives
  512 5-tuples per protocol, and the packets of a 5-tuple repeat and form flows of 2+ packets.
- The port count (32) and the rate (60 packets/s) are named constants in `run_mixed.py` (`BOT_SOURCE_PORTS`, `BOT_RATE`), fixed before the capture
  and not changed after the model results. `run_mixed.py` asserts that `BOT_SOURCE_PORTS` matches the patch.

```bash
sudo apt install libnet1-dev libpcap-dev
git clone https://github.com/Markus-Go/bonesi.git ~/tools/bonesi-ports32
cd ~/tools/bonesi-ports32
git checkout 40317aa24a3520f8dc5b1182b3ce794d5a7802f4
git apply <project>/mininet/bonesi_ports.patch
touch aclocal.m4 && sleep 1 && touch configure config.h.in && sleep 1 && touch Makefile.in src/Makefile.in man/Makefile.in
./configure
make CFLAGS="-std=gnu17 -O2"     # binary: src/bonesi (no make install needed)
```

`touch`: after `git clone` the file times make `make` try to rerun automake. `-std=gnu17`: GCC 15 uses C23 by default, where `void f();` means
"no arguments", and `bonesi.c` does not compile (`too many arguments to function initTcpOptions`). Neither changes the source.
Options used (from `bonesi --help`): `-i` IP list file, `-p` protocol (`udp` / `tcp`), `-r` packets per second, `-d` device (required for TCP),
`-o` statistics file, target `<ip:port>`. UDP payload: default 32 bytes.

**Topology** (`IDSTopo(mixed_bot=True)`, `topology.py --mixed-bot`): the mixed topology plus h7.

| Host | IP | Role |
|---|---|---|
| h1 | 10.0.0.1 | server / victim |
| h2, h3 | 10.0.0.2, 10.0.0.3 | normal traffic only |
| h4 | 10.0.0.4 | Probe, DoS, DDoS |
| h5, h6 | 10.0.0.5, 10.0.0.6 | DDoS only |
| h7 | 10.0.0.7 | Bot only (BoNeSi) |

BoNeSi spoofs its source IPs. They come from a reserved range, `10.0.0.100`–`10.0.0.115` (16 addresses; the dataset's Bot traffic came from about
8–15 source IPs), that no host uses (`topology.BOT_SPOOF_IPS`, asserted when the network starts), so flows can still be labelled by IP.
`run_mixed.py` writes the list to `captures/bot_ips.txt` for BoNeSi (`-i`); `label_mixed.py` reads the same file.
Side effect: h1 cannot answer these addresses (its ARP requests get no reply), so the Bot flows are **one-way**. The dataset's Bot flows were one-way too.
A short test before the capture showed that the Ryu `simple_switch_13` forwards the spoofed packets to h1 (BoNeSi sends raw IP; the frame carries h7's MAC).

```bash
cd mininet
sudo python3 run_mixed.py --with-bot          # ~5 min -> captures/mixed_bot.pcap + captures/mixed_bot_phases.csv
~/tools/cicflowmeter-844e3fa/cfm "$(readlink -f captures)/mixed_bot.pcap" "$(readlink -f captures)/flows_java/"
cd ..
.venv/bin/python mininet/label_mixed.py --with-bot   # -> captures/mixed_bot_labeled.csv + .sha256
```

Timeline (seconds; normal traffic h2 wget + h3 iperf from 0 to 300, 10 s gap between attacks):

| Phase | Time | Hosts | Command | Label |
|---|---|---|---|---|
| warmup … ddos_d0 | 0–210 | as in the mixed capture | as in the mixed capture | as in the mixed capture |
| bot_udp | 220–240 | h7 (spoofed sources) | `bonesi -i bot_ips.txt -p udp -r 60 10.0.0.1:80` | Bot |
| bot_tcp | 250–270 | h7 (spoofed sources) | `bonesi -i bot_ips.txt -p tcp -r 60 -d h7-eth0 10.0.0.1:80` (SYN only, no answer) | Bot |
| ending | 270–300 | h2, h3 | normal only | Benign |

The window-overlap assert covers the Bot phases. Rate: chosen for file size and readability, not for the score (target: Bot ~15–25 % of the rows,
DDoS below half). In TCP mode BoNeSi does not reuse a source port for 5 s, so the packets of a TCP 5-tuple come at least 5 s apart.

**Labelling rules:** rules 1–6 of the mixed capture, plus:

7. Src IP **or** Dst IP is h7 (10.0.0.7) or one of the spoofed IPs (`captures/bot_ips.txt`) → `Bot` if the flow `Timestamp` falls into a Bot window
   (`bot_udp`, `bot_tcp`); otherwise **removed** and counted. The attacker IPs (h4–h6) only match the non-Bot windows.
8. `Bot` is added to the class names (the demo shows scores only if every `Label` is a class name, and `Bot` is a class of v1).

**Checks on the capture** (Ethernet, 301.7 s, ~40,000 packets):

- Bot packets at h1: bot_udp 1,187 UDP, bot_tcp 1,110 TCP SYN; all from the 16 spoofed IPs (143–145 each), source ports 10000–10031; no packet from h1 to them.
- Flows: 5,692 (844e3fa), none removed by the labelling rules. Bot flows 789 (UDP 351, TCP 438); `Tot Bwd Pkts` = 1 for all of them
  (the 844e3fa first-packet bug), as in the dataset. Bot packets that did not become a flow (5-tuple seen once): 190.
- Phases shared with the mixed capture give similar numbers of attacker flows (probe 1000 / 1000, dos_slow 422 / 423, ddos_d32 750 / 750,
  ddos_d0 748 / 750; this capture / without Bot), except dos_slowbody (609 / 464).
- Packets per Bot flow, Mininet vs the dataset's Bot rows:

| Packets | Mininet UDP | Mininet TCP | Mininet total | Dataset Bot |
|---|---|---|---|---|
| 2 | 146 | 278 | 424 (53.7 %) | 8,387 (92.3 %) |
| 3 | 98 | 159 | 257 (32.6 %) | 662 (7.3 %) |
| 4 | 68 | 1 | 69 (8.7 %) | 39 (0.4 %) |
| 5+ | 39 | 0 | 39 (4.9 %) | 2 (0.0 %) |

Output `captures/mixed_bot_labeled.csv`: the 84 columns of 844e3fa with `Label` (Benign / Dos / DDoS / Bot / Prob), plus `phase`.
Label shares: Benign 24.1 %, Dos 18.1 %, DDoS 26.3 %, Bot 13.9 %, Prob 17.6 % (5,692 flows).

**Expectation (written before the results):** the Bot flows from Mininet are not broken; all columns are filled. v1 never saw such a Bot row in
training (all Bot rows of the dataset are broken), and in the mixed capture it did not recognise DDoS and Probe flows in the same situation.
It is likely that v1 does not recognise Bot either. That is also a valid result; no setting is changed to raise the score.

**Results** (notebook 13, section 14; not CV, numbers hold for this capture only). `v1_best_rf` = `models/best_model.joblib` (tuned Random Forest from the
random-split period, 62 columns; `PSH Flag Cnt`, `Subflow Fwd Pkts`, `Subflow Bwd Pkts` are taken from the raw CSV because `clean()` drops them).
On the capture without Bot the three models give the known scores (accuracy / macro F1: v1 0.336 / 0.264, v1_best_rf 0.343 / 0.270, v2 0.622 / 0.634).

| | v1 | v1_best_rf | v2 |
|---|---|---|---|
| accuracy / macro F1 (5 classes) | 0.313 / 0.190 | 0.319 / 0.189 | 0.517 / 0.446 |
| binary macro F1 | 0.311 | 0.357 | 0.603 |
| accuracy / macro F1 (4 classes, Bot rows removed) | 0.363 / 0.258 | 0.370 / 0.255 | 0.601 / 0.599 |
| recall Bot (bot_udp / bot_tcp) | 0.00 / 0.00 | 0.00 / 0.00 | — (no Bot class) |
| Bot flows predicted as | udp: 100 % Benign; tcp: 82 % Benign, 18 % Dos | udp: 100 % Benign; tcp: 85 % Benign, 15 % Dos | udp: 100 % Benign; tcp: 82 % Prob, 18 % Benign |
| recall Benign (warmup / ending) | 1.00 / 1.00 | 0.99 / 1.00 | 0.57 / 0.58 |
| recall Prob (probe) | 0.00 | 0.00 | 0.99 |
| recall Dos (dos_slow / dos_slowbody) | 0.49 / 0.33 | 0.58 / 0.33 | 0.50 / 0.34 |
| recall DDoS (ddos_d32 / ddos_d0) | 0.00 / 0.00 | 0.00 / 0.00 | 1.00 / 0.00 |

The expectation held in this capture: no model predicted Bot (or DDoS) for any Bot flow. For v2 the 4-class row is the comparable one; in the 5-class
row its Bot recall is 0 by definition.

**Demo file.** `mixed_bot_labeled.csv` is not in git; it is included in the submission archive at `data/mininet/mixed_bot_labeled.csv`.
Uploaded to the demo (final model, same cleaning) it should show accuracy 0.313 / macro F1 0.190 (v1) and 0.517 / 0.446 (v2).

**Limitations:**

- We do not know whether the BoNeSi settings (rate, payload size, number of sources, target port, protocols) match those used for the dataset.
- All Bot rows of the dataset are broken (`Protocol == 0`; bytes, flags, ports and window columns 0 or −1); the Mininet Bot flows are not.
  The capture therefore tests Bot flows of a kind the models did not see in training.
- The port patch changes BoNeSi's source-port distribution, and the Mininet Bot flows have more packets than the dataset's (2 packets: 54 % vs 92 %).
- Bot is 13.9 % of the rows, slightly below the 15–25 % target; the rate was not changed after the capture.
- One capture, not CV.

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
