# NetMind AI

Secure AI-driven network intelligence and self-remediation platform. An independent engineering project.

## Research question
Can an AI platform monitor, secure, predict and optimize an enterprise network with minimal human intervention, while remaining safe and auditable?

## Scope and data transparency
- No connection to any real company or production network.
- Data sources: public research datasets (CIC-IDS2017), telemetry from an emulated network (Mininet), and clearly labelled synthetic scenarios.
- Any published result comes from an experiment that was actually run.
- All simulated attacks and faults stay inside an isolated lab.

## Design principle
The AI proposes, the security policy checks, a human approves, and the executor applies with least privilege.

## Documentation
Specification v1.0: `docs/NetMind-AI_cahier-des-charges.pdf`.
Dataset provenance: `docs/datasheets/CIC-IDS2017.md`.

## Results (week 1)

Binary detection (benign vs attack) on CIC-IDS2017. Blocks are contiguous in time, split per capture file and per class, with 2 % buffer zones between train / validation / test. Test block: 509,006 flows.

| Model | Precision | Recall | F1 | ROC-AUC | False alarm rate |
|---|---|---|---|---|---|
| Logistic regression (baseline) | 0.835 | 0.962 | 0.894 | 0.985 | 4.67 % |
| Random Forest | 0.999 | 0.972 | 0.985 | 0.998 | 0.02 % |
| Random Forest, per-class cap | 0.996 | 0.989 | 0.992 | 0.998 | 0.10 % |

Ablation: removing the destination port lowers F1 by about 0.6 points (0.985 to 0.979), so the model relies mainly on traffic behaviour. Removing the protocol as well changes nothing measurable.

### Limitations
- Results measure detection of attacks already seen in the same capture days. They do not show performance on unseen attacks or on a real network.
- Bot flows: 69 % detected on validation but 0 % on test, probably a drift within the campaign (hypothesis, not yet verified).
- Heartbleed (1 test flow), SQL Injection (3) and Infiltration (6) are too small to evaluate.
- CIC-IDS2017 has documented labelling errors; a corrected version exists (Engelen et al., 2021).
- The test block was consulted during development. Validation is the selection block.

### Reproduce


## Results (lab, fault detection)

Emulated enterprise network (Mininet, 3 segments, Linux router). Faults injected for 20 s inside a 60 s run, 3 runs per scenario, 1-second windows. Detectors are calibrated on 5 minutes of normal traffic only.

| Method | Precision | Recall | F1 | False alarms |
|---|---|---|---|---|
| Static thresholds (normal-traffic q99.9) | 0.996 | 0.881 | 0.935 | 1 (0.15 %) |
| Availability rule (any ping/HTTP failure) | 1.000 | 0.748 | 0.856 | 0 |
| Isolation Forest (q99) | 0.947 | 0.892 | 0.919 | 14 (2.1 %) |
| Isolation Forest (q99.9) | 1.000 | 0.259 | 0.411 | 0 |

Recall by scenario: link failure (S3) and service stopped (S4) are detected by every method except Isolation Forest q99.9 on S4. Congestion (S2) is the only discriminating case: 0.66 for static thresholds, 0.69 for Isolation Forest (q99), 0.30 for the availability rule.

### Findings and limitations
- On these faults, thresholds calibrated on normal traffic do as well as Isolation Forest with fewer false alarms. No benefit of the ML detector is shown here.
- Isolation Forest results depend strongly on the threshold. A possible cause (not verified): it does not extrapolate beyond the range seen in training.
- Only 3 runs on one topology, with non-independent windows: differences of a few points are not significant.
- Congestion is emulated with iptables rate limiting (the WSL2 kernel has no netem/tbf): it produces packet loss but no queueing delay.
- Open vSwitch runs in userspace; latencies and throughput are not representative of real hardware.
- Failed probes are encoded as 1000 ms, a modelling choice.
