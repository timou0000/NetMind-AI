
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
