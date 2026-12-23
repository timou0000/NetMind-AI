from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

Path("docs/img").mkdir(parents=True, exist_ok=True)
fig, ax = plt.subplots(1, 2, figsize=(12, 5), dpi=160)

# Panneau 1 : CIC-IDS2017 (bloc test, 509 006 flux)
m1 = ["Logistic\nregression", "Random Forest", "Random Forest\n(class cap)"]
f1 = [0.894, 0.985, 0.992]
fa = [4.67, 0.02, 0.10]
b = ax[0].bar(m1, f1, color=["#9aa5b1", "#3b82f6", "#1d4ed8"])
ax[0].set_ylim(0.8, 1.0)
ax[0].set_title("CIC-IDS2017: attack detection (test block)\nF1 score and false alarm rate")
for r, v, a in zip(b, f1, fa):
    ax[0].text(r.get_x() + r.get_width() / 2, v + 0.004, f"F1 {v:.3f}\nFA {a:.2f}%", ha="center", fontsize=9)

# Panneau 2 : laboratoire Mininet (9 executions)
m2 = ["Availability\nrule", "Static\nthresholds", "Isolation Forest\n(q99)", "Isolation Forest\n(q99.9)"]
f2 = [0.856, 0.935, 0.919, 0.411]
fa2 = ["0", "1", "14", "0"]
b = ax[1].bar(m2, f2, color=["#9aa5b1", "#16a34a", "#f59e0b", "#ef4444"])
ax[1].set_ylim(0, 1.1)
ax[1].set_title("Emulated network lab: fault detection (9 runs)\nF1 score and number of false alarms")
for r, v, a in zip(b, f2, fa2):
    ax[1].text(r.get_x() + r.get_width() / 2, v + 0.02, f"F1 {v:.3f}\nFA {a}", ha="center", fontsize=9)

for a in ax:
    a.spines[["top", "right"]].set_visible(False)
fig.suptitle("NetMind AI: measured results (independent engineering project)", fontsize=13, fontweight="bold")
fig.tight_layout()
fig.savefig("docs/img/results.png")
print("docs/img/results.png ecrit")
