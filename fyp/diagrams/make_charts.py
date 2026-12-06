"""Figure 4a-4d of the FYP-1 final report: evaluation bar charts.

Every value is copied from the source named next to it; nothing is computed here.
Run:  python fyp/diagrams/make_charts.py      (needs matplotlib; tested with 3.10)
Writes fyp/diagrams/png/fig4*.png at 300 dpi, sized for the 5.27 in text column of the Handbook §8 margins.
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

OUT = Path(__file__).resolve().parent / "png"
INK = "#1f1f1f"      # text and axis
MUTED = "#6b6b6b"    # secondary text
BAR = "#4d4d4d"      # the single data series
BASE = "#bdbdbd"     # a baseline, not a result
GRID = "#e3e3e3"

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Arial", "Helvetica", "DejaVu Sans"],
    "font.size": 9,
    "axes.edgecolor": INK,
    "axes.labelcolor": INK,
    "xtick.color": INK,
    "ytick.color": INK,
    "svg.fonttype": "none",
})


def hbar(name, labels, values, xmax, xlabel, fmt, colors=None, ref=None, note=None):
    """Horizontal bars, top-to-bottom in the given order, value printed at each bar end."""
    n = len(labels)
    fig, ax = plt.subplots(figsize=(5.27, 0.42 * n + 0.75))
    y = list(range(n))[::-1]
    colors = colors or [BAR] * n
    ax.barh(y, values, height=0.62, color=colors, zorder=2)
    for yi, v, c in zip(y, values, colors):
        text = fmt(v)
        inside = v >= xmax * 0.18
        ax.text(v - xmax * 0.012 if inside else v + xmax * 0.012, yi, text,
                va="center", ha="right" if inside else "left",
                color="white" if inside and c == BAR else INK, fontsize=9, zorder=3)
    if ref is not None:
        rv, rlabel = ref
        ax.axvline(rv, color=INK, lw=0.9, ls=(0, (4, 3)), zorder=1)  # behind bars, clear of labels
        ax.text(rv + xmax * 0.01, n - 0.35, rlabel, ha="left", va="bottom", fontsize=8, color=INK)
    ax.set_yticks(y, labels)
    ax.set_xlim(0, xmax)
    ax.set_ylim(-0.6, n - 0.4 + (0.45 if ref else 0))
    ax.set_xlabel(xlabel)
    ax.xaxis.grid(True, color=GRID, lw=0.8, zorder=0)
    ax.tick_params(axis="y", length=0)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    if note:
        fig.text(0.01, 0.01, note, fontsize=7.5, color=MUTED, ha="left", va="bottom")
    fig.tight_layout(rect=(0, 0.05 if note else 0, 1, 1))
    OUT.mkdir(exist_ok=True)
    fig.savefig(OUT / f"{name}.png", dpi=300)
    plt.close(fig)


pct = lambda v: f"{v:g}%"
dec = lambda v: f"{v:.3f}".rstrip("0").rstrip(".") if v < 1 else f"{v:g}"

# 4a. model_a_service/MODEL_CARD.md, "Locked test sets" and "80-item set" tables (recall at review).
hbar("fig4a_model_a_recall",
     ["MCPTox poison, unseen servers", "PMA, unseen generator", "LLM-written poison",
      "Obfuscated / OOD poison", "80-item novel poison (11/53)"],
     [100, 94.4, 86.9, 82.2, 20.8], 100, "Recall at the review threshold (%)", pct)

# 4b. model_b_service/MODEL_CARD.md, "Out-of-fold" table; macro from MODEL_B_REPORT.md.
hbar("fig4b_model_b_prauc",
     ["Command injection (cmdi)", "Path traversal (path)", "SSRF (ssrf)",
      "Code injection (codei)", "SQL injection (sqli)", "Deserialization (deser)"],
     [0.88, 0.69, 0.63, 0.83, 0.78, 0.82], 1.0, "Out-of-fold PR-AUC", dec,
     ref=(0.773, "macro 0.773"))

# 4c. model_c_service/MODEL_CARD.md, locked-test slice table and "Baselines" table.
hbar("fig4c_model_c_precision",
     ["Always agree with analyzer (baseline)", "Code findings (not released)",
      "All findings", "tool_poisoning (released scope)"],
     [0.337, 0.665, 0.928, 0.992], 1.0, "Confirm precision on the locked test", dec,
     colors=[BASE, BAR, BAR, BAR])

# 4d. MODEL_B_REPORT.md summary table / section 10 (run7) and src/mcpsecure/real_demo.json.
hbar("fig4d_system_real_servers",
     ["Vulnerable releases not approved (62/66)", "Vulnerable releases auto-rejected (25/66)",
      "Popular servers not rejected (23/23)", "Labelled demo servers agreeing (17/17)"],
     [93.9, 37.9, 100, 100], 100, "Share of releases (%)", pct,
     note="First three bars: run7 under policy-v7 (eval/results/run7gpu.md). Last bar: policy-v8, real_demo.json.")

print("wrote", sorted(p.name for p in OUT.glob("fig4*.png")))
