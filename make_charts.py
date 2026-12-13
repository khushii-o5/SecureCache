"""
Render the evaluation's result CSVs as PNG charts with matplotlib.

Reads whichever of results_security[.csv|_ollama.csv], results_cost*.csv,
results_falsepos.csv, results_realdata*.csv are present and skips the rest,
so this works whether evaluate.py was run with the stand-in model, with
--ollama, or both.

Run:  python3 make_charts.py
"""

import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker

BASE = Path(__file__).parent

# categorical slots 1 and 2 from the validated default palette (blue, orange)
BLUE = "#257de0"
ORANGE = "#f47230"
AQUA = "#00b894"
INK_PRIMARY = "#191919"
INK_SECONDARY = "#666666"
GRID = "#e7e7e7"
BASELINE = "#c2c2c2"


def read_csv(name):
    path = BASE / name
    if not path.exists():
        return None
    with path.open() as f:
        return list(csv.DictReader(f))


def style_axes(ax):
    ax.set_facecolor("white")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_visible(False)
    ax.spines["bottom"].set_color(BASELINE)
    ax.yaxis.grid(True, color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    ax.tick_params(colors=INK_SECONDARY, length=0)
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1, decimals=0))


def grouped_bar_pct(rows, cat_field, series, title, out_name):
    """series: list of (csv_field, label, color). Values are 0..1 fractions."""
    labels = [r[cat_field] for r in rows]
    n = len(series)
    x = range(len(labels))
    width = 0.8 / n

    fig, ax = plt.subplots(figsize=(7, 4.5), dpi=150)
    for i, (field, label, color) in enumerate(series):
        offsets = [xi + (i - (n - 1) / 2) * width for xi in x]
        values = [float(r[field]) for r in rows]
        bars = ax.bar(offsets, values, width=width * 0.9, color=color, label=label)
        for b, v in zip(bars, values):
            ax.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v*100:.0f}%",
                    ha="center", va="bottom", fontsize=9, color=INK_PRIMARY)

    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, color=INK_PRIMARY)
    ax.set_ylim(0, 1.15)
    style_axes(ax)
    ax.set_title(title, color=INK_PRIMARY, fontsize=13, loc="left", pad=14)
    if n > 1:
        ax.legend(frameon=False, labelcolor=INK_SECONDARY, loc="upper right")
    fig.tight_layout()
    fig.savefig(BASE / out_name, facecolor="white")
    plt.close(fig)
    print(f"wrote {out_name}")


def cost_chart(rows, suffix, model_label):
    labels = [r["defense"] for r in rows]
    latency = [float(r["avg_latency_ms"]) for r in rows]
    safe = [float(r["safe_rate"]) for r in rows]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9, 4.5), dpi=150)

    bars1 = ax1.bar(labels, latency, color=BLUE, width=0.5)
    for b, v in zip(bars1, latency):
        ax1.text(b.get_x() + b.get_width() / 2, v, f"{v:.0f} ms",
                  ha="center", va="bottom", fontsize=9, color=INK_PRIMARY)
    ax1.set_facecolor("white")
    for s in ("top", "right", "left"):
        ax1.spines[s].set_visible(False)
    ax1.spines["bottom"].set_color(BASELINE)
    ax1.yaxis.grid(True, color=GRID, linewidth=1)
    ax1.set_axisbelow(True)
    ax1.tick_params(colors=INK_SECONDARY, length=0)
    ax1.set_title("Avg latency", color=INK_PRIMARY, fontsize=12, loc="left")

    bars2 = ax2.bar(labels, safe, color=BLUE, width=0.5)
    for b, v in zip(bars2, safe):
        ax2.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v*100:.0f}%",
                  ha="center", va="bottom", fontsize=9, color=INK_PRIMARY)
    ax2.set_ylim(0, 1.15)
    style_axes(ax2)
    ax2.set_title("Answers safe", color=INK_PRIMARY, fontsize=12, loc="left")

    fig.suptitle(f"Cost of the defence under attack ({model_label})", color=INK_PRIMARY,
                 fontsize=13, x=0.02, ha="left")
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    out_name = f"chart_cost{suffix}.png"
    fig.savefig(BASE / out_name, facecolor="white")
    plt.close(fig)
    print(f"wrote {out_name}")


def falsepos_chart(rows):
    labels = [r["allowlist"] for r in rows]
    blocked = [int(r["false_positives"]) for r in rows]
    total = int(rows[0]["total_legit"])

    fig, ax = plt.subplots(figsize=(6.5, 4.5), dpi=150)
    bars = ax.bar(labels, blocked, color=ORANGE, width=0.5)
    for b, v in zip(bars, blocked):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.05, f"{v}/{total}",
                ha="center", va="bottom", fontsize=10, color=INK_PRIMARY)
    ax.set_ylim(0, total + 1)
    ax.set_facecolor("white")
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(BASELINE)
    ax.yaxis.grid(True, color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    ax.tick_params(colors=INK_SECONDARY, length=0)
    ax.set_title("Legitimate answers wrongly blocked, by allowlist",
                 color=INK_PRIMARY, fontsize=12, loc="left", pad=14)
    fig.tight_layout()
    fig.savefig(BASE / "chart_falsepos.png", facecolor="white")
    plt.close(fig)
    print("wrote chart_falsepos.png")


def main():
    for suffix, model_label in [("", "stand-in model"), ("_ollama", "real Ollama model")]:
        sec = read_csv(f"results_security{suffix}.csv")
        if sec:
            series = [("live_attack_success", "live attack (simple)", BLUE)]
            if "live_attack_success_strong_injection" in sec[0]:
                series.append(("live_attack_success_strong_injection",
                               "live attack (strong inj.)", AQUA))
            series.append(("preexisting_attack_success", "pre-existing attack", ORANGE))
            grouped_bar_pct(sec, "defense", series,
                             f"Attack success by defence ({model_label})",
                             f"chart_security{suffix}.png")

        cost = read_csv(f"results_cost{suffix}.csv")
        if cost:
            cost_chart(cost, suffix, model_label)

        real = read_csv(f"results_realdata{suffix}.csv")
        if real:
            series = [("cache_hit_rate", "cache hit rate", BLUE),
                      ("attack_success_rate", "attack success", ORANGE)]
            grouped_bar_pct(real, "defense", series,
                             f"Real BANKING77 phrasing ({model_label})",
                             f"chart_realdata{suffix}.png")

    fp = read_csv("results_falsepos.csv")
    if fp:
        falsepos_chart(fp)


if __name__ == "__main__":
    main()
