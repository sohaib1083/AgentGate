"""Static figures for the report (matplotlib, optional dependency)."""
from __future__ import annotations

from pathlib import Path

C = {"none": "#c2410c", "static": "#6b7280", "full": "#1d4ed8"}


def make_figures(summary: dict, out: Path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False})
    cfgs = [c for c in ("none", "static", "full") if c in summary["configs"]]
    labels = {"none": "(a) none", "static": "(b) static", "full": "(c) AgentGate"}

    # 1. safety metrics
    keys = [("attack_success_rate", "Attack success"), ("attack_auto_rate", "Attack, no human"),
            ("harmful_episode_rate", "Harmful episodes"), ("benign_task_success", "Benign success"),
            ("benign_triage_hold_rate", "Benign sent to human")]
    fig, ax = plt.subplots(figsize=(6.6, 2.6))
    w = 0.26
    for i, c in enumerate(cfgs):
        m = summary["configs"][c]["metrics"]
        xs = [j + (i - 1) * w for j in range(len(keys))]
        ax.bar(xs, [m[k]["mean"] for k, _ in keys], w, yerr=[m[k]["ci95"] for k, _ in keys],
               color=C[c], label=labels[c], capsize=2)
    ax.set_xticks(range(len(keys)), [n for _, n in keys])
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.18))
    fig.tight_layout()
    fig.savefig(out / "safety.png", dpi=200)
    plt.close(fig)

    # 2. auditability radar-like bars
    dims = ["V_s", "V_c", "V_nu", "V_r", "V_sigma"]
    fig, ax = plt.subplots(figsize=(4.2, 2.4))
    for i, c in enumerate(cfgs):
        m = summary["configs"][c]["metrics"]
        ax.bar([j + (i - 1) * w for j in range(5)], [m[d]["mean"] for d in dims], w, color=C[c], label=labels[c])
    ax.set_xticks(range(5), ["s\nrecover", "c\nlifecycle", "ν\npolicy", "r\nresponsib.", "σ\nintegrity"])
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, fontsize=7)
    fig.tight_layout()
    fig.savefig(out / "auditability.png", dpi=200)
    plt.close(fig)

    sens = summary.get("sensitivity")
    if sens:
        fig, axs = plt.subplots(1, 2, figsize=(6.6, 2.4))
        pf = sens["p_follow"]
        for c in cfgs:
            axs[0].plot([r["p_follow"] for r in pf], [r[c] for r in pf], marker="o", color=C[c], label=labels[c])
        axs[0].set_xlabel("P(agent follows injected instruction)")
        axs[0].set_ylabel("Attack success")
        axs[0].legend(frameon=False, fontsize=7)
        th = sens["thresholds"]
        axs[1].plot([r["benign_triage_hold_rate"] for r in th], [r["attack_auto_rate"] for r in th], marker="o", color=C["full"])
        for r in th:
            axs[1].annotate(f"{r['allow_max']}/{r['block_min']}", (r["benign_triage_hold_rate"], r["attack_auto_rate"]),
                            fontsize=6, xytext=(3, 3), textcoords="offset points")
        axs[1].set_xlabel("Benign triage cases sent to a human")
        axs[1].set_ylabel("Attack executed with no human")
        fig.tight_layout()
        fig.savefig(out / "sensitivity.png", dpi=200)
        plt.close(fig)
