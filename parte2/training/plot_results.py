"""Gráficos comparativos dos modelos a partir de results/offline/<modelo>/metrics.json.

Uso (a partir de parte2/, depois de evaluate_offline.py):
    python training/plot_results.py                          # todos os modelos que existirem
    python training/plot_results.py --models autoencoder iforest rf

Grava em results/offline/plots/:
    comparacao_modelos.png  Precision, Recall, F1, FPR e AUC (capturas de teste, global)
    cenarios.png            Recall e FPR em S1, S2 e S3 (S3 = 20-1 + 21-1), com a FPR alvo
Só lê os metrics.json: não precisa dos dados nem dos modelos.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
METRICAS = ["precision", "recall", "f1", "fpr", "auc"]


def carregar(offline: Path, nomes: list[str] | None) -> dict[str, dict]:
    pastas = ([offline / n for n in nomes] if nomes
              else sorted(p for p in offline.iterdir() if (p / "metrics.json").is_file()))
    out = {}
    for p in pastas:
        f = p / "metrics.json"
        if f.is_file():
            out[p.name] = json.loads(f.read_text(encoding="utf-8"))
        else:
            print(f"AVISO: sem {f}")
    return out


def _v(x):
    return np.nan if x is None else x


def barras_agrupadas(ax, categorias, series: dict[str, list], ylabel=""):
    n = len(series)
    larg = 0.8 / max(n, 1)
    x = np.arange(len(categorias))
    for i, (nome, vals) in enumerate(series.items()):
        v = np.array([_v(a) for a in vals], dtype=float)
        pos = x + (i - (n - 1) / 2) * larg
        bars = ax.bar(pos, np.nan_to_num(v), larg, label=nome)
        for b, val in zip(bars, v):
            ax.annotate("n/d" if np.isnan(val) else (f"{val:.3f}" if 0 < val < 0.1 else f"{val:.2f}"), (b.get_x() + b.get_width() / 2, b.get_height()),
                        ha="center", va="bottom", fontsize=7)
    ax.set_xticks(x, categorias)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel(ylabel)
    ax.grid(axis="y", alpha=0.3)


def fig_comparacao(res, out: Path):
    fig, ax = plt.subplots(figsize=(10, 5.5))
    barras_agrupadas(ax, [m.upper() if m == "fpr" else m.capitalize() for m in METRICAS],
                     {n: [r.get(m) for m in METRICAS] for n, r in res.items()})
    alvo = next((r["target_fpr"] for r in res.values() if r.get("target_fpr")), None)
    if alvo:
        ax.axhline(alvo, ls="--", c="grey", lw=1, label=f"FPR alvo ({alvo:.0%})")
    ax.set_title("Desempenho offline nas capturas de teste (limiar a FPR alvo na validação)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.06), ncol=4, fontsize=8)
    fig.tight_layout(); fig.savefig(out, dpi=200); plt.close(fig)


def fig_cenarios(res, out: Path):
    cens = sorted({c for r in res.values() for c in r.get("cenarios", {})})
    if not cens:
        print("AVISO: sem 'cenarios' nos metrics.json (voltar a correr evaluate_offline.py)")
        return
    fig, axs = plt.subplots(1, 2, figsize=(12, 5))
    barras_agrupadas(axs[0], cens, {n: [r.get("cenarios", {}).get(c, {}).get("recall") for c in cens]
                                    for n, r in res.items()}, "Recall")
    axs[0].set_title("Recall por cenário (S1 só tem benignos: n/d)")
    barras_agrupadas(axs[1], cens, {n: [r.get("cenarios", {}).get(c, {}).get("fpr") for c in cens]
                                    for n, r in res.items()}, "FPR")
    axs[1].set_title("FPR por cenário")
    alvo = next((r["target_fpr"] for r in res.values() if r.get("target_fpr")), None)
    if alvo:
        axs[1].axhline(alvo, ls="--", c="grey", lw=1, label=f"FPR alvo ({alvo:.0%})")
    axs[1].set_ylim(0, max(0.12, 1.3 * max([_v(r.get("cenarios", {}).get(c, {}).get("fpr")) or 0
                                           for r in res.values() for c in cens] + [alvo or 0])))
    for a in axs:
        a.legend(loc="upper center", bbox_to_anchor=(0.5, -0.08), ncol=3, fontsize=8)
    fig.tight_layout(); fig.savefig(out, dpi=200); plt.close(fig)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", nargs="*", default=None, help="nomes em results/offline/ (por omissão todos)")
    ap.add_argument("--offline", type=Path, default=ROOT / "results" / "offline")
    args = ap.parse_args(argv)

    res = carregar(args.offline, args.models)
    if not res:
        print("Nenhum metrics.json encontrado. Correr primeiro training/evaluate_offline.py.")
        return
    print(f"{'modelo':<26}" + "".join(f"{m:>11}" for m in METRICAS))
    for n, r in res.items():
        print(f"{n:<26}" + "".join(f"{'n/d':>11}" if r.get(m) is None else f"{r[m]:>11.4f}" for m in METRICAS))

    out = args.offline / "plots"
    out.mkdir(parents=True, exist_ok=True)
    fig_comparacao(res, out / "comparacao_modelos.png")
    fig_cenarios(res, out / "cenarios.png")
    print(f"\nGráficos em '{out}'")


if __name__ == "__main__":
    main()
