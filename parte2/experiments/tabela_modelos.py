"""Tabela da avaliação offline dos modelos (results/modelos/*.json -> results/modelos/resumo.md).

Uso (na pasta parte2/):  python experiments/tabela_modelos.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORDEM = ["rf", "rf-sem-porta", "iforest", "iforest-benignos", "autoencoder"]


def pct(v):
    return "—" if v is None else f"{100 * v:.1f} %"


def main() -> None:
    res = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "results/modelos").glob("*.json")}
    nomes = [n for n in ORDEM if n in res] + sorted(set(res) - set(ORDEM))
    md = ["# Avaliação offline dos modelos (limiar à FPR de 1 % na validação)", "",
          "| modelo | tipo | limiar | FPR val. | FPR teste | recall teste | precisão teste | AUC teste | "
          "recall Mirai 34-1 | recall Torii 20-1 / 21-1 | µs/fluxo |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for n in nomes:
        r = res[n]; v, t = r["validacao"], r["teste"]; pc = t["por_captura"]
        g = lambda c: pc.get(c, {}).get("recall")
        md.append(f"| {n} | {r['variante']} | {r['limiar']:.4g} | {pct(v['fpr'])} | {pct(t['fpr'])} | "
                  f"{pct(t['recall'])} | {pct(t['precisao'])} | {t['auc']:.3f} | "
                  f"{pct(g('CTU-IoT-Malware-Capture-34-1'))} | "
                  f"{pct(g('CTU-IoT-Malware-Capture-20-1'))} / {pct(g('CTU-IoT-Malware-Capture-21-1'))} | "
                  f"{t['inferencia_us_por_fluxo']:.1f} |")
    (ROOT / "results/modelos/resumo.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
