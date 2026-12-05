"""Junta os summary.json de results/<cenário>/<modelo>/run<N>/ numa tabela (média das repetições).

Uso (na pasta parte2/):  python experiments/tabela_resultados.py
Saída: results/resumo_experiencias.csv e results/resumo_experiencias.md
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
COLS = ["T_deteccao_s", "T_c_s", "T_resposta_s", "quarentenas_dispositivo", "quarentenas_indevidas",
        "fluxos_sinalizados", "sinalizados_antes_do_ataque", "cpu_media_pct", "cpu_max_pct",
        "mem_media_mib", "mem_max_mib"]


def main() -> None:
    linhas = [json.loads(p.read_text(encoding="utf-8"))
              for p in sorted(ROOT.glob("results/S*/*/run*/summary.json"))]
    if not linhas:
        print("sem execuções em results/S*/"); return
    df = pd.DataFrame(linhas)
    df.to_csv(ROOT / "results/resumo_experiencias.csv", index=False)
    g = df.groupby(["cenario", "modelo"])
    tab = g[[c for c in COLS if c in df]].mean(numeric_only=True)
    tab["contido"] = g["T_c_s"].apply(lambda s: f"{s.notna().sum()}/{len(s)}")
    tab["repeticoes"] = g.size()
    tab = tab.reset_index()

    def f(v, n=1):
        return "—" if pd.isna(v) else f"{v:.{n}f}"
    md = ["# Resultados das experiências (média das repetições)", "",
          "T em segundos a contar do 1.º fluxo malicioso do replay; S1 é só benigno (qualquer "
          "quarentena é indevida).", "",
          "| cenário | modelo | contido | T_deteção | T_c | T_resposta | quarentenas indevidas | "
          "sinalizados antes do ataque | CPU média/máx (%) | memória máx (MiB) | rep. |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in tab.itertuples():
        md.append(f"| {r.cenario} | {r.modelo} | {r.contido if r.cenario != 'S1' else 'n/a'} | "
                  f"{f(r.T_deteccao_s)} | {f(r.T_c_s)} | {f(r.T_resposta_s, 2)} | "
                  f"{f(r.quarentenas_indevidas, 1)} | {f(r.sinalizados_antes_do_ataque, 0)} | "
                  f"{f(r.cpu_media_pct, 2)} / {f(r.cpu_max_pct, 2)} | {f(r.mem_max_mib, 0)} | {r.repeticoes} |")
    (ROOT / "results/resumo_experiencias.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
