# results/

Resultados versionados (JSON, CSV, Markdown, figuras). Os logs brutos do Zeek (`*.log`) não entram no Git.

| Pasta / ficheiro | Conteúdo | Gerado por |
|---|---|---|
| `resumo_experiencias.md` | tabela final das experiências no protótipo | `experiments/tabela_resultados.py` |
| `S1/`, `S2/`, `S3/` | uma pasta por cenário/modelo/repetição: `summary.json`, decisões, fluxos classificados, `docker stats` | `experiments/run_scenario.sh` |
| `modelos/` | avaliação *offline* de cada modelo (limiar à FPR de 1 %) | `training/train_*.py`, `experiments/tabela_modelos.py` |
| `offline/` | métricas (incl. PAM) e gráficos dos modelos | `training/evaluate_offline.py`, `training/plot_results.py` |
| `kw/` | regra k-em-w com os scores reais; `kw_simulado.csv` com fluxos sintéticos | `experiments/avaliar_kw_modelos.py`, `experiments/avaliar_kw.py` |
| `replay/` | fidelidade do replay face ao IoT-23 | `experiments/comparar_replay.py` |
| `zta/`, `zta_baseline/` | demonstração dos casos de uso ZTA e da baseline do Zeek | ver `README_decisao_contencao.md` |
