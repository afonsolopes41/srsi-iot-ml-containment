#!/usr/bin/env bash
# Corre a bateria de experiências em sequência (uma repetição por combinação, por ordem de
# prioridade) e no fim gera results/resumo_experiencias.md.
#
# Uso (a partir de parte2/, no Git Bash; o PC tem de ficar ligado):
#   ./experiments/run_all.sh                 # tudo (~6 h)
#   ./experiments/run_all.sh rapido          # só S2 e S3 (~3 h 30)
#   RUNS="1 2" ./experiments/run_all.sh      # mais repetições
#
# Se uma execução falhar, passa à seguinte; as que já existem (summary.json) são saltadas,
# por isso pode ser interrompido e voltado a correr.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export MSYS_NO_PATHCONV=1
RUNS=${RUNS:-1}
MODELOS=${MODELOS:-"rf baseline iforest autoencoder rf-sem-porta"}
CENARIOS="S2 S3"; [[ "${1:-}" == "rapido" ]] || CENARIOS="S2 S3 S1"

for RUN in $RUNS; do
  for CEN in $CENARIOS; do
    for M in $MODELOS; do
      if [[ -f "results/$CEN/$M/run$RUN/summary.json" ]]; then
        echo "-- $CEN $M run$RUN já existe, a saltar"; continue
      fi
      ./experiments/run_scenario.sh "$CEN" "$M" "$RUN" || echo "!! falhou: $CEN $M run$RUN"
    done
  done
done
docker compose down >/dev/null 2>&1 || true
PY=${PY:-.venv/Scripts/python.exe}; [[ -x "$PY" ]] || PY=python
"$PY" experiments/tabela_resultados.py
