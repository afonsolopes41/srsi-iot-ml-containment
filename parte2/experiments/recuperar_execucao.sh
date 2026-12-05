#!/usr/bin/env bash
# Guarda os logs atuais (logs/) como uma execução, se o run_scenario.sh foi interrompido
# depois do replay (ex.: o PC suspendeu). Uso: ./experiments/recuperar_execucao.sh S2 rf 1
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1
CEN=$1; MODELO=$2; RUN=$3
case "$CEN" in
  S1) NO=device1;  PCAP=s1_somfy_60min.pcap;       CAP=CTU-Honeypot-Capture-7-1 ;;
  S2) NO=attacker; PCAP=s2_mirai_34-1_20min.pcap;  CAP=CTU-IoT-Malware-Capture-34-1 ;;
  S3) NO=attacker; PCAP=s3_torii_20-1_15min.pcap;  CAP=CTU-IoT-Malware-Capture-20-1 ;;
esac
DEST="results/$CEN/$MODELO/run$RUN"
rm -rf "$DEST" && mkdir -p "$DEST" && cp -r logs/. "$DEST/"
printf '{"cenario":"%s","modelo":"%s","run":%s,"no":"%s","pcap":"%s","captura":"%s","margem_s":%s,"k":%s,"w":%s,"timeout_s":%s,"recuperada":true}\n' \
  "$CEN" "$MODELO" "$RUN" "$NO" "$PCAP" "$CAP" 120 "${DECISION_K:-3}" "${DECISION_W:-10}" "${DECISION_TIMEOUT_S:-300}" > "$DEST/run.json"
PY=${PY:-.venv/Scripts/python.exe}; [[ -x "$PY" ]] || PY=python
"$PY" experiments/resumir_execucao.py "$DEST"
