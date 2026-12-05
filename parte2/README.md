# Parte 2 – Protótipo

*Gateway* em contentores Docker que extrai fluxos com o Zeek, deteta dispositivos IoT
comprometidos com Random Forest, Isolation Forest e autoencoder, e põe-nos em quarentena
com nftables. Contratos entre módulos:
[`docs/interfaces.md`](docs/interfaces.md).

## Arrancar o banco de ensaio

Requisitos: Docker com Compose v2 (Linux, macOS, ou Windows com Docker Desktop).

**No Windows**, clonar assim (os nomes dos PDF da Parte 1 excedem o limite de caminho):

```powershell
git clone -c core.longpaths=true https://github.com/afonsolopes41/srsi-iot-ml-containment.git
```

e correr o `smoke_test.sh` no Git Bash. Depois de alterar `gateway/entrypoint.sh` ou um
`Dockerfile`, usar `docker compose up -d --build` (esses ficheiros ficam dentro da imagem; os
scripts do Zeek, as regras nftables, `src/` e `models/` são montados e basta reiniciar).

```bash
cd parte2
docker compose up -d --build     # gateway, device1, device2, attacker, server
./scripts/smoke_test.sh          # verifica conn.log, ordem das regras, registos parciais e quarentena
docker compose down
```

Durante a execução:

```bash
tail -f logs/zeek/conn.log                                   # fluxos (JSON)
tail -f logs/nodes/device1.jsonl                             # heartbeat de um dispositivo
docker compose exec gateway nft list table inet srsi         # regras e set de quarentena
docker compose exec gateway nft add element inet srsi quarantine '{ 10.10.3.10 timeout 60s }'
```

As redes IoT não têm saída para a Internet: o isolamento é feito por rotas (o servidor não
tem rota por omissão e o gateway só encaminha para 10.20.0.0/24). Não é executado *malware*
real: o tráfego malicioso vem de capturas do IoT-23 reproduzidas com `tcpreplay`.

Modos do gateway (variáveis de ambiente lidas pelo `docker-compose.yml`):

| variável | valores | efeito |
|---|---|---|
| `DETECTION_MODE` | `ml` (omissão) / `baseline` | detetor com modelo de ML ou deteção de varrimentos do Zeek |
| `DETECTOR_MODEL` | `/opt/srsi/models/<nome>` | modelo usado pelo detetor (pasta em `models/`) |
| `DECISION_ENABLED` | `0` (omissão) / `1` | liga a decisão k-em-w e a quarentena automática |
| `DECISION_K`, `DECISION_W`, `DECISION_TIMEOUT_S` | 3, 10, 300 | parâmetros da decisão |

Exemplo: `DECISION_ENABLED=1 DETECTOR_MODEL=/opt/srsi/models/rf docker compose up -d`.

## Ambiente Python (treino e testes)

```bash
cd parte2
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest                                                 # 36 testes
```

## Treinar e avaliar os modelos (*offline*)

Os dados já processados estão em `data/processed/` (gerados por `training/prepare_dataset.py`
a partir do IoT-23) e a divisão por captura em `data/splits.json`.

```bash
python training/train_rf.py                 # models/rf            (Random Forest, com categoria da porta)
python training/train_rf.py --sem-porta     # models/rf-sem-porta
python training/train_iforest.py            # models/iforest       (sem rótulos)
python training/train_iforest.py --benignos # models/iforest-benignos
python training/train_autoencoder.py        # models/autoencoder   (só benignos)
python experiments/tabela_modelos.py        # results/modelos/resumo.md
python experiments/avaliar_kw_modelos.py    # results/kw/kw_modelos.md (regra k-em-w com scores reais)
```

O limiar de cada modelo é o percentil 99 dos scores dos fluxos benignos da validação
(FPR de 1 %), gravado no próprio modelo.

## Correr as experiências no protótipo

No Git Bash, a partir de `parte2/` (o PC tem de ficar ligado):

```bash
docker compose build                              # uma vez (ou depois de mudar o Dockerfile)
./experiments/run_scenario.sh S2 rf 1             # uma execução: cenário, modelo (ou "baseline"), repetição
./experiments/run_all.sh                          # bateria completa, ~6 h (rapido = só S2 e S3)
python experiments/tabela_resultados.py           # results/resumo_experiencias.md
```

Cenários: S1 = Somfy benigno (60 min, qualquer quarentena é indevida), S2 = Mirai 34-1
(20 min), S3 = Torii 20-1 (15 min). Cada execução fica em `results/<cenário>/<modelo>/run<N>/`
com os logs do Zeek, do detetor e da decisão e um `summary.json` (T_deteção, T_c,
T_resposta, quarentenas indevidas, CPU e memória do gateway).

Casos ZTA e libertação manual: ver `README_decisao_contencao.md` (Gonçalo).

## Estrutura

```
parte2/
  docker-compose.yml       redes iot1–iot3 e ext, gateway e nós
  docs/interfaces.md       contratos: registo de fluxo, features, modelos, logs, nftables
  gateway/                 imagem do gateway (Afonso)
    entrypoint.sh            nftables, espelho tc → Zeek, rotas
    zeek/                    local.zeek, conn-interim.zeek (registos parciais)
    nft/srsi.nft             tabela inet srsi: set de quarentena e cadeia forward
  node/                    imagem comum: dispositivos, atacante e servidor
    replay/                  tcprewrite/tcpreplay (Afonso)
  src/srsi/                pacote Python partilhado (corre offline e no gateway)
    zeeklog.py               leitura do IoT-23 e dos logs do gateway (esquema canónico)
    features.py              FeaturePipeline (Rafael Silva)
    models/                  ModelBundle e adaptadores de score (RF: R. Silva; IF/AE: R. Reis)
    detector.py              deteção online (Afonso)
    decision.py              janela k-de-w por dispositivo (Gonçalo)
    decision_service.py      decisão + contenção no gateway (Gonçalo)
    containment.py           operações sobre o set de quarentena (Gonçalo)
    baseline_service.py      baseline: notices do Zeek -> quarentena (Gonçalo)
    admin_release.py, feedback.py, inventory.py   casos ZTA (Gonçalo)
  training/                preparação de dados (Afonso), treino RF (R. Silva), IF/AE (R. Reis)
  models/                  modelos treinados (bundle.joblib + meta.json)
  experiments/             cenários S1/S2/S3, T_c, CPU/memória
  results/                 métricas e figuras (versionadas)
  tests/                   pytest
  scripts/                 smoke_test.sh, utilitários
  relatorio/               relatório da Parte 2 e guião do vídeo
  data/processed/          IoT-23 convertido (Parquet, versionado)
  data/raw/, pcaps/, logs/ não versionados
```
