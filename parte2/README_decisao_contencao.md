# Decisão, contenção, baseline Zeek e ZTA — SRSI, Parte 2

**Responsável:** Gonçalo Batista

**Branches de desenvolvimento:** `parte2-decisao` e `parte2-kw-zta`

Este documento descreve a implementação da regra de decisão k de w, do bloqueio
e libertação de dispositivos IoT através do nftables, da baseline de varrimentos
do Zeek, da avaliação dos parâmetros k e w e dos quatro casos de utilização
Zero Trust (ZTA). Inclui os ficheiros criados e alterados, a configuração,
os comandos de teste, os resultados e o trabalho ainda pendente.

O documento complementa o `README.md` geral, sem o substituir. Todos os comandos
são executados na pasta `parte2/` e, salvo indicação em contrário, utilizam PowerShell.
É necessário ter o Python, o Docker com Compose e o Docker Desktop operacional para
os testes que utilizam contentores. O teste unitário de `decision.py` pode ser executado sem Docker; os novos testes
dos serviços são executados no gateway para reutilizar as dependências instaladas.
Manter o isolamento original do laboratório: não alterar rotas nem permitir a saída
do tráfego de teste para redes externas.

## 1. Ficheiros da implementação

### Ficheiros criados na primeira fase (7)

| Ficheiro | Função e motivo |
|---|---|
| `src/srsi/decision.py` | Mantém uma janela de fluxos distintos por IP e decide quando aplicar quarentena. Evita duplicados e ignora fluxos durante a quarentena e anteriores à libertação observada. |
| `src/srsi/containment.py` | Consulta, adiciona e remove IPs no set do nftables. Confirma o bloqueio e evita renovar uma quarentena ativa. |
| `src/srsi/decision_service.py` | Liga a classificação dos fluxos à decisão e à firewall. Sincroniza o estado da quarentena, acompanha `flows.jsonl` e regista decisões confirmadas. |
| `src/srsi/baseline_service.py` | Liga os alertas de varrimento do Zeek à contenção, sem utilizar a regra k de w. Ignora alertas antigos e de dispositivos já bloqueados. |
| `gateway/zeek/baseline.zeek` | Carrega o pacote de deteção de varrimentos, configura a rede local, a supressão de alertas e a escrita imediata dos avisos. |
| `tests/test_decision.py` | Sete testes unitários da regra de decisão, sem depender da firewall. |
| `tests/integration_decision_service.py` | Cinco testes da ligação entre a decisão e o nftables real no gateway. |

### Ficheiros alterados na primeira fase (3)

| Ficheiro | Alteração e motivo |
|---|---|
| `docker-compose.yml` | Acrescenta as variáveis de configuração dos modos de deteção, da regra k de w e da duração da quarentena. |
| `gateway/Dockerfile` | Instala o Git, as dependências do zkg e o pacote bro-simple-scan durante a construção da imagem, sem dar acesso à Internet ao gateway em execução. |
| `gateway/entrypoint.sh` | Seleciona o serviço correspondente ao modo configurado e inicia-o automaticamente quando a contenção está ativa. |

O `gateway/zeek/local.zeek` foi reposto na versão original: as configurações
específicas da baseline estão em `baseline.zeek`. A tabela e as regras nftables
existentes foram reutilizadas; não foi necessário modificar `gateway/nft/srsi.nft`.

## 2. Funcionamento

- **Modo ML:** Zeek → `detector.py` → `flows.jsonl` → `decision_service.py` → `decision.py` + `containment.py` → nftables.
- **Modo baseline:** Zeek + `bro-simple-scan` → `notice.log` → `baseline_service.py` → `containment.py` → nftables.

A regra de decisão mantém uma janela dos últimos **w fluxos distintos por IP de origem**.
Quando pelo menos **k** desses fluxos são classificados como suspeitos (`flagged=True`),
é proposta uma quarentena. Os fluxos normais também entram na janela; os registos
parciais do mesmo UID não são contabilizados como novos fluxos.

O bloqueio é aplicado ao set `inet srsi quarantine`. O nftables descarta o tráfego
encaminhado de origem ou destino dos IPs em quarentena, incluindo ligações já estabelecidas.
A expiração é automática. O serviço de decisão ignora fluxos dos dispositivos bloqueados,
limpa a janela após a libertação e rejeita fluxos cujo início seja anterior ou igual
à referência temporal da libertação. Quando existe uma previsão de expiração válida,
utiliza o menor valor entre essa previsão e o instante em que observa a remoção do IP.
Caso contrário, utiliza o instante de observação. Esta referência não é uma notificação
exata do kernel. Uma quarentena ativa não é renovada por novos pedidos de bloqueio.

A baseline usa os alertas `Scan::Port_Scan`, `Scan::Address_Scan` e `Scan::Random_Scan`
do pacote `bro-simple-scan` (versão 4.1 testada com Zeek 9.0.1). Como o pacote tem os
seus próprios limiares, não utiliza a regra k-de-w. A supressão de alertas está definida
para 300 segundos, tal como a quarentena da baseline. Os modos não executam os dois
serviços de contenção em simultâneo.

## 3. Configuração

| Variável | Valor por omissão | Função |
|---|---|---|
| `DETECTION_MODE` | `ml` | Seleção entre `ml` e `baseline`. |
| `DECISION_ENABLED` | `0` | `1` ativa a contenção automática; `0` desativa-a. |
| `DECISION_K` | `3` | Limiar de fluxos suspeitos no modo ML. |
| `DECISION_W` | `10` | Número de fluxos distintos na janela ML. |
| `DECISION_TIMEOUT_S` | `300` | Duração da quarentena, em segundos. |
| `DETECTOR_MODEL` | `/opt/srsi/models/baseline-placeholder` | Caminho do modelo dentro do gateway (modo ML). |

É necessário respeitar `1 <= k <= w`. Os valores de k e w são provisórios, até à
avaliação experimental. A configuração atual da baseline exige `DECISION_TIMEOUT_S=300`
quando a contenção automática está ativa. O `baseline-placeholder` é apenas um detetor
provisório, não um modelo ML treinado nem a baseline Zeek definitiva.

### Executar em modo ML (PowerShell)

Executar os comandos na pasta `parte2/`, com o Docker Desktop aberto.

```powershell
$env:DETECTION_MODE = "ml"
$env:DECISION_ENABLED = "1"
$env:DECISION_K = "3"
$env:DECISION_W = "10"
$env:DECISION_TIMEOUT_S = "300"
$env:DETECTOR_MODEL = "/opt/srsi/models/baseline-placeholder"
docker compose up -d --build
```

Para utilizar outro modelo, indicar em `DETECTOR_MODEL` o caminho do respetivo
bundle dentro do gateway. A classificação dos fluxos é uma entrada da regra de
decisão; o treino e a implementação dos modelos não fazem parte deste módulo.

### Executar em modo baseline Zeek (PowerShell)

```powershell
$env:DETECTION_MODE = "baseline"
$env:DECISION_ENABLED = "1"
$env:DECISION_TIMEOUT_S = "300"
docker compose up -d --build
```

O pacote Zeek é instalado na construção da imagem, que requer acesso às fontes das
dependências. Não é necessário dar acesso à Internet ao gateway em execução.

Para mudar de modo sem alterações à imagem, definir as variáveis pretendidas e executar
`docker compose up -d --force-recreate gateway`. Usar `docker compose down` para terminar
uma sessão completa. Se estiver a ser usada a configuração ZTA complementar, utilizar os dois
ficheiros Compose também no arranque, recriação e encerramento. Guardar os logs antes de iniciar uma nova experiência: a recriação
do gateway não limpa os ficheiros montados em `logs/`. Não executar serviços manuais
em paralelo com os serviços automáticos.

### Confirmar o arranque

```powershell
docker compose ps
docker compose logs gateway --tail 20
docker compose exec gateway ps -eo pid,args
docker compose exec gateway nft list set inet srsi quarantine
```

No modo ML com contenção ativa devem aparecer `srsi.detector` e
`srsi.decision_service`; no modo baseline, `srsi.baseline_service` e o script
`baseline.zeek`. O Zeek e o nftables são comuns aos dois modos.

## 4. Testes da decisão e contenção

Os comandos seguintes são para PowerShell, na pasta `parte2/`. Os testes são realizados
exclusivamente nos contentores do laboratório. O teste unitário da regra de decisão não precisa de Docker.

### 1. Testes unitários

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -p test_decision.py -v
```

Resultado observado: **7/7 testes passaram**, incluindo fluxos normais, limiar k,
UID repetido, janela w, IP externo, fluxos durante a quarentena e reinício após libertação.

### 2. Preparar o gateway para os testes manuais

Desativar a contenção automática para evitar interferência com os testes seguintes.
Guardar os resultados existentes antes de mudar de sessão.

```powershell
$env:DETECTION_MODE = "ml"
$env:DECISION_ENABLED = "0"
docker compose up -d --build
docker compose exec gateway nft list set inet srsi quarantine
```

Confirmar que o set está vazio antes dos testes. Se existir uma quarentena de um teste
anterior, deixar expirar antes de prosseguir.

### 3. Bloqueio, isolamento seletivo e libertação automática

```powershell
docker compose exec attacker curl -m 3 http://10.20.0.10/
docker compose exec gateway python -c "from srsi.containment import Containment; c=Containment(); print(c.bloquear('10.10.3.10',90))"
docker compose exec gateway nft list set inet srsi quarantine
docker compose exec attacker curl -m 3 http://10.20.0.10/
docker compose exec device1 curl -m 3 http://10.20.0.10/
```

Esperado e observado: o atacante comunica antes do bloqueio, fica sem resposta durante
a quarentena e o `device1` continua a comunicar. Após a expiração dos 90 segundos,
consultar novamente o set e repetir o `curl` do atacante: o set deve estar vazio e a
resposta deve ser `srsi-server ok`. Os 90 segundos são usados apenas neste teste.

### 4. Não renovação de uma quarentena ativa

Com o set vazio, executar:

```powershell
docker compose exec gateway python -c "import time; from srsi.containment import Containment; c=Containment(); print('Primeiro bloqueio:', c.bloquear('10.10.3.10',30), flush=True); time.sleep(10); print('Segundo bloqueio:', c.bloquear('10.10.3.10',30), flush=True); time.sleep(21); print('Ainda em quarentena:', c.em_quarentena('10.10.3.10'))"
```

Esperado e observado: primeiro bloqueio confirmado por timestamp, segundo bloqueio
`None` e estado final `False`. A segunda tentativa não prolonga a quarentena.

### 5. Integração entre decisão e nftables

Com o gateway ativo, contenção automática desativada e set vazio:

```powershell
Get-Content tests/integration_decision_service.py -Raw | docker compose exec -T gateway python -
```

Resultado observado: **5/5 testes passaram** — quarentena automática, exclusão de fluxos
durante a quarentena, libertação automática, rejeição de fluxos antigos e novo bloqueio
por reincidência. Este teste utiliza fluxos simulados e um timeout de 15 segundos.

### 6. Baseline Zeek

Confirmar a instalação e a configuração:

```powershell
docker compose exec gateway zeek --version
docker compose exec gateway zkg list
docker compose exec gateway zeek -a /opt/srsi/zeek/local.zeek /opt/srsi/zeek/baseline.zeek
```

Para repetir o teste de deteção e contenção, utilizar uma sessão limpa no modo
baseline, arquivar os logs anteriores e verificar que o set está vazio. Utilizar
o tráfego sintético de varrimento já definido no laboratório ou a captura de teste
correspondente e consultar:

```powershell
docker compose exec gateway tail -n 1 /logs/zeek/notice.log
docker compose exec gateway cat /logs/gateway/decisions.jsonl
docker compose exec gateway nft list set inet srsi quarantine
docker compose exec attacker curl -m 3 http://10.20.0.10/
docker compose exec device1 curl -m 3 http://10.20.0.10/
```

O teste de varrimento sintético anterior produziu um alerta `Scan::Port_Scan` após
250 portas distintas. Foi confirmado o bloqueio automático, a libertação, a deteção
da reincidência sem reiniciar o serviço e a segunda libertação. Os testes completos
de contenção foram feitos com o serviço iniciado manualmente; o arranque automático
nos dois modos foi verificado separadamente. A avaliação ponta a ponta com as capturas
IoT-23 continua pendente.

### 7. Verificar a seleção dos serviços

Em cada modo, executar `docker compose exec gateway ps -eo pid,args`.
Com `DECISION_ENABLED=1`, esperar os seguintes processos:

| Processo | ML | Baseline |
|---|---|---|
| Zeek | Sim | Sim |
| `srsi.detector` | Sim | Não |
| `srsi.decision_service` | Sim | Não |
| `srsi.baseline_service` | Não | Sim |

Resultado observado: ambos os modos arrancaram separadamente, com os processos
esperados. Isto confirma o arranque, não a eficácia dos modelos definitivos.

### 8. Terminar os testes

Terminar qualquer serviço iniciado manualmente com Ctrl+C, arquivar os resultados
necessários e, quando já não for preciso o laboratório, executar:

```powershell
docker compose down
```

Se tiver sido utilizada a configuração complementar ZTA, executar antes:

```powershell
docker compose -f docker-compose.yml -f docker-compose.zta.yml down
```

## 5. Logs e resultados

| Ficheiro (na pasta `parte2/`) | Conteúdo |
|---|---|
| `logs/zeek/conn.log` | Registos finais de ligações. |
| `logs/zeek/conn_interim.log` | Registos parciais de ligações. |
| `logs/zeek/notice.log` | Alertas do Zeek, quando produzidos. |
| `logs/gateway/flows.jsonl` | Fluxos classificados pelo detetor Python. |
| `logs/gateway/decisions.jsonl` | Decisões de quarentena confirmadas, em ambos os modos. |
| `logs/gateway/decision.log` | Mensagens do serviço de decisão ML. |
| `logs/gateway/baseline.log` | Mensagens do serviço de contenção Zeek. |
| `logs/gateway/detector.log` | Mensagens do detetor Python. |

Cada decisão regista o IP (`orig_h`), a ação (`quarantine`), o modelo, o timeout,
a justificação, o instante de decisão (`t`) e o instante de confirmação do bloqueio
(`t_applied`). Na baseline, o modelo é `zeek-baseline`, existe o campo `notice_ts`
e os campos `k`, `w` e `n_flagged` são `null`.

A diferença `t_applied - t` mede o tempo de aplicação do bloqueio após a decisão;
não mede o tempo total desde o início do ataque. Os logs dos dois modos devem ser
arquivados separadamente para evitar misturar resultados. O `notice.log` pode não
existir até o Zeek produzir um alerta.

## 6. Segunda fase de desenvolvimento — k de w e ZTA

Branch: `parte2-kw-zta`.

### 6.1. Ficheiros criados

| Ficheiro | Finalidade |
|---|---|
| `experiments/avaliar_kw.py` | Avaliação experimental das combinações de k e w. |
| `docker-compose.zta.yml` | Configuração complementar para introduzir um novo dispositivo IoT. |
| `src/srsi/inventory.py` | Descoberta e registo automático de dispositivos através dos logs do Zeek. |
| `src/srsi/admin_release.py` | Libertação administrativa e registo da intervenção. |
| `src/srsi/feedback.py` | Associação das intervenções administrativas aos fluxos responsáveis pelas quarentenas. |
| `tests/test_decision_service_release.py` | Testes da sincronização das libertações no modo ML. |
| `tests/test_baseline_service.py` | Testes do serviço de contenção da baseline Zeek. |

### 6.2. Ficheiros modificados

| Ficheiro | Alteração |
|---|---|
| `src/srsi/containment.py` | Consulta dos detalhes dos elementos do set de quarentena, incluindo timeout e tempo restante, mantendo a interface anterior de consulta dos IPs. |
| `src/srsi/decision_service.py` | Gestão da expiração prevista e melhoria da referência temporal utilizada após a libertação. |
| `src/srsi/baseline_service.py` | Sincronização periódica com o nftables, incluindo períodos sem novos alertas e libertações administrativas. |
| `README_decisao_contencao.md` | Consolidação da documentação das duas fases. |

A configuração Docker original, as regras nftables e o algoritmo interno do pacote
bro-simple-scan foram preservados nesta segunda fase. Os novos mecanismos ZTA são
executados manualmente; não foi alterado o entrypoint para os iniciar automaticamente.

## 7. Avaliação dos parâmetros k e w

Foi desenvolvido um script para avaliar diferentes combinações dos parâmetros da regra de decisão.

- k: 1, 2, 3, 4, 5, 6, 8 e 10.
- w: 3, 5, 10, 15, 20 e 30.
- Restrição: 1 <= k <= w.

Foram avaliadas 40 combinações válidas, utilizando seis cenários simulados de 30 fluxos cada:
três legítimos e três comprometidos. Em cada cenário é avaliada a primeira decisão de
quarentena, se existir. A classificação dos fluxos é definida na simulação, não produzida
por um modelo treinado.

### 7.1. Execução

```powershell
$env:PYTHONPATH = "src"
python experiments/avaliar_kw.py
```

Os resultados são exportados para `results/kw_simulado.csv`, com separador `;` e vírgula decimal.

### 7.2. Métricas e critérios de seleção

São calculados os verdadeiros positivos (TP), verdadeiros negativos (TN), falsos positivos (FP),
falsos negativos (FN), precisão, recall, F1-score, accuracy e tempo médio até à decisão nos casos
comprometidos corretamente identificados. As métricas são calculadas por cenário/dispositivo,
não por fluxo individual.

A ordenação das combinações segue os seguintes critérios:

1. Maior F1-score.
2. Maior accuracy.
3. Menor número de falsos negativos.
4. Menor número de falsos positivos.
5. Menor tempo médio até à decisão.

A qualidade da decisão é prioritária relativamente à velocidade.

### 7.3. Resultados simulados

| Métrica | k=3, w=10 | k=4, w=15 |
|---|---:|---:|
| TP | 2 | 2 |
| TN | 2 | 3 |
| FP | 1 | 0 |
| FN | 1 | 1 |
| Precisão | 66,67% | 100% |
| Recall | 66,67% | 66,67% |
| F1-score | 66,67% | 80% |
| Accuracy | 66,67% | 83,33% |
| Tempo médio simulado | 4 s | 8 s |

A combinação k=4 e w=15 apresentou resultados favoráveis nos cenários simulados, ficando
empatada com k=4, w=20 e k=4, w=30 nas métricas e no tempo de decisão. Foi considerada uma
candidata provisória por utilizar a menor janela entre essas combinações empatadas.

Estes resultados não permitem selecionar definitivamente os parâmetros. A configuração
utilizada nos testes ZTA manteve k=3, w=10 e uma quarentena de 300 segundos.

A seleção definitiva deverá utilizar as classificações dos modelos treinados e dados de
validação independentes dos cenários reservados para teste. O script atual é uma avaliação
simulada e ainda não recebe automaticamente os resultados dos modelos definitivos.

## 8. Testes automatizados

| Componente | Testes aprovados |
|---|---:|
| Regra de decisão k de w | 7/7 |
| Integração entre decisão e nftables | 5/5 |
| Lógica de libertação ML | 4/4 |
| Serviço da baseline Zeek | 7/7 |
| **Total acumulado** | **23/23** |

Os 23 resultados correspondem aos testes executados ao longo das duas fases, não a uma
única execução de regressão após a última alteração. Para repetir os testes de integração,
utilizar o gateway sem contenção automática nem serviços manuais ativos e com o set vazio.

Execução dos novos testes, com o gateway ativo:

```powershell
Get-Content tests/test_decision_service_release.py -Raw | docker compose exec -T gateway python -
Get-Content tests/test_baseline_service.py -Raw | docker compose exec -T gateway python -
```

Os novos testes utilizam mocks para controlar o tempo e simular o estado da firewall.
Os testes de integração anteriores utilizam o nftables real.

## 9. Casos de utilização Zero Trust (ZTA)

Os quatro mecanismos foram implementados e demonstrados num ambiente Docker isolado.
Os testes ZTA 2 a 4 utilizaram classificações simuladas e contenção real.

### 9.1. ZTA 1 — Descoberta e registo de um novo dispositivo

Foi criada uma configuração complementar, `docker-compose.zta.yml`, que adiciona o dispositivo
`device3` à rede `iot4`.

- Dispositivo: 10.10.4.10.
- Gateway: 10.10.4.254.
- Sub-rede: 10.10.4.0/24.
- Heartbeat: pedido HTTP periódico ao servidor, com intervalo de cinco segundos entre ciclos.

Preparação, numa sessão sem outras experiências ativas e com os resultados anteriores arquivados:

```powershell
$env:DETECTION_MODE = "ml"
$env:DECISION_ENABLED = "0"
docker compose -f docker-compose.yml -f docker-compose.zta.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.zta.yml up -d --force-recreate gateway server device1 device2 attacker
```

O `device3` deve estar inicialmente desligado. Se tiver sido iniciado anteriormente, pará-lo
antes da experiência. Confirmar que o gateway possui a interface `10.10.4.254/24` e que está
espelhada para o Zeek.

Iniciar o inventário num terminal separado:

```powershell
docker compose exec gateway python -m srsi.inventory
```

Consultar o inventário antes de introduzir o novo dispositivo:

```powershell
docker compose exec gateway cat /logs/gateway/inventory_zta.json
```

Introduzir o novo dispositivo sem recriar o gateway:

```powershell
docker compose -f docker-compose.yml -f docker-compose.zta.yml up -d --no-deps device3
```

Consultar o inventário, a comunicação e a quarentena:

```powershell
docker compose exec gateway cat /logs/gateway/inventory_zta.json
docker compose -f docker-compose.yml -f docker-compose.zta.yml exec device3 curl -m 3 http://10.20.0.10/
docker compose exec gateway tail -n 5 /logs/nodes/device3.jsonl
docker compose exec gateway nft list set inet srsi quarantine
```

Resultado observado: o inventário passou de três para quatro dispositivos, sem reiniciar o
gateway ou o serviço de inventário. O novo dispositivo comunicou normalmente com o servidor;
os cinco heartbeats apresentados tiveram HTTP 200. O set de quarentena estava vazio.

A descoberta é passiva e baseada no IP de origem dos fluxos observados em `conn.log`. Os campos
`first_seen` e `last_seen` correspondem ao instante de processamento pelo inventário, não
necessariamente ao instante de início do fluxo. O inventário é reiniciado a cada execução.
Não constitui autenticação ou autorização da identidade do dispositivo, e a contenção automática
estava desativada neste teste.

### 9.2. ZTA 2 — Deteção e isolamento

Foram introduzidas classificações simuladas no serviço de decisão, mantendo a contenção real
através do nftables. Para preparar uma nova sessão de teste (apenas depois de arquivar os
ficheiros de uma sessão anterior), executar:

```powershell
docker compose exec gateway sh -lc ': > /tmp/zta2_flows.jsonl; : > /tmp/zta2_decisions.jsonl'
docker compose exec gateway python -m srsi.decision_service --flows /tmp/zta2_flows.jsonl --out /tmp/zta2_decisions.jsonl --k 3 --w 10 --timeout-s 300
```

Manter o serviço em execução num terminal separado. A contenção automática deve estar desativada.
Os fluxos simulados foram enviados ao ficheiro temporário, com os campos `orig_h`, `uid`, `ts`,
`partial`, `flagged`, `model` e `threshold`. Foram utilizados UIDs distintos e timestamps atuais
para os novos fluxos. Os fluxos antigos simulados utilizaram timestamps históricos.

Consultar os resultados durante a experiência:

```powershell
docker compose exec gateway nft list set inet srsi quarantine
docker compose exec gateway cat /tmp/zta2_decisions.jsonl
docker compose exec attacker curl -m 3 http://10.20.0.10/
docker compose exec device1 curl -m 3 http://10.20.0.10/
```

Resultados observados:

- Dois fluxos suspeitos não provocaram quarentena.
- O terceiro fluxo suspeito provocou o bloqueio.
- O acesso do dispositivo comprometido ao servidor foi interrompido.
- A comunicação dos três dispositivos legítimos foi mantida.
- O movimento lateral entre segmentos foi bloqueado (acesso HTTP do atacante ao `device1` falhou; o `device2` acedeu ao mesmo serviço).
- Uma transferência TCP já estabelecida foi interrompida após receber aproximadamente 409 KiB de um ficheiro de 2 MiB. A transferência deixou de progredir aos 26 s e o curl terminou aos 40 s, por velocidade insuficiente.

A decisão e a contenção foram validadas, mas a classificação pelos modelos ML definitivos
permanece pendente. O erro de timeout do curl durante a quarentena é esperado.

### 9.3. ZTA 3 — Libertação automática e reincidência

Foi demonstrado que:

- Dez fluxos suspeitos durante uma quarentena ativa não renovaram o bloqueio.
- A expiração ocorreu automaticamente.
- O dispositivo recuperou a comunicação.
- Cinco fluxos antigos, recebidos após a libertação, não provocaram novo bloqueio.
- Dez novos fluxos legítimos não provocaram quarentena.
- Uma nova quarentena foi aplicada após três novos fluxos suspeitos (F32, F33 e F34).

A terceira decisão registou três fluxos suspeitos numa janela de dez fluxos. O sistema manteve
a comunicação dos restantes dispositivos.

#### Tempos de aplicação da contenção nos testes ZTA 2 e 3

| Quarentena | Tempo de decisão até confirmação do bloqueio |
|---|---:|
| Primeira (F1–F3) | 13,86 ms |
| Segunda (F4–F6) | 13,93 ms |
| Terceira (F32–F34) | 17,90 ms |
| **Média** | **15,23 ms** |

São três medições da contenção real com classificações simuladas. Não representam o tempo total
de deteção nem o desempenho dos modelos ML.

### 9.4. ZTA 4 — Libertação administrativa

Foi simulado um falso positivo no dispositivo legítimo `device1` com três classificações
suspeitas (ZTA4_F1, ZTA4_F2 e ZTA4_F3).

Após o bloqueio, foi executada a libertação administrativa:

```powershell
docker compose exec gateway python -m srsi.admin_release --ip 10.10.1.10 --operator admin --reason "Falso positivo num dispositivo legitimo e critico"
```

A comunicação foi recuperada e a intervenção ficou registada em `logs/gateway/admin_actions.jsonl`.

| Métrica | Resultado |
|---|---:|
| Aplicação do bloqueio | 14,94 ms |
| Aplicação da libertação | 61,85 ms |
| Duração observada entre confirmações de bloqueio e libertação | 30,17 s |
| Duração inicialmente prevista | 300 s |
| Redução da duração do bloqueio | 89,94% |

A quarentena do dispositivo comprometido manteve-se independente da libertação do dispositivo
legítimo. Após a libertação, não foram registadas novas quarentenas do `device1` e dez novos
fluxos legítimos foram introduzidos sem interromper a comunicação. O teste específico de envio
de cinco fluxos antigos após a libertação manual tem resultados de estado consistentes com a
sua exclusão, mas a saída do comando de envio não foi apresentada na conversa; a confirmação
pode ser feita no ficheiro arquivado `flows_simulados.jsonl`.

O argumento `--operator` identifica o operador declarado, não constituindo um mecanismo de autenticação.

### 9.5. Feedback para os modelos

O módulo `feedback.py` associa as libertações administrativas às decisões de quarentena
correspondentes, utilizando o IP e os timestamps.

Comando utilizado durante a experiência, enquanto os ficheiros temporários ainda existiam:

```powershell
docker compose exec gateway python -m srsi.feedback --decisions /tmp/zta2_decisions.jsonl --actions /logs/gateway/admin_actions.jsonl --out /logs/gateway/feedback_zta.jsonl
```

Para regenerar o feedback a partir dos resultados já arquivados no anfitrião, sem Docker:

```powershell
$env:PYTHONPATH = "src"
python -m srsi.feedback --decisions results/zta/decisions.jsonl --actions results/zta/admin_actions.jsonl --out results/zta/feedback.jsonl
```

Foi produzido um registo de feedback associado aos UIDs `ZTA4_F1`, `ZTA4_F2` e `ZTA4_F3`.
Os registos ficam pendentes de revisão (`pending_review`) e não são automaticamente considerados
elegíveis para treino (`eligible_for_training: false`). O campo `simulated` distingue os
resultados deste modelo simulado.

O mecanismo não realiza o retreino nem confirma automaticamente os rótulos dos fluxos.
Utilizar os ficheiros da mesma execução para evitar associações incorretas. Uma libertação
administrativa não prova, por si só, que todos os fluxos sinalizados eram legítimos.

## 10. Validação experimental da baseline Zeek

Foi testada a baseline com Zeek 9.0.1, bro-simple-scan 4.1 e bro-is-darknet 2.2.
A experiência utilizou tráfego sintético de varrimento real dentro do laboratório Docker,
não classificações simuladas do modelo ML.

Para preparar a experiência, terminar primeiro os serviços manuais da sessão anterior,
guardar os resultados e selecionar o modo baseline:

```powershell
$env:DETECTION_MODE = "baseline"
$env:DECISION_ENABLED = "0"
docker compose -f docker-compose.yml -f docker-compose.zta.yml up -d --force-recreate --no-deps gateway
```

Iniciar manualmente o serviço da baseline num terminal separado, usando um ficheiro de decisões
exclusivo da experiência (arquivar ficheiros anteriores com o mesmo nome antes de o repetir):

```powershell
docker compose exec gateway python -m srsi.baseline_service --notices /logs/zeek/notice.log --out /logs/gateway/zta_baseline_decisions.jsonl --timeout-s 300
```

Após o tráfego de teste do laboratório, consultar os alertas e a quarentena:

```powershell
docker compose exec gateway cat /logs/zeek/notice.log
docker compose exec gateway cat /logs/gateway/zta_baseline_decisions.jsonl
docker compose exec gateway nft list set inet srsi quarantine
```

Os testes demonstraram:

- Deteção de um varrimento após 250 portas distintas.
- Aplicação automática da quarentena.
- Manutenção da comunicação legítima.
- Ausência de renovação da quarentena durante novas tentativas.
- Libertação automática.
- Deteção de reincidência sem reiniciar os serviços.
- Libertação administrativa antecipada.
- Ausência de um novo alerta e decisão no varrimento efetuado após a libertação antecipada, ainda dentro do intervalo de supressão configurado.

### 10.1. Tempos observados

| Métrica | Primeira quarentena | Segunda quarentena | Média |
|---|---:|---:|---:|
| Alerta → Decisão | 211,24 ms | 226,90 ms | 219,07 ms |
| Decisão → Bloqueio | 16,08 ms | 14,55 ms | 15,32 ms |
| Alerta → Bloqueio | 227,32 ms | 241,45 ms | 234,39 ms |

Estes resultados correspondem a duas medições individuais e não incluem o tempo desde o início
do varrimento. A ausência de novos alertas durante a quarentena não demonstra, isoladamente,
que todas as tentativas foram observadas ou ignoradas internamente.

### 10.2. Libertação administrativa

A segunda quarentena foi terminada administrativamente após aproximadamente 64,30 segundos.
A aplicação da libertação demorou 27,89 ms.

```powershell
docker compose exec gateway python -m srsi.admin_release --ip 10.10.3.10 --operator admin --reason "Teste de libertacao antecipada da baseline Zeek" --out /logs/gateway/zta_baseline_admin_actions.jsonl
```

Após a libertação, foi executado um novo varrimento antes do fim do intervalo de supressão
originalmente configurado. Não foi produzido um terceiro alerta nem uma terceira decisão.
O set permaneceu vazio.

### 10.3. Limitação identificada

A libertação administrativa no nftables não termina necessariamente a supressão interna do Zeek.
O pacote bro-simple-scan mantém os seus próprios mecanismos de contabilização e identificação
de scanners conhecidos, independentes do estado da firewall. A análise do código do pacote
mostrou que a tabela de tentativas do scanner é apagada após a deteção e que novas tentativas
são ignoradas enquanto o IP estiver na tabela `known_scanners`.

O instante exato do fim da supressão não foi medido; a duração configurada de 300 segundos
não garante sincronização exata com a expiração do nftables. Também não foi demonstrado que
todas as tentativas iniciadas durante o bloqueio, mas processadas posteriormente pelo Zeek,
são excluídas do estado interno da deteção.

Optou-se por preservar o comportamento original da baseline, para manter uma referência de
comparação com a solução baseada em ML.

### 10.4. Comparação funcional

| Funcionalidade | Lógica ML (classificações simuladas) | Baseline Zeek |
|---|---|---|
| Quarentena automática e seletiva | Validada | Validada |
| Não renovação da quarentena | Validada | Validada |
| Libertação automática | Validada | Validada |
| Reincidência após expiração | Validada | Validada |
| Libertação administrativa | Validada | Validada |
| Exclusão de fluxos antigos | Validada nos testes controlados de expiração automática | Estado interno do Zeek não sincronizado com a firewall |
| Retoma da lógica de decisão após libertação manual | Prevista após sincronização | Deteção não garantida durante a supressão |
| Feedback com UIDs dos fluxos | Disponível | Alertas sem UIDs de fluxos responsáveis |

Esta comparação é funcional. Não constitui uma comparação de precisão, recall ou F1-score
entre modelos treinados e a baseline.

## 11. Resultados experimentais

| Localização | Conteúdo |
|---|---|
| `results/kw_simulado.csv` | Resultados das 40 combinações de k e w. |
| `results/zta/` | Fluxos simulados, decisões, inventário, intervenções administrativas, feedback e configuração do laboratório. |
| `results/zta_baseline/` | Alertas, decisões, intervenções administrativas e configuração da baseline. |

### 11.1. Ficheiros dos testes ZTA

| Ficheiro em `results/zta/` | Conteúdo |
|---|---|
| `flows_simulados.jsonl` | Fluxos introduzidos manualmente no serviço de decisão. |
| `decisions.jsonl` | Quatro decisões de quarentena observadas. |
| `inventory.json` | Inventário final dos quatro dispositivos. |
| `admin_actions.jsonl` | Intervenção administrativa no device1. |
| `feedback.jsonl` | Registo candidato a revisão, não elegível para treino. |
| `firewall.txt` | Estado da configuração nftables no instante da cópia. |
| `interfaces.json` | Interfaces do gateway. |
| `device1.jsonl`, `device2.jsonl`, `device3.jsonl`, `attacker.jsonl` | Heartbeats completos guardados localmente. |

### 11.2. Ficheiros da baseline

| Ficheiro em `results/zta_baseline/` | Conteúdo |
|---|---|
| `notice.jsonl` | Dois alertas de varrimento do Zeek. |
| `decisions.jsonl` | Duas decisões de quarentena. |
| `admin_actions.jsonl` | Libertação administrativa do atacante. |
| `baseline.zeek` | Configuração da baseline utilizada. |
| `firewall.txt` | Estado da configuração nftables no instante da cópia. |
| `device1.jsonl`, `device2.jsonl`, `device3.jsonl`, `attacker.jsonl` | Heartbeats completos guardados localmente. |

As cópias completas dos heartbeats incluem registos de diferentes experiências. Devem ser
filtradas temporalmente antes da análise ou publicação; não são necessárias na entrega do
código. Os resultados simulados não devem ser utilizados como dados reais de treino.

Os ficheiros de `/tmp` no gateway são temporários e devem ser copiados antes de recriar o
contentor. Os ficheiros em `logs/` persistem no anfitrião e podem conter registos de sessões
anteriores, pelo que devem ser separados por experiência.

## 12. Trabalho pendente e limitações

- Integrar os modelos ML definitivos.
- Avaliar as combinações de k e w com dados reais de validação e adaptar o script para receber classificações reais.
- Selecionar definitivamente k e w.
- Executar os cenários S1, S2 e S3 com as capturas IoT-23.
- Comparar o desempenho dos modelos ML com a baseline Zeek, com métricas e condições equivalentes.
- Integrar e validar os mecanismos com os scripts de execução e avaliação dos colegas.
- Atualizar o contrato de interfaces e a documentação geral do grupo.
- Validar os registos de feedback antes de uma eventual utilização no retreino.

A referência temporal da libertação é estimada ou observada por sincronização periódica,
não sendo uma notificação exata do instante de remoção pelo kernel. Um fluxo iniciado entre
a remoção efetiva e a referência adotada pode ser rejeitado. Uma remoção e um novo bloqueio
externos entre duas consultas também podem não ser observados separadamente. A validade
experimental da solução está limitada aos comportamentos testados.

O inventário é reiniciado em cada execução e não autentica dispositivos. A libertação
administrativa também não inclui autenticação própria do operador. A associação do feedback
utiliza o IP e os timestamps, não um identificador global de quarentena.

Os testes realizados demonstram os mecanismos de decisão, contenção e recuperação num ambiente
controlado. Não demonstram uma implementação completa de Zero Trust nem a superioridade dos
modelos ML relativamente à baseline. Os parâmetros k=3, w=10 mantêm-se provisórios.
