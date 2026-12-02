# Decisão, contenção e baseline Zeek — SRSI, Parte 2

**Responsável:** Gonçalo Batista
**Branch de desenvolvimento:** `parte2-decisao`

Este documento descreve exclusivamente a implementação da regra de decisão k de w,
do bloqueio e libertação de dispositivos IoT através do nftables e da baseline de
varrimentos do Zeek. Inclui os ficheiros criados e alterados, a configuração, os
comandos de teste e o trabalho ainda pendente.

O documento complementa o `README.md` geral, sem o substituir. Todos os comandos
são executados na pasta `parte2/` e, salvo indicação em contrário, utilizam PowerShell.
É necessário ter o Python, o Docker com Compose e o Docker Desktop operacional para
os testes que utilizam contentores. Não é necessário Docker para os testes unitários.
Manter o isolamento original do laboratório: não alterar rotas nem permitir a saída
do tráfego de teste para redes externas.

## 1. Ficheiros da implementação

### Ficheiros criados (7)

| Ficheiro | Função e motivo |
|---|---|
| `src/srsi/decision.py` | Mantém uma janela de fluxos distintos por IP e decide quando aplicar quarentena. Evita duplicados e ignora fluxos durante a quarentena e anteriores à libertação observada. |
| `src/srsi/containment.py` | Consulta, adiciona e remove IPs no set do nftables. Confirma o bloqueio e evita renovar uma quarentena ativa. |
| `src/srsi/decision_service.py` | Liga a classificação dos fluxos à decisão e à firewall. Sincroniza o estado da quarentena, acompanha `flows.jsonl` e regista decisões confirmadas. |
| `src/srsi/baseline_service.py` | Liga os alertas de varrimento do Zeek à contenção, sem utilizar a regra k de w. Ignora alertas antigos e de dispositivos já bloqueados. |
| `gateway/zeek/baseline.zeek` | Carrega o pacote de deteção de varrimentos, configura a rede local, a supressão de alertas e a escrita imediata dos avisos. |
| `tests/test_decision.py` | Sete testes unitários da regra de decisão, sem depender da firewall. |
| `tests/integration_decision_service.py` | Cinco testes da ligação entre a decisão e o nftables real no gateway. |

### Ficheiros alterados (3)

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
limpa a janela após a libertação e rejeita fluxos com início anterior ao instante de
libertação observado. Uma quarentena ativa não é renovada por novos pedidos de bloqueio.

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
uma sessão completa. Guardar os logs antes de iniciar uma nova experiência: a recriação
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
exclusivamente nos contentores do laboratório. Os testes unitários não precisam de Docker.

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
