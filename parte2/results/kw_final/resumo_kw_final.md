# Avaliação final da regra k de w

## 1. Objetivo

Avaliar o efeito dos parâmetros k e w na capacidade de contenção de dispositivos IoT, utilizando os cinco modelos treinados pelo grupo. A avaliação complementa `experiments/avaliar_kw.py` (cenários simulados) e `experiments/avaliar_kw_modelos.py` (avaliação offline inicial), sem substituir os resultados anteriores.

## 2. Metodologia

O script `experiments/avaliar_kw_final.py` carrega os modelos existentes, aplica os respetivos limiares de classificação e reutiliza a função `simular()` de `avaliar_kw_modelos.py`, que utiliza o `DecisionEngine` do protótipo. Os fluxos são ordenados pelo timestamp inicial e a regra opera por dispositivo, com uma duração de quarentena de 300 segundos. Os fluxos durante a quarentena são ignorados e a janela é reiniciada após a libertação.

Foram consideradas as seguintes combinações:

- k ∈ {1, 2, 3, 4, 5, 6, 8, 10};
- w ∈ {3, 5, 10, 15, 20, 30};
- restrição: 1 ≤ k ≤ w (40 combinações válidas).

A unidade de avaliação é o par captura–dispositivo principal. Foram selecionados seis pares, incluindo o dispositivo Somfy, que tinha sido excluído pela exigência de pelo menos 20 fluxos de origem na avaliação anterior. A seleção dos IPs baseou-se nos alvos dos cenários disponíveis e na distribuição dos fluxos das restantes capturas.

| Conjunto | Captura | IP | Benignos | Maliciosos | Total |
|---|---|---|---:|---:|---:|
| Validação | Malware 49-1 | 192.168.1.193 | 2 014 | 51 936 | 53 950 |
| Validação | Honeypot 5-1 | 192.168.2.3 | 979 | 0 | 979 |
| Teste | Malware 34-1 | 192.168.1.195 | 1 922 | 21 222 | 23 144 |
| Teste | Malware 20-1 | 192.168.100.103 | 3 191 | 16 | 3 207 |
| Teste | Malware 21-1 | 192.168.100.113 | 3 270 | 14 | 3 284 |
| Teste | Honeypot 7-1 | 192.168.1.158 | 6 | 0 | 6 |
| **Total** | | | **11 382** | **73 188** | **84 570** |

Na validação foram realizadas 400 simulações individuais (5 modelos × 40 combinações × 2 dispositivos), correspondentes a 200 resultados agregados. No teste foram avaliadas apenas as configurações selecionadas na validação e a configuração original (3,10), num total de 40 simulações individuais e 10 resultados agregados. O teste não foi utilizado para selecionar novamente k e w.

### 2.1. Métricas

- TP: dispositivo comprometido com pelo menos uma quarentena iniciada a partir do primeiro fluxo malicioso.
- FN: dispositivo comprometido sem quarentena iniciada a partir desse instante.
- FP: dispositivo exclusivamente benigno com pelo menos uma quarentena.
- TN: dispositivo exclusivamente benigno sem quarentena.
- Precisão = TP/(TP+FP); recall = TP/(TP+FN); F1 = 2TP/(2TP+FP+FN); accuracy = (TP+TN)/(TP+TN+FP+FN).
- Quarentenas indevidas: eventos de quarentena de dispositivos benignos ou anteriores ao primeiro fluxo malicioso de um dispositivo comprometido. São contabilizados separadamente dos FP ao nível do dispositivo.
- Tempo médio: média do intervalo entre o primeiro fluxo malicioso e a primeira quarentena iniciada a partir desse instante, apenas entre os TP.

Por convenção, as métricas com denominador nulo recebem zero. Quando não há TP, o tempo médio não é definido. O critério temporal de TP não prova, por si só, que o fluxo responsável pela quarentena era malicioso.

A ordenação das combinações utiliza, sucessivamente: maior F1, maior accuracy, menor FN, menor FP, menor número de quarentenas indevidas, menor tempo médio, menor w e menor k. A qualidade da decisão precede a rapidez.

## 3. Resultados de validação

| Modelo | Configuração | k | w | TP | TN | FP | FN | F1 (%) | Accuracy (%) | Quarentenas indevidas | Tempo médio (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| RF | Original | 3 | 10 | 1 | 1 | 0 | 0 | 100 | 100 | 0 | 3,95 |
| RF | Selecionada | 2 | 3 | 1 | 1 | 0 | 0 | 100 | 100 | 0 | 1,98 |
| RF sem porta | Original | 3 | 10 | 1 | 1 | 0 | 0 | 100 | 100 | 0 | 20,19 |
| RF sem porta | Selecionada | 1 | 3 | 1 | 1 | 0 | 0 | 100 | 100 | 0 | 6,43 |
| IF | Original | 3 | 10 | 1 | 0 | 1 | 0 | 66,67 | 50 | 2 | 3,95 |
| IF | Selecionada | 4 | 5 | 1 | 1 | 0 | 0 | 100 | 100 | 0 | 13,60 |
| IF só benignos | Original | 3 | 10 | 0 | 0 | 1 | 1 | 0 | 0 | 2 | — |
| IF só benignos | Selecionada | 1 | 3 | 1 | 0 | 1 | 0 | 66,67 | 50 | 24 | 20,31 |
| Autoencoder | Original | 3 | 10 | 0 | 0 | 1 | 1 | 0 | 0 | 2 | — |
| Autoencoder | Selecionada | 4 | 5 | 0 | 1 | 0 | 1 | 0 | 50 | 0 | — |

O RF e o RF sem porta conservaram as métricas de classificação e reduziram o tempo médio na validação. O IF eliminou os bloqueios indevidos, embora com maior tempo até à contenção. O IF só benignos passou a conter o dispositivo comprometido, mas gerou 24 quarentenas indevidas. O autoencoder eliminou as quarentenas indevidas sem conseguir conter o dispositivo comprometido.

## 4. Resultados de teste

| Modelo | Configuração | k | w | TP | TN | FP | FN | F1 (%) | Accuracy (%) | Quarentenas indevidas | Tempo médio (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| RF | Original | 3 | 10 | 1 | 1 | 0 | 2 | 50 | 50 | 1 | 311,27 |
| RF | Selecionada | 2 | 3 | 1 | 1 | 0 | 2 | 50 | 50 | 1 | 331,27 |
| RF sem porta | Original | 3 | 10 | 0 | 1 | 0 | 3 | 0 | 25 | 0 | — |
| RF sem porta | Selecionada | 1 | 3 | 1 | 1 | 0 | 2 | 50 | 50 | 1 | 276,23 |
| IF | Original | 3 | 10 | 1 | 1 | 0 | 2 | 50 | 50 | 1 | 756,70 |
| IF | Selecionada | 4 | 5 | 0 | 1 | 0 | 3 | 0 | 25 | 1 | — |
| IF só benignos | Original | 3 | 10 | 1 | 1 | 0 | 2 | 50 | 50 | 0 | 53 740,59 |
| IF só benignos | Selecionada | 1 | 3 | 3 | 1 | 0 | 0 | 100 | 100 | 0 | 97,51 |
| Autoencoder | Original | 3 | 10 | 0 | 1 | 0 | 3 | 0 | 25 | 0 | — |
| Autoencoder | Selecionada | 4 | 5 | 0 | 1 | 0 | 3 | 0 | 25 | 0 | — |

A configuração selecionada melhorou a contenção no RF sem porta e no IF só benignos, piorou-a no IF e não alterou a classificação por dispositivo do RF e do autoencoder. No RF, a configuração selecionada demorou cerca de 20 segundos adicionais até à primeira contenção válida no teste. Os tempos médios do IF só benignos original e selecionado não são diretamente equivalentes, pois incluem números diferentes de dispositivos contidos.

### 4.1. Análise complementar do IF só benignos (k=1, w=3)

| Captura | Fluxos maliciosos sinalizados | Fluxos benignos sinalizados | Quarentenas | Tempo até à primeira contenção (s) |
|---|---:|---:|---:|---:|
| Malware 34-1 | 388 | 0 | 88 | 7,19 |
| Malware 20-1 | 1 | 0 | 1 | 202,76 |
| Malware 21-1 | 1 | 0 | 1 | 82,59 |
| Honeypot 7-1 | 0 | 0 | 0 | — |
| **Total** | **390** | **0** | **90** | **97,51 (média dos TP)** |

Os 390 fluxos sinalizados dos quatro dispositivos selecionados eram efetivamente maliciosos. O recall por fluxo foi 390/21 252 = 1,84%, enquanto o recall por dispositivo foi 3/3 = 100%. A precisão por fluxo nesta amostra foi 100%. Isto ilustra que a contenção de um dispositivo não exige a identificação de todos os seus fluxos maliciosos. Contudo, k=1 permite bloquear com uma única sinalização, e a mesma configuração produziu 24 quarentenas indevidas na validação. Não é possível garantir a generalização deste desempenho.

## 5. Comparação com as experiências integradas do protótipo

Os resultados seguintes provêm de `results/resumo_experiencias.csv` da versão integrada do grupo. Os parâmetros ML utilizados foram k=3, w=10 e timeout=300 s. A baseline Zeek utiliza alertas de varrimento, não a regra k de w. Houve uma repetição por cenário e método.

| Método | S1: quarentenas indevidas | S2: contenção após ataque | S3: contenção após ataque |
|---|---:|---|---|
| RF | 0 | Sim | Não |
| RF sem porta | 0 | Não | Não |
| IF | 0 | Sim | Não |
| Autoencoder | 0 | Não | Não |
| Baseline Zeek | 0 | Não | Não |

### 5.1. Cenário S2 (Mirai)

| Método | Primeira sinalização após início do ataque (s) | Tempo até à contenção (s) | Quarentenas indevidas | CPU média (%) | Memória máxima (MiB) |
|---|---:|---:|---:|---:|---:|
| RF | 5,233 | 375,217 | 1 | 4,01 | 253,4 |
| RF sem porta | 5,222 | — | 0 | 6,01 | 254,7 |
| IF | 5,203 | 766,499 | 1 | 4,75 | 241,4 |
| Autoencoder | 30,258 | — | 0 | 2,29 | 230,4 |
| Baseline Zeek | — | — | 0 | 1,56 | 134,4 |

O RF obteve a contenção mais rápida entre os métodos que contiveram o dispositivo no cenário S2. O intervalo entre a primeira sinalização e a contenção foi 369,984 s para RF e 761,296 s para IF; não deve ser confundido com o tempo de aplicação da regra nftables. No S3, o RF sinalizou três registos, mas não houve quarentena. A baseline consumiu menos recursos, mas não conteve os dispositivos comprometidos em S2 ou S3.

O IF só benignos não participou nas experiências integradas. O seu resultado offline não constitui prova de desempenho no gateway. As capturas completas utilizadas offline e as janelas reproduzidas no protótipo não são equivalentes. Os tempos offline baseiam-se no início dos fluxos, ao contrário dos tempos online medidos por `resumir_execucao.py`.

## 6. Escolha dos parâmetros

Mantém-se k=3, w=10 como configuração de referência do protótipo, para preservar a correspondência com as experiências integradas já executadas. As configurações selecionadas na validação são alternativas avaliadas offline, não novos parâmetros implantados no gateway.

O IF só benignos com k=1, w=3 é uma candidata a futuras experiências integradas, dada a contenção dos três dispositivos comprometidos no teste. A recomendação é condicionada pelos bloqueios indevidos na validação e pela reduzida amostra. Não foi feita uma nova otimização usando o teste.

## 7. Validação da implementação integrada

- `python -m pytest -v`: 39/39 testes aprovados (8,04 s), incluindo os 18 testes unitários de decisão, libertação e baseline.
- `tests/integration_decision_service.py`: 5/5 verificações aprovadas com nftables real e classificações simuladas; set vazio no final.
- Total: 44 verificações aprovadas, das quais 23 relativas aos módulos de decisão, contenção e baseline (18 unitárias + 5 de integração).
- Inventário passivo: os quatro dispositivos foram registados e comunicaram com o servidor.
- Libertação administrativa: device1 bloqueado, device2 manteve comunicação; device1 foi libertado e recuperou a comunicação. Tempo entre pedido e confirmação da libertação: 32,47 ms.
- Feedback: foi reproduzido o registo pendente de revisão relativo aos UIDs ZTA4_F1, ZTA4_F2 e ZTA4_F3, a partir dos registos simulados arquivados; não elegível para treino automático.

As verificações complementares ZTA são testes manuais separados, não incluídos na contagem de 44. O inventário não autentica dispositivos, a identificação declarada do operador não constitui autenticação própria e o feedback não implementa retreino automático.

## 8. Reprodução e ficheiros

A partir da pasta `parte2/`, com as dependências do projeto instaladas:

```powershell
python experiments/avaliar_kw_final.py
python experiments/avaliar_kw_final.py --teste
python -m pytest -v
```

A primeira execução seleciona os parâmetros usando a validação e a segunda lê `melhores_combinacoes.csv` para a avaliação no teste.

| Ficheiro em `results/kw_final/` | Conteúdo | Registos |
|---|---|---:|
| `validacao.csv` | Métricas agregadas da validação | 200 |
| `validacao_dispositivos.csv` | Resultados individuais da validação | 400 |
| `melhores_combinacoes.csv` | Parâmetros selecionados por modelo | 5 |
| `teste.csv` | Métricas agregadas das configurações original e selecionada | 10 |
| `teste_dispositivos.csv` | Resultados individuais do teste | 40 |

Os resultados das verificações manuais finais são guardados separadamente em `results/validacao_final/`: `inventory.json`, `admin_actions.jsonl` e `feedback.jsonl`.

## 9. Limitações

- Apenas dois dispositivos na validação e quatro no teste, incluindo um único dispositivo benigno em cada conjunto. O benigno do teste tem somente seis fluxos de origem, limitando a capacidade de avaliar os falsos positivos.
- Os resultados de teste já tinham sido explorados na avaliação anterior do grupo; a separação na nova avaliação não transforma o teste num conjunto totalmente inédito.
- A simulação utiliza timestamps iniciais, não reproduz o momento real de observação dos fluxos pelo gateway e não modela os efeitos de bloquear tráfego sobre os fluxos observados posteriormente.
- O critério de contenção após o primeiro fluxo malicioso não demonstra causalidade para todos os modelos. A análise complementar confirmou os rótulos dos fluxos sinalizados pelo IF só benignos nos dispositivos selecionados.
- Uma repetição por cenário e método no protótipo; não foram estimadas medidas de variabilidade entre repetições.
- Não foi repetida a bateria integrada com parâmetros alternativos: as capturas PCAP não estavam disponíveis localmente. A validação do IF só benignos no gateway permanece uma possibilidade de trabalho futuro.
- Não é possível concluir que os parâmetros selecionados sejam universalmente ótimos ou que a solução constitua uma implementação completa de Zero Trust.

## 10. Proveniência dos resultados

Avaliação offline e testes finais: resultados apresentados nas execuções locais de `avaliar_kw_final.py`, `pytest` e testes Docker da branch `parte2-kw-final`. Resultados do protótipo: `results/resumo_experiencias.csv` e definição das métricas em `experiments/resumir_execucao.py` da versão integrada do projeto (main, commit 82df83b). Os números das tabelas estão arredondados para apresentação; os CSV conservam os valores da execução.
