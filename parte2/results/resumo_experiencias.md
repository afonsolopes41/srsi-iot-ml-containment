# Resultados das experiências (média das repetições)

T em segundos a contar do 1.º fluxo malicioso do replay; S1 é só benigno (qualquer quarentena é indevida).

| cenário | modelo | contido | T_deteção | T_c | T_resposta | quarentenas indevidas | sinalizados antes do ataque | CPU média/máx (%) | memória máx (MiB) | rep. |
|---|---|---|---|---|---|---|---|---|---|---|
| S1 | autoencoder | n/a | — | — | — | 0.0 | 15 | 1.56 / 7.66 | 231 | 1 |
| S1 | baseline | n/a | — | — | — | 0.0 | 0 | 1.46 / 2.06 | 134 | 1 |
| S1 | iforest | n/a | — | — | — | 0.0 | 0 | 2.60 / 13.76 | 241 | 1 |
| S1 | rf | n/a | — | — | — | 0.0 | 0 | 2.72 / 16.03 | 254 | 1 |
| S1 | rf-sem-porta | n/a | — | — | — | 0.0 | 0 | 2.74 / 15.98 | 255 | 1 |
| S2 | autoencoder | 0/1 | 30.3 | — | — | 0.0 | 0 | 2.29 / 9.23 | 230 | 1 |
| S2 | baseline | 0/1 | — | — | — | 0.0 | 0 | 1.56 / 3.96 | 134 | 1 |
| S2 | iforest | 1/1 | 5.2 | 766.5 | 761.30 | 1.0 | 5 | 4.75 / 22.73 | 241 | 1 |
| S2 | rf | 1/1 | 5.2 | 375.2 | 369.98 | 1.0 | 25 | 4.01 / 15.59 | 253 | 1 |
| S2 | rf-sem-porta | 0/1 | 5.2 | — | — | 0.0 | 3 | 6.01 / 41.30 | 255 | 1 |
| S3 | autoencoder | 0/1 | — | — | — | 0.0 | 0 | 2.04 / 10.84 | 230 | 1 |
| S3 | baseline | 0/1 | — | — | — | 0.0 | 0 | 1.52 / 2.29 | 134 | 1 |
| S3 | iforest | 0/1 | — | — | — | 0.0 | 0 | 3.30 / 15.74 | 241 | 1 |
| S3 | rf | 0/1 | 292.9 | — | — | 0.0 | 0 | 3.58 / 15.81 | 253 | 1 |
| S3 | rf-sem-porta | 0/1 | — | — | — | 0.0 | 0 | 3.71 / 17.10 | 254 | 1 |
