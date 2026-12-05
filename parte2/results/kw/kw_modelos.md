# Regra k-em-w com os scores reais dos modelos (validação + teste)

5 dispositivos IoT (IPv4 privado, pelo menos 20 fluxos); 4 dispositivos com tráfego malicioso.

| modelo | k | w | infetados contidos | quarentenas indevidas | T_det mediana (s) |
|---|---|---|---|---|---|
| autoencoder | 1 | 5 | 3/4 | 24 | 41717.7 |
| autoencoder | 1 | 10 | 3/4 | 24 | 41717.7 |
| autoencoder | 1 | 20 | 3/4 | 24 | 41717.7 |
| autoencoder | 2 | 5 | 0/4 | 4 | - |
| autoencoder | 2 | 10 | 0/4 | 4 | - |
| autoencoder | 2 | 20 | 0/4 | 9 | - |
| autoencoder | 3 | 5 | 0/4 | 1 | - |
| autoencoder | 3 | 10 | 0/4 | 2 | - |
| autoencoder | 3 | 20 | 0/4 | 3 | - |
| autoencoder | 5 | 5 | 0/4 | 0 | - |
| autoencoder | 5 | 10 | 0/4 | 1 | - |
| autoencoder | 5 | 20 | 0/4 | 2 | - |
| iforest | 1 | 5 | 4/4 | 34 | 142.7 |
| iforest | 1 | 10 | 4/4 | 34 | 142.7 |
| iforest | 1 | 20 | 4/4 | 34 | 142.7 |
| iforest | 2 | 5 | 2/4 | 4 | 378.3 |
| iforest | 2 | 10 | 2/4 | 12 | 378.3 |
| iforest | 2 | 20 | 2/4 | 17 | 378.3 |
| iforest | 3 | 5 | 2/4 | 2 | 380.3 |
| iforest | 3 | 10 | 2/4 | 3 | 380.3 |
| iforest | 3 | 20 | 2/4 | 6 | 380.3 |
| iforest | 5 | 5 | 0/4 | 0 | - |
| iforest | 5 | 10 | 1/4 | 0 | 15.1 |
| iforest | 5 | 20 | 1/4 | 2 | 15.1 |
| iforest-benignos | 1 | 5 | 4/4 | 24 | 51.4 |
| iforest-benignos | 1 | 10 | 4/4 | 24 | 51.4 |
| iforest-benignos | 1 | 20 | 4/4 | 24 | 51.4 |
| iforest-benignos | 2 | 5 | 1/4 | 3 | 52450.6 |
| iforest-benignos | 2 | 10 | 1/4 | 6 | 52377.9 |
| iforest-benignos | 2 | 20 | 1/4 | 9 | 52287.1 |
| iforest-benignos | 3 | 5 | 1/4 | 1 | 53740.6 |
| iforest-benignos | 3 | 10 | 1/4 | 2 | 53740.6 |
| iforest-benignos | 3 | 20 | 1/4 | 3 | 52450.6 |
| iforest-benignos | 5 | 5 | 1/4 | 0 | 67765.6 |
| iforest-benignos | 5 | 10 | 1/4 | 0 | 55805.2 |
| iforest-benignos | 5 | 20 | 1/4 | 2 | 53913.2 |
| rf | 1 | 5 | 4/4 | 8 | 20997.0 |
| rf | 1 | 10 | 4/4 | 8 | 20997.0 |
| rf | 1 | 20 | 4/4 | 8 | 20997.0 |
| rf | 2 | 5 | 2/4 | 1 | 156.6 |
| rf | 2 | 10 | 2/4 | 1 | 143.9 |
| rf | 2 | 20 | 2/4 | 2 | 143.9 |
| rf | 3 | 5 | 2/4 | 1 | 191.8 |
| rf | 3 | 10 | 2/4 | 1 | 157.6 |
| rf | 3 | 20 | 2/4 | 1 | 152.6 |
| rf | 5 | 5 | 2/4 | 0 | 11089.1 |
| rf | 5 | 10 | 2/4 | 0 | 206.7 |
| rf | 5 | 20 | 2/4 | 0 | 167.4 |
| rf-sem-porta | 1 | 5 | 2/4 | 1 | 141.3 |
| rf-sem-porta | 1 | 10 | 2/4 | 1 | 141.3 |
| rf-sem-porta | 1 | 20 | 2/4 | 1 | 141.3 |
| rf-sem-porta | 2 | 5 | 1/4 | 1 | 17.1 |
| rf-sem-porta | 2 | 10 | 1/4 | 1 | 17.1 |
| rf-sem-porta | 2 | 20 | 2/4 | 1 | 473.2 |
| rf-sem-porta | 3 | 5 | 1/4 | 0 | 20.4 |
| rf-sem-porta | 3 | 10 | 1/4 | 0 | 20.2 |
| rf-sem-porta | 3 | 20 | 1/4 | 0 | 20.2 |
| rf-sem-porta | 5 | 5 | 1/4 | 0 | 27.6 |
| rf-sem-porta | 5 | 10 | 1/4 | 0 | 22.3 |
| rf-sem-porta | 5 | 20 | 1/4 | 0 | 22.3 |
