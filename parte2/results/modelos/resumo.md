# Avaliação offline dos modelos (limiar à FPR de 1 % na validação)

| modelo | tipo | limiar | FPR val. | FPR teste | recall teste | precisão teste | AUC teste | recall Mirai 34-1 | recall Torii 20-1 / 21-1 | µs/fluxo |
|---|---|---|---|---|---|---|---|---|---|---|
| rf | supervisionado | 0.5496 | 3.2 % | 0.3 % | 12.2 % | 99.2 % | 0.982 | 12.2 % | 6.2 % / 7.1 % | 3.8 |
| rf-sem-porta | supervisionado | 0.8911 | 1.4 % | 0.1 % | 0.0 % | 11.1 % | 0.996 | 0.0 % | 0.0 % / 0.0 % | 3.4 |
| iforest | nao-supervisionado | 0.739 | 1.3 % | 0.2 % | 0.0 % | 38.1 % | 0.336 | 0.0 % | 6.2 % / 7.1 % | 6.0 |
| iforest-benignos | semi-supervisionado | 0.7181 | 1.1 % | 0.0 % | 1.8 % | 99.7 % | 0.556 | 1.8 % | 6.2 % / 7.1 % | 6.4 |
| autoencoder | semi-supervisionado | 0.04852 | 1.0 % | 0.0 % | 0.0 % | 76.9 % | 0.458 | 0.0 % | 6.2 % / 14.3 % | 4.2 |
