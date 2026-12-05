"""Treina o autoencoder (Eq. ae do relatório): reconstrução X -> X, score = erro quadrático médio.

Baseado no código do Rafael Reis (``train_autoencoder.py``, em PyTorch): mesma arquitetura
simétrica 32-16-8-16-32 com ReLU, Adam com taxa 1e-3, lotes de 256, treino só com fluxos
benignos e limiar no percentil 99 dos benignos da validação. Reescrito com o
``MLPRegressor`` do scikit-learn para o modelo poder ser carregado no gateway sem PyTorch
(contrato em docs/interfaces.md §3).

Uso (na pasta parte2/):
    python training/train_autoencoder.py   -> models/autoencoder
"""
from __future__ import annotations

import argparse

from comum import SEED, FeaturePipeline, avaliar, carregar, gravar, limiar_fpr
from sklearn.neural_network import MLPRegressor

from srsi.models import AEScore, ModelBundle


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sem-porta", action="store_true")
    ap.add_argument("--epocas", type=int, default=100)
    args = ap.parse_args()

    treino = carregar("treino")
    benignos = treino[treino["label"].astype(int) == 0]
    pipeline = FeaturePipeline(usar_porta=not args.sem_porta).fit(benignos)
    X = pipeline.transform(benignos)

    ae = MLPRegressor(hidden_layer_sizes=(32, 16, 8, 16, 32), activation="relu", solver="adam",
                      learning_rate_init=1e-3, batch_size=256, max_iter=args.epocas,
                      early_stopping=True, validation_fraction=0.1, n_iter_no_change=5,
                      random_state=SEED)
    ae.fit(X, X)

    val = carregar("validacao")
    scorer = AEScore(ae)
    s_val = scorer(pipeline.transform(val))
    limiar = limiar_fpr(s_val[val["label"].astype(int).to_numpy() == 0])

    nome = "autoencoder" + ("-sem-porta" if args.sem_porta else "")
    bundle = ModelBundle(name=nome, scorer=scorer, threshold=limiar, features=pipeline)
    gravar(bundle, author="Rafael Reis", notes=f"MLPRegressor 32-16-8-16-32, {ae.n_iter_} épocas")
    avaliar(bundle, "semi-supervisionado", {"epocas": int(ae.n_iter_)})


if __name__ == "__main__":
    main()
