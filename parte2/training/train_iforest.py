"""Treina o Isolation Forest (Eq. iforest do relatório).

Baseado no código do Rafael Reis (``train_iforest.py``: 200 árvores, contamination="auto",
limiar no percentil 99 dos benignos da validação), adaptado ao contrato dos modelos
(``ModelBundle`` + ``FeaturePipeline`` comum) para poder ser carregado no gateway.

Duas variantes:
    python training/train_iforest.py              # sem rótulos (todos os fluxos de treino) -> models/iforest
    python training/train_iforest.py --benignos   # só fluxos benignos (semi-supervisionado) -> models/iforest-benignos

A variante principal é a sem rótulos (a prometida na Parte 1); a outra é uma experiência extra.
"""
from __future__ import annotations

import argparse

from comum import SEED, FeaturePipeline, avaliar, carregar, gravar, limiar_fpr
from sklearn.ensemble import IsolationForest

from srsi.models import IFScore, ModelBundle


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--benignos", action="store_true", help="treinar só com fluxos benignos")
    ap.add_argument("--sem-porta", action="store_true")
    args = ap.parse_args()

    treino = carregar("treino")
    if args.benignos:
        treino = treino[treino["label"].astype(int) == 0]
    pipeline = FeaturePipeline(usar_porta=not args.sem_porta).fit(treino)

    modelo = IsolationForest(n_estimators=200, contamination="auto", random_state=SEED, n_jobs=-1)
    modelo.fit(pipeline.transform(treino))

    val = carregar("validacao")
    scorer = IFScore(modelo)
    s_val = scorer(pipeline.transform(val))
    limiar = limiar_fpr(s_val[val["label"].astype(int).to_numpy() == 0])

    nome = "iforest" + ("-benignos" if args.benignos else "") + ("-sem-porta" if args.sem_porta else "")
    bundle = ModelBundle(name=nome, scorer=scorer, threshold=limiar, features=pipeline)
    gravar(bundle, author="Rafael Reis", notes="IsolationForest " +
           ("treinado só com benignos" if args.benignos else "sem rótulos (todos os fluxos)"))
    avaliar(bundle, "semi-supervisionado" if args.benignos else "nao-supervisionado")


if __name__ == "__main__":
    main()
