"""Treina e valida a Random Forest com divisão por captura (Eq. rf do relatório).

Autor original: Rafael Silva. Correções: a pipeline é ajustada só no treino e reutilizada,
o bundle guarda o ``RFScore`` (e não as previsões), o limiar é o percentil 99 dos benignos
da validação (FPR 1 %) e as features excluem ``ts`` e as portas em bruto.

Uso (na pasta parte2/):
    python training/train_rf.py               # com a categoria da porta  -> models/rf
    python training/train_rf.py --sem-porta   # sem informação de porta   -> models/rf-sem-porta
"""
from __future__ import annotations

import argparse

from comum import SEED, FeaturePipeline, avaliar, carregar, gravar, limiar_fpr
from sklearn.ensemble import RandomForestClassifier

from srsi.models import ModelBundle, RFScore


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sem-porta", action="store_true")
    ap.add_argument("--arvores", type=int, default=100)
    args = ap.parse_args()
    usar_porta = not args.sem_porta

    treino = carregar("treino")
    pipeline = FeaturePipeline(usar_porta=usar_porta).fit(treino)          # fit SÓ no treino
    X, y = pipeline.transform(treino), treino["label"].astype(int).to_numpy()

    rf = RandomForestClassifier(n_estimators=args.arvores, class_weight="balanced_subsample",
                                max_depth=20, min_samples_leaf=2, max_samples=0.5,
                                random_state=SEED, n_jobs=-1)
    rf.fit(X, y)

    val = carregar("validacao")
    scorer = RFScore(rf)
    s_val = scorer(pipeline.transform(val))                                  # mesma pipeline
    limiar = limiar_fpr(s_val[val["label"].astype(int).to_numpy() == 0])

    bundle = ModelBundle(name="rf" if usar_porta else "rf-sem-porta", scorer=scorer,
                         threshold=limiar, features=pipeline)
    gravar(bundle, author="Rafael Silva", notes="RandomForest supervisionada (balanced_subsample)")
    importancias = dict(sorted(zip(pipeline.feature_names_, rf.feature_importances_.round(4).tolist()),
                               key=lambda kv: -kv[1]))
    avaliar(bundle, "supervisionado", {"importancia_features": importancias})


if __name__ == "__main__":
    main()
