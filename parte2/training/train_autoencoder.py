"""Treina o autoencoder (MLPRegressor X -> X, só fluxos benignos) e grava models/<nome>/.

Uso (a partir de parte2/):
    python training/train_autoencoder.py
    python training/train_autoencoder.py --no-port          # ensaio de controlo (sem porta)

Regras (data/splits.json, docs/interfaces.md §3):
* treino: fluxos benignos (label 0) das capturas de "treino";
* limiar: percentil (1 - FPR alvo) do erro de reconstrução nos fluxos benignos da "validacao"
  (FPR alvo 1 % -> p99). O score é o erro quadrático médio de reconstrução (maior = mais suspeito).
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
from sklearn.neural_network import MLPRegressor

from common import ROOT, load_captures, load_split_names, subsample  # também põe src/ no sys.path
from srsi.features import FeaturePipeline
from srsi.metrics import compute_metrics, threshold_for_fpr
from srsi.models import AEScore, ModelBundle, save_bundle


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", default=None, help="pasta em models/ (por omissão: autoencoder[-sem-porta])")
    ap.add_argument("--no-port", action="store_true", help="retira a porta de destino agrupada")
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--hidden", type=int, default=None, help="neurónios da 1.ª camada (por omissão n_features/2)")
    ap.add_argument("--max-iter", type=int, default=200)
    ap.add_argument("--max-train", type=int, default=0,
                    help="máx. de fluxos benignos de treino (0 = todos, como no splits.json)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--models-dir", type=Path, default=ROOT / "models", help="pasta de saída (por omissão models/)")
    ap.add_argument("--author", default="Rafael Reis")
    args = ap.parse_args(argv)

    use_port = not args.no_port
    name = args.name or ("autoencoder" if use_port else "autoencoder-sem-porta")
    train_caps = load_split_names("treino")
    val_caps = load_split_names("validacao")

    # --- treino: só benignos -------------------------------------------------------------
    df_train = load_captures(train_caps)
    benign = subsample(df_train[df_train["label"] == 0], args.max_train, args.seed)
    print(f"Treino: {len(benign):,} fluxos benignos de {len(train_caps)} capturas")

    # §2: a pipeline aprende min/max e categorias em TODO o conjunto de treino (a mesma para
    # todos os modelos); só o estimador é treinado apenas com benignos.
    fp = FeaturePipeline(use_port=use_port).fit(df_train)
    X_train = fp.transform(benign)
    n_feat = X_train.shape[1]
    h = args.hidden or max(n_feat // 2, 2)
    layers = (h, max(h // 2, 1), h)
    print(f"Features: {n_feat} (use_port={use_port}); camadas {layers}")

    model = MLPRegressor(hidden_layer_sizes=layers, activation="relu", solver="adam",
                         max_iter=args.max_iter, early_stopping=True, n_iter_no_change=10,
                         random_state=args.seed)
    model.fit(X_train, X_train)
    print(f"Treino concluído em {model.n_iter_} iterações")

    # --- limiar: FPR alvo nos benignos da validação --------------------------------------
    df_val = load_captures(val_caps)
    val_benign = df_val[df_val["label"] == 0]
    if len(val_benign) < 100:
        print(f"AVISO: só {len(val_benign)} fluxos benignos na validação; o limiar é pouco estável")
    scorer = AEScore(model)
    threshold = threshold_for_fpr(scorer(fp.transform(val_benign)), args.target_fpr)
    print(f"Limiar ({100 * (1 - args.target_fpr):g}º percentil benigno de validação): {threshold:.6g}")

    bundle = ModelBundle(name=name, scorer=scorer, threshold=threshold, features=fp)
    out = save_bundle(
        bundle, args.models_dir / name,
        train_captures=train_caps, val_captures=val_caps, target_fpr=args.target_fpr,
        threshold_rule=f"p{100 * (1 - args.target_fpr):g} benigno val", use_port=use_port,
        author=args.author, model_type="Autoencoder (MLPRegressor)",
        hidden_layer_sizes=list(layers), n_train_samples=int(len(benign)), seed=args.seed,
    )

    # --- verificação rápida na validação (só informativa; a avaliação é evaluate_offline.py)
    s_val = scorer(fp.transform(df_val))
    m = compute_metrics(df_val["label"], s_val >= threshold, s_val)
    print(f"Validação: FPR={m['fpr']}, recall={m['recall']}, AUC={m['auc']}")
    print(f"Modelo guardado em '{out}'")


if __name__ == "__main__":
    main()
