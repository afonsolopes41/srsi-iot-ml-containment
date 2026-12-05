"""Treina o Isolation Forest e grava models/<nome>/.

Uso (a partir de parte2/):
    python training/train_iforest.py                  # sem rótulos, todas as capturas de treino
    python training/train_iforest.py --so-benignos    # só fluxos benignos -> models/iforest-benignos
    python training/train_iforest.py --no-port        # ensaio de controlo

Regras (data/splits.json, docs/interfaces.md §3):
* treino: capturas de "treino"; por omissão SEM usar rótulos (todos os fluxos);
* limiar: percentil (1 - FPR alvo) do score nos fluxos benignos da "validacao"
  (FPR alvo 1 % -> p99). Score = -score_samples (maior = mais anómalo).
"""
from __future__ import annotations

import argparse
from pathlib import Path

from sklearn.ensemble import IsolationForest

from common import ROOT, load_captures, load_split_names, subsample  # também põe src/ no sys.path
from srsi.features import FeaturePipeline
from srsi.metrics import compute_metrics, threshold_for_fpr
from srsi.models import IFScore, ModelBundle, save_bundle


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", default=None, help="pasta em models/ (por omissão: iforest[-benignos][-sem-porta])")
    ap.add_argument("--so-benignos", action="store_true",
                    help="VARIANTE fora do splits.json: treina só com benignos (usa rótulos)")
    ap.add_argument("--no-port", action="store_true", help="retira a porta de destino agrupada")
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--n-estimators", type=int, default=200)
    ap.add_argument("--max-samples", default="256", help="'auto', um inteiro ou uma fração (0-1)")
    ap.add_argument("--max-train", type=int, default=0,
                    help="máx. de fluxos de treino (0 = todos, como no splits.json)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--models-dir", type=Path, default=ROOT / "models", help="pasta de saída (por omissão models/)")
    ap.add_argument("--author", default="Rafael Reis")
    args = ap.parse_args(argv)

    use_port = not args.no_port
    name = args.name or ("iforest" + ("-benignos" if args.so_benignos else "")
                         + ("" if use_port else "-sem-porta"))
    ms = args.max_samples
    max_samples = ms if ms == "auto" else (float(ms) if "." in ms else int(ms))
    train_caps = load_split_names("treino")
    val_caps = load_split_names("validacao")

    # --- treino ----------------------------------------------------------------------------
    df_train = load_captures(train_caps)
    df_train = subsample(df_train, args.max_train, args.seed)
    fp = FeaturePipeline(use_port=use_port).fit(df_train)       # §2: ajustada a todo o treino
    if args.so_benignos:
        df_train = df_train[df_train["label"] == 0]
    print(f"Treino: {len(df_train):,} fluxos de {len(train_caps)} capturas "
          f"({'só benignos' if args.so_benignos else 'sem rótulos'})")

    X_train = fp.transform(df_train)
    print(f"Features: {X_train.shape[1]} (use_port={use_port})")

    # contamination não afeta score_samples; o limiar é fixado abaixo pela FPR alvo.
    model = IsolationForest(n_estimators=args.n_estimators, max_samples=max_samples,
                            contamination="auto", random_state=args.seed, n_jobs=-1)
    model.fit(X_train)

    # --- limiar: FPR alvo nos benignos da validação ---------------------------------------
    df_val = load_captures(val_caps)
    val_benign = df_val[df_val["label"] == 0]
    if len(val_benign) < 100:
        print(f"AVISO: só {len(val_benign)} fluxos benignos na validação; o limiar é pouco estável")
    scorer = IFScore(model)
    threshold = threshold_for_fpr(scorer(fp.transform(val_benign)), args.target_fpr)
    print(f"Limiar ({100 * (1 - args.target_fpr):g}º percentil benigno de validação): {threshold:.6g}")

    bundle = ModelBundle(name=name, scorer=scorer, threshold=threshold, features=fp)
    out = save_bundle(
        bundle, args.models_dir / name,
        train_captures=train_caps, val_captures=val_caps, target_fpr=args.target_fpr,
        threshold_rule=f"p{100 * (1 - args.target_fpr):g} benigno val", use_port=use_port,
        author=args.author, model_type="Isolation Forest",
        train_labels_used=bool(args.so_benignos), n_estimators=args.n_estimators,
        max_samples=str(max_samples), n_train_samples=int(len(df_train)), seed=args.seed,
    )

    s_val = scorer(fp.transform(df_val))
    m = compute_metrics(df_val["label"], s_val >= threshold, s_val)
    print(f"Validação: FPR={m['fpr']}, recall={m['recall']}, AUC={m['auc']}")
    print(f"Modelo guardado em '{out}'")


if __name__ == "__main__":
    main()
