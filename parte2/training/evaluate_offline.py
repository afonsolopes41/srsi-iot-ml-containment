"""Avaliação offline de um ou mais modelos guardados (docs/interfaces.md §3 e §6).

Uso (a partir de parte2/):
    python training/evaluate_offline.py --model models/autoencoder models/iforest
    python training/evaluate_offline.py --model models/rf --split validacao
    python training/evaluate_offline.py --model models/rf --captures CTU-IoT-Malware-Capture-34-1

Funciona com qualquer ModelBundle (RF, IF, AE): usa ``bundle.score`` e o limiar guardado.
Por omissão avalia as capturas de "teste" de data/splits.json e grava
results/offline/<modelo>/metrics.json (Precision, Recall, F1, FPR, PAM, AUC, FPR alvo, capturas
de teste), com o desdobramento por captura (cenários S1–S3) e por tipo de ataque.
"""
from __future__ import annotations

import argparse
import json
import warnings
from pathlib import Path

from common import ROOT, load_captures, load_scenarios, load_split_names  # também põe src/ no sys.path
from srsi.metrics import compute_metrics, metrics_by_group, recall_by_label
from srsi.models import load_bundle


def _fmt(v) -> str:
    return "  n/d" if v is None else f"{v:.4f}"


def avaliar_modelo_offline(model_dir: Path, split: str, captures: list[str] | None,
                           out_root: Path) -> dict:
    bundle = load_bundle(model_dir)
    names = captures or load_split_names(split)

    overlap = set(names) & (set(bundle.meta.get("train_captures", []))
                            | set(bundle.meta.get("val_captures", [])))
    if overlap:
        warnings.warn(f"{model_dir.name}: avaliação inclui capturas usadas no treino/validação: "
                      f"{sorted(overlap)}")

    df = load_captures(names)
    scores = bundle.score(df)
    y_true = df["label"].to_numpy(dtype=int)
    y_pred = (scores >= bundle.threshold).astype(int)

    res = compute_metrics(y_true, y_pred, scores)
    res.update({
        "model_name": bundle.name,
        "threshold_used": float(bundle.threshold),
        "target_fpr": bundle.meta.get("target_fpr"),
        "use_port": bundle.meta.get("use_port"),
        "split": split if not captures else "personalizado",
        "test_captures": sorted(names),
        "por_captura": metrics_by_group(df["capture"], y_true, y_pred, scores),
        "recall_por_tipo": recall_by_label(df["detailed_label"], y_true, y_pred),
    })

    # Cenários S1–S3 (splits.json); o S3 junta as duas capturas Torii. Só os que estão em ``names``.
    cenarios = {}
    for cen, caps in load_scenarios().items():
        if set(caps) <= set(names):
            m = df["capture"].isin(caps).to_numpy()
            cenarios[cen] = {"capturas": caps,
                             **compute_metrics(y_true[m], y_pred[m], scores[m])}
    res["cenarios"] = cenarios

    out = out_root / model_dir.name
    out.mkdir(parents=True, exist_ok=True)
    (out / "metrics.json").write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n",
                                      encoding="utf-8")

    print(f"\n=== {bundle.name}  [{res['split']}, {len(names)} capturas, {len(df):,} fluxos] ===")
    print(f"limiar={bundle.threshold:.6g}  FPR alvo={res['target_fpr']}")
    for k in ("precision", "recall", "f1", "fpr", "pam_detected", "pam_actual", "auc"):
        print(f"  {k:<13}{_fmt(res[k])}")
    cm = res["confusion_matrix"]
    print(f"  TP={cm['TP']:,} FP={cm['FP']:,} TN={cm['TN']:,} FN={cm['FN']:,}")
    print("  por captura:  captura                          recall     fpr")
    for cap, m in res["por_captura"].items():
        print(f"                {cap:<32}{_fmt(m['recall'])}  {_fmt(m['fpr'])}")
    for cen, m in cenarios.items():
        print(f"  {cen}: recall={_fmt(m['recall'])} fpr={_fmt(m['fpr'])} "
              f"(positivos={m['confusion_matrix']['TP'] + m['confusion_matrix']['FN']:,}, "
              f"negativos={m['confusion_matrix']['TN'] + m['confusion_matrix']['FP']:,})")
    print(f"  -> {out / 'metrics.json'}")
    return res


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", nargs="+", required=True, type=Path, help="pastas models/<nome>")
    ap.add_argument("--split", default="teste", choices=["treino", "validacao", "teste"])
    ap.add_argument("--captures", nargs="*", default=None, help="avaliar só estas capturas")
    ap.add_argument("--out", type=Path, default=ROOT / "results" / "offline")
    args = ap.parse_args(argv)

    for model_dir in args.model:
        if not (model_dir / "bundle.joblib").is_file():
            print(f"Bundle não encontrado em '{model_dir}', a saltar.")
            continue
        avaliar_modelo_offline(model_dir, args.split, args.captures, args.out)


if __name__ == "__main__":
    main()
