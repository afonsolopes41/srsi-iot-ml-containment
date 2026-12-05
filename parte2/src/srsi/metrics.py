"""Métricas de avaliação offline (docs/interfaces.md §6: Precision, Recall, F1, FPR, PAM, AUC).

Convenção: 1 = malicioso (positivo), 0 = benigno. ``y_pred`` = fluxo sinalizado
(score >= limiar). Uma métrica indefinida (ex.: recall numa captura só com benignos) fica
``None`` em vez de 0, para não parecer um mau resultado.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score


def _div(num: float, den: float) -> float | None:
    return float(num / den) if den > 0 else None


def compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: np.ndarray | None = None,
) -> dict:
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)
    if y_true.shape != y_pred.shape:
        raise ValueError(f"y_true {y_true.shape} e y_pred {y_pred.shape} têm formas diferentes")

    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    total = len(y_true)

    # PAM = proporção de amostras marcadas como maliciosas (detetada) vs. a real.
    pam_detected = float(np.mean(y_pred == 1)) if total else 0.0
    pam_actual = float(np.mean(y_true == 1)) if total else 0.0

    auc = None
    if y_scores is not None and len(np.unique(y_true)) > 1:
        auc = float(roc_auc_score(y_true, np.asarray(y_scores, dtype=float)))

    return {
        "precision": _div(tp, tp + fp),
        "recall": _div(tp, tp + fn),
        "f1": _div(2 * tp, 2 * tp + fp + fn),
        "fpr": _div(fp, fp + tn),
        "pam": pam_detected,          # alias de pam_detected (nome usado em §6)
        "pam_detected": pam_detected,
        "pam_actual": pam_actual,
        "auc": auc,
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "total_samples": total,
    }


def threshold_for_fpr(benign_scores: np.ndarray, target_fpr: float = 0.01) -> float:
    """Limiar tal que ~``target_fpr`` dos fluxos benignos fica com score >= limiar.

    Equivale ao percentil (1 - target_fpr) dos scores benignos (p99 para 1 %), a regra comum
    a todos os modelos (docs/interfaces.md §3).
    """
    s = np.asarray(benign_scores, dtype=float)
    s = s[np.isfinite(s)]
    if len(s) == 0:
        raise ValueError("Sem fluxos benignos para calibrar o limiar")
    if not 0.0 < target_fpr < 1.0:
        raise ValueError("target_fpr tem de estar em (0, 1)")
    return float(np.quantile(s, 1.0 - target_fpr))


def metrics_by_group(
    groups: pd.Series | np.ndarray,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_scores: np.ndarray | None = None,
) -> dict[str, dict]:
    """``compute_metrics`` por grupo (ex.: por captura). Útil para os cenários S1–S3."""
    g = np.asarray(groups)
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    scores = None if y_scores is None else np.asarray(y_scores)
    out = {}
    for name in sorted(pd.unique(g)):
        m = g == name
        out[str(name)] = compute_metrics(y_true[m], y_pred[m], None if scores is None else scores[m])
    return out


def recall_by_label(
    detailed_labels: pd.Series | np.ndarray,
    y_true: np.ndarray,
    y_pred: np.ndarray,
) -> dict[str, dict]:
    """Taxa de deteção por ``detailed_label`` entre os fluxos maliciosos (família/tipo de ataque)."""
    d = np.asarray(detailed_labels)
    y_true, y_pred = np.asarray(y_true, dtype=int), np.asarray(y_pred, dtype=int)
    out = {}
    for name in sorted(pd.unique(d[y_true == 1])):
        m = (d == name) & (y_true == 1)
        out[str(name)] = {"n": int(m.sum()), "detected": int(y_pred[m].sum()),
                          "recall": float(y_pred[m].mean())}
    return out
