"""Funções comuns aos três treinos (RF, Isolation Forest, autoencoder).

* carrega os Parquets de ``data/processed`` segundo ``data/splits.json`` (divisão por captura);
* ajusta o limiar à FPR-alvo nos fluxos benignos da validação (percentil 99 => FPR 1 %);
* avalia no conjunto de teste e grava ``results/modelos/<nome>.json``.

Os modelos são gravados em ``models/<nome>/`` (contrato em docs/interfaces.md §3), que é a
pasta montada no gateway em ``/opt/srsi/models``.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]           # parte2/
sys.path.insert(0, str(ROOT / "src"))                 # importar como ``srsi`` (igual ao gateway)

from sklearn.metrics import roc_auc_score  # noqa: E402

from srsi.features import FeaturePipeline  # noqa: E402,F401
from srsi.models import ModelBundle, save_bundle  # noqa: E402

TARGET_FPR = 0.01
SEED = 23


def splits() -> dict:
    return json.loads((ROOT / "data/splits.json").read_text(encoding="utf-8"))


def carregar(conjunto: str) -> pd.DataFrame:
    caps = splits()[conjunto]
    return pd.concat([pd.read_parquet(ROOT / "data/processed" / f"{c}.parquet") for c in caps],
                     ignore_index=True)


def limiar_fpr(scores_benignos: np.ndarray, fpr: float = TARGET_FPR) -> float:
    """Menor limiar com FPR <= fpr nos benignos (fluxo sinalizado se score >= limiar)."""
    return float(np.quantile(scores_benignos, 1.0 - fpr, method="higher"))


def avaliar(bundle: ModelBundle, nome_variante: str, extra: dict | None = None) -> dict:
    """Avalia na validação e no teste e grava results/modelos/<nome>.json."""
    out: dict = {"modelo": bundle.name, "variante": nome_variante,
                 "limiar": bundle.threshold, "target_fpr": TARGET_FPR}
    for conjunto in ("validacao", "teste"):
        df = carregar(conjunto)
        y = df["label"].astype(int).to_numpy()
        t0 = time.perf_counter()
        s = bundle.score(df)
        dt = time.perf_counter() - t0
        flag = s >= bundle.threshold
        tp = int((flag & (y == 1)).sum()); fp = int((flag & (y == 0)).sum())
        fn = int((~flag & (y == 1)).sum())
        r = {
            "fluxos": int(len(y)), "benignos": int((y == 0).sum()), "maliciosos": int((y == 1).sum()),
            "fpr": float(flag[y == 0].mean()) if (y == 0).any() else None,
            "recall": float(flag[y == 1].mean()) if (y == 1).any() else None,
            "precisao": tp / (tp + fp) if tp + fp else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if tp else 0.0,
            "auc": float(roc_auc_score(y, s)) if 0 < y.sum() < len(y) else None,
            "inferencia_us_por_fluxo": 1e6 * dt / max(len(y), 1),
            "por_captura": {},
        }
        for cap, g in df.groupby("capture"):
            m = (df["capture"] == cap).to_numpy()
            yc, fc = y[m], flag[m]
            r["por_captura"][cap] = {
                "fluxos": int(m.sum()),
                "fpr": float(fc[yc == 0].mean()) if (yc == 0).any() else None,
                "recall": float(fc[yc == 1].mean()) if (yc == 1).any() else None,
            }
        out[conjunto] = r
    if extra:
        out.update(extra)
    dest = ROOT / "results/modelos"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / f"{bundle.name}.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n",
                                              encoding="utf-8")
    te = out["teste"]
    print(f"[{bundle.name}] limiar={bundle.threshold:.6g} | teste: FPR={te['fpr']:.4f} "
          f"recall={te['recall']:.4f} AUC={te['auc']:.3f}")
    return out


def gravar(bundle: ModelBundle, **meta) -> Path:
    s = splits()
    return save_bundle(bundle, ROOT / "models" / bundle.name,
                       train_captures=s["treino"], val_captures=s["validacao"],
                       target_fpr=TARGET_FPR, threshold_rule="percentil 99 dos benignos da validação",
                       use_port=bool(getattr(bundle.features, "usar_porta", False)), **meta)
