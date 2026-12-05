"""Testes dos modelos Random Forest gravados (autor original: Rafael Silva).

Verificam que os bundles em models/ cumprem o contrato do gateway: o scorer é um RFScore,
a pipeline foi gravada com o bundle, e o score do DataFrame canónico COMPLETO (com uid, IPs,
ts...) funciona e devolve probabilidades em [0, 1].
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from srsi.features import FeaturePipeline  # noqa: E402
from srsi.models import RFScore, load_bundle  # noqa: E402


def rf_bundle(usar_porta: bool) -> None:
    pasta = ROOT / "models" / ("rf" if usar_porta else "rf-sem-porta")
    if not (pasta / "bundle.joblib").exists():
        pytest.skip(f"{pasta} ainda não foi treinado (training/train_rf.py)")
    bundle = load_bundle(pasta)

    assert isinstance(bundle.scorer, RFScore)
    assert isinstance(bundle.features, FeaturePipeline)
    assert bundle.features.usar_porta is usar_porta
    assert 0.0 < bundle.threshold < 1.0
    assert not {"ts", "orig_p", "resp_p", "orig_h", "resp_h"} & set(bundle.features.feature_names_)

    splits = json.loads((ROOT / "data/splits.json").read_text(encoding="utf-8"))
    teste = pd.concat([pd.read_parquet(ROOT / "data/processed" / f"{c}.parquet")
                       for c in splits["teste"]], ignore_index=True)
    scores = bundle.score(teste)                      # DataFrame canónico completo
    assert scores.shape == (len(teste),)
    assert np.isfinite(scores).all()
    assert ((scores >= 0) & (scores <= 1)).all()


def test_random_forest_bundle_sem_porta_nas_capturas_de_teste():
    rf_bundle(usar_porta=False)


def test_random_forest_bundle_com_porta_nas_capturas_de_teste():
    rf_bundle(usar_porta=True)
