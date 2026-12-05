"""Testes unitários para os ModelBundles dos modelos não supervisionados (iforest, iforest-benignos, autoencoder)."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from srsi.models import load_bundle


def _run_modelo_nao_supervisionado(model_name: str) -> None:
    model_path = Path(ROOT / "models" / model_name)
    
    if not (model_path / "bundle.joblib").is_file():
        return

    bundle = load_bundle(model_path)
    assert bundle is not None
    assert bundle.features is not None
    assert bundle.threshold > 0.0

    splits = json.load(open(Path(ROOT / "data/splits.json"), "r", encoding="utf-8"))
    data_teste = []
    for capture in splits.get("treino", []):
        parquet_path = Path(ROOT / "data/processed") / f"{capture}.parquet"
        if parquet_path.is_file():
            data_teste.append(pd.read_parquet(parquet_path))
    
    if not data_teste:
        return

    data_teste = pd.concat(data_teste, ignore_index=True)
    
    scores = bundle.score(data_teste)
    
    assert scores.shape == (len(data_teste),)
    assert np.isfinite(scores).all()


def test_iforest_bundle():
    _run_modelo_nao_supervisionado("iforest")


def test_iforest_benignos_bundle():
    _run_modelo_nao_supervisionado("iforest-benignos")


def test_autoencoder_bundle():
    _run_modelo_nao_supervisionado("autoencoder")
