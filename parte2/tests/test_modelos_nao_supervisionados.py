"""Testes unitários para os ModelBundles dos modelos não supervisionados (iforest, iforest-benignos, autoencoder)."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from srsi.models import AEScore, IFScore, load_bundle  # noqa: E402


def _run_modelo_nao_supervisionado(model_name: str) -> None:
    model_path = Path(ROOT / "models" / model_name)
    
    if not (model_path / "bundle.joblib").is_file():
        pytest.skip(f"{model_path} ainda não foi treinado")

    bundle = load_bundle(model_path)
    assert bundle is not None
    assert bundle.features is not None
    assert bundle.threshold > 0.0
    assert isinstance(bundle.scorer, AEScore if model_name == "autoencoder" else IFScore)

    splits = json.load(open(Path(ROOT / "data/splits.json"), "r", encoding="utf-8"))
    data_teste = []
    for capture in splits.get("teste", []):
        parquet_path = Path(ROOT / "data/processed") / f"{capture}.parquet"
        if parquet_path.is_file():
            data_teste.append(pd.read_parquet(parquet_path))
    
    if not data_teste:
        pytest.skip("sem dados de teste em data/processed")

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
