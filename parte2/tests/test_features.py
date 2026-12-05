"""Testes da FeaturePipeline e do ranking de features (srsi.features)."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from srsi.features import FeaturePipeline, PROIBIDAS, top_features  # noqa: E402


def dados(n=30, seed=0):
    rng = np.random.default_rng(seed)
    lab = np.array([0, 1] * (n // 2))
    return pd.DataFrame({
        "ts": 1.6e9 + np.arange(n), "uid": [f"C{i}" for i in range(n)],
        "orig_h": "192.168.1.5", "resp_h": [f"10.0.0.{i}" for i in range(n)],
        "orig_p": rng.integers(1024, 65535, n), "resp_p": np.where(lab == 1, 23, 50000),
        "proto": np.where(lab == 1, "tcp", "udp"), "service": "-",
        "conn_state": np.where(lab == 1, "S0", "SF"), "history": "S",
        "duration": rng.exponential(1, n), "orig_bytes": np.where(lab == 1, 0, 500.0),
        "resp_bytes": 0.0, "missed_bytes": 0.0, "orig_pkts": 1.0, "orig_ip_bytes": 60.0,
        "resp_pkts": 0.0, "resp_ip_bytes": 0.0, "label": lab,
        "detailed_label": "-", "capture": "x", "partial": False,
    })


def test_ranking_nunca_inclui_colunas_proibidas():
    rank = top_features(dados())
    assert not set(rank["feature"]) & PROIBIDAS


def test_ranking_nao_rebenta_com_coluna_constante_e_devolve_top5_ordenado():
    df = dados()
    df["missed_bytes"] = 0.0                     # coluna quase constante (caso do qcut)
    rank = top_features(df)
    assert 0 < len(rank) <= 5
    assert rank["association_score"].is_monotonic_decreasing


def test_pipeline_usa_so_colunas_do_fit_e_valores_em_0_1():
    df = dados()
    p = FeaturePipeline(usar_porta=True).fit(df)
    X = p.transform(df.assign(coluna_nova=1))     # colunas extra são ignoradas
    assert X.shape == (len(df), len(p.feature_names_))
    assert ((X >= 0) & (X <= 1)).all()
    assert "resp_port=well-known" in p.feature_names_


def test_pipeline_categoria_nova_e_valores_em_falta():
    df = dados()
    p = FeaturePipeline(usar_porta=False).fit(df)
    novo = df.head(2).copy()
    novo["proto"] = "icmp"                       # categoria nunca vista
    novo["orig_bytes"] = np.nan                  # registo parcial sem bytes
    X = p.transform(novo)
    assert np.isfinite(X).all()
    cols = [i for i, n in enumerate(p.feature_names_) if n.startswith("proto=")]
    assert X[:, cols].sum() == 0


def test_pipeline_recusa_colunas_proibidas():
    with pytest.raises(ValueError):
        FeaturePipeline(numericas=["duration", "ts"])
