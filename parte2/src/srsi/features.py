"""Pipeline de features (docs/interfaces.md §2). Responsável: Rafael Silva.

    fp = FeaturePipeline(use_port=True).fit(df_treino)   # aprende min/max e categorias
    X  = fp.transform(df)                                 # np.ndarray float, valores em [0, 1]
    fp.feature_names_                                     # lista ordenada de nomes

Só usa colunas do DataFrame canónico (srsi.zeeklog). Nunca usa ts, uid, orig_h, orig_p, resp_h,
resp_p em bruto, label, detailed_label, capture, partial nem history (v1).
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.preprocessing import OneHotEncoder

NUMERIC_FEATURES = [
    "duration", "orig_bytes", "resp_bytes", "missed_bytes",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
]
CATEGORICAL_FEATURES = ["proto", "service", "conn_state"]
PORT_GROUPS = ["conhecida", "registada", "efemera"]   # 0–1023, 1024–49151, 49152–65535


def _port_group_matrix(resp_p: pd.Series) -> np.ndarray:
    """One-hot da porta de destino agrupada. Porta em falta -> tudo a 0."""
    p = pd.to_numeric(resp_p, errors="coerce").to_numpy(dtype=float)
    out = np.zeros((len(p), len(PORT_GROUPS)))
    ok = ~np.isnan(p)
    out[ok & (p <= 1023), 0] = 1.0
    out[ok & (p > 1023) & (p <= 49151), 1] = 1.0
    out[ok & (p > 49151), 2] = 1.0
    return out


class FeaturePipeline:
    def __init__(self, use_port: bool = True):
        self.use_port = use_port
        self.min_: np.ndarray | None = None
        self.max_: np.ndarray | None = None
        self.encoder_: OneHotEncoder | None = None
        self.feature_names_: list[str] = []

    # ------------------------------------------------------------------ partes
    @staticmethod
    def _numeric(df: pd.DataFrame) -> np.ndarray:
        return (df[NUMERIC_FEATURES].apply(pd.to_numeric, errors="coerce")
                .fillna(0.0).to_numpy(dtype=float))

    @staticmethod
    def _categorical(df: pd.DataFrame) -> pd.DataFrame:
        return df[CATEGORICAL_FEATURES].fillna("-").astype(str)

    # ------------------------------------------------------------------ API
    def fit(self, df: pd.DataFrame) -> "FeaturePipeline":
        num = self._numeric(df)
        self.min_ = num.min(axis=0)
        self.max_ = num.max(axis=0)
        self.encoder_ = OneHotEncoder(handle_unknown="ignore", sparse_output=False,
                                      dtype=float).fit(self._categorical(df))
        names = list(NUMERIC_FEATURES)
        for col, cats in zip(CATEGORICAL_FEATURES, self.encoder_.categories_):
            names += [f"{col}={c}" for c in cats]
        if self.use_port:
            names += [f"resp_p={g}" for g in PORT_GROUPS]
        self.feature_names_ = names
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        if self.encoder_ is None:
            raise RuntimeError("FeaturePipeline.transform chamado antes de fit")
        num = self._numeric(df)
        rng = np.where(self.max_ > self.min_, self.max_ - self.min_, 1.0)
        num = np.clip((num - self.min_) / rng, 0.0, 1.0)
        parts = [num, self.encoder_.transform(self._categorical(df))]
        if self.use_port:
            parts.append(_port_group_matrix(df["resp_p"]))
        return np.hstack(parts)

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        return self.fit(df).transform(df)
