"""Pipeline de features comum ao treino e ao gateway (docs/interfaces.md §2).

Autor original: Rafael Silva (FeaturePipeline, ranking de associação).

A pipeline é ajustada (``fit``) UMA vez, só nos dados de treino, e gravada dentro do
``ModelBundle``. No gateway, o detetor chama ``transform`` com o DataFrame canónico completo
(``srsi.zeeklog``): a pipeline usa apenas as colunas que guardou no ``fit`` e ignora as
restantes (``uid``, IPs, ``ts``...).

Transformações (Secção "Solução proposta" do relatório):

* numéricas: ``log1p`` (os bytes e pacotes variam várias ordens de grandeza) seguido de
  normalização min-max com os mínimos/máximos do treino, cortada a [0, 1];
* categóricas (``proto``, ``service``, ``conn_state``): one-hot com as categorias vistas no
  treino (categoria nova => vetor a zeros);
* porta de destino (opcional, ``usar_porta``): só a categoria IANA da porta
  (well-known / registered / dynamic), nunca o número em bruto.

Endereços IP, portas em bruto, ``ts`` e ``uid`` nunca são features: dependem da rede onde
a captura foi gravada e não do comportamento do dispositivo.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

NUMERICAS = ["duration", "orig_bytes", "resp_bytes", "missed_bytes",
             "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
CATEGORICAS = ["proto", "service", "conn_state"]
PORTAS = ["well-known", "registered", "dynamic"]

# Colunas que nunca podem ser features (identificadores, tempo absoluto, rótulos).
PROIBIDAS = {"ts", "uid", "orig_h", "resp_h", "orig_p", "resp_p", "history",
             "label", "detailed_label", "capture", "partial"}


class FeaturePipeline:
    """Transformação determinística comum a treino e gateway."""

    def __init__(self, usar_porta: bool = True,
                 numericas: list[str] | None = None,
                 categoricas: list[str] | None = None):
        self.usar_porta = usar_porta
        self.numericas = list(NUMERICAS if numericas is None else numericas)
        self.categoricas = list(CATEGORICAS if categoricas is None else categoricas)
        proibidas = PROIBIDAS & set(self.numericas + self.categoricas)
        if proibidas:
            raise ValueError(f"colunas proibidas como features: {sorted(proibidas)}")
        self.min: dict[str, float] = {}
        self.max: dict[str, float] = {}
        self.categories: dict[str, list[str]] = {}
        self.feature_names_: list[str] = []

    # ------------------------------------------------------------------ auxiliares
    @staticmethod
    def _num(df: pd.DataFrame, col: str) -> np.ndarray:
        if col not in df:
            return np.zeros(len(df))
        v = pd.to_numeric(df[col], errors="coerce").to_numpy(dtype=float, na_value=np.nan)
        v = np.nan_to_num(v, nan=0.0, posinf=0.0, neginf=0.0)
        return np.log1p(np.clip(v, 0.0, None))

    @staticmethod
    def _cat(df: pd.DataFrame, col: str) -> np.ndarray:
        if col not in df:
            return np.full(len(df), "-", dtype=object)
        return df[col].astype("object").where(df[col].notna(), "-").astype(str).to_numpy()

    # ------------------------------------------------------------------ API
    def fit(self, df: pd.DataFrame) -> "FeaturePipeline":
        self.feature_names_ = []
        for col in self.numericas:
            v = self._num(df, col)
            lo = float(v.min()) if len(v) else 0.0
            hi = float(v.max()) if len(v) else 1.0
            self.min[col], self.max[col] = lo, (hi if hi > lo else lo + 1.0)
            self.feature_names_.append(col)
        for col in self.categoricas:
            self.categories[col] = sorted(set(self._cat(df, col).tolist()))
            self.feature_names_ += [f"{col}={c}" for c in self.categories[col]]
        if self.usar_porta:
            self.feature_names_ += [f"resp_port={c}" for c in PORTAS]
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        if not self.feature_names_:
            raise RuntimeError("FeaturePipeline não foi ajustada (fit)")
        n = len(df)
        if n == 0:
            return np.empty((0, len(self.feature_names_)))
        cols: list[np.ndarray] = []
        for col in self.numericas:
            v = (self._num(df, col) - self.min[col]) / (self.max[col] - self.min[col])
            cols.append(np.clip(v, 0.0, 1.0))
        for col in self.categoricas:
            v = self._cat(df, col)
            cols += [(v == c).astype(float) for c in self.categories[col]]
        if self.usar_porta:
            if "resp_p" in df:
                p = pd.to_numeric(df["resp_p"], errors="coerce").to_numpy(dtype=float, na_value=-1.0)
            else:
                p = np.full(n, -1.0)
            cols += [((p >= 0) & (p <= 1023)).astype(float),
                     ((p >= 1024) & (p <= 49151)).astype(float),
                     ((p >= 49152) & (p <= 65535)).astype(float)]
        return np.column_stack(cols).astype(float)

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        return self.fit(df).transform(df)


def top_features(data: pd.DataFrame, n: int = 5) -> pd.DataFrame:
    """Ranking das features pela associação com o rótulo (V de Cramér corrigido).

    Só para análise/relatório: as numéricas são discretizadas em decis de ``log1p``.
    As colunas proibidas (identificadores, tempo absoluto, portas em bruto) são excluídas.
    """
    labels = data["label"].astype("int")
    candidatas = [c for c in data.columns if c not in PROIBIDAS]
    results = []
    for column in candidatas:
        values = data[column]
        if pd.api.types.is_numeric_dtype(values):
            v = pd.to_numeric(values, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0)
            v = np.log1p(v.clip(lower=0)).to_numpy(dtype=float)
            categories = pd.Series(pd.qcut(v, q=10, duplicates="drop")).astype("string")
        else:
            categories = values.astype("string")

        table = pd.crosstab(categories.fillna("(missing)").to_numpy(), labels.to_numpy()).to_numpy(dtype=float)
        sample_count = table.sum()
        row_count, class_count = table.shape
        if row_count < 2 or class_count < 2:
            continue
        expected = table.sum(axis=1, keepdims=True) @ (table.sum(axis=0, keepdims=True) / sample_count)
        chi2 = ((table - expected) ** 2 / expected).sum()
        phi2 = max(0.0, chi2 / sample_count - (row_count - 1) * (class_count - 1) / (sample_count - 1))
        r = row_count - (row_count - 1) ** 2 / (sample_count - 1)
        k = class_count - (class_count - 1) ** 2 / (sample_count - 1)
        denominator = min(r - 1, k - 1)
        if denominator <= 0:
            continue
        results.append({"feature": column, "association_score": (phi2 / denominator) ** 0.5})

    ranking = pd.DataFrame(results).sort_values("association_score", ascending=False, ignore_index=True)
    return ranking.head(min(n, len(ranking)))
