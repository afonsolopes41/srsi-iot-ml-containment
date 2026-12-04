from __future__ import annotations

import json
from pathlib import Path
from typing import List, Union

import pandas as pd
import numpy as np

class FeaturePipeline:
    """Transformação determinística comum a treino e gateway."""


    def __init__(self, usar_porta: bool):
        self.usar_porta = usar_porta
        self.features: list[str] = []
        self.min: dict[str, float] = {}
        self.max: dict[str, float] = {}
        self.categories: dict[str, list[str]] = {}
        self.port_categories: list[str] = ["well-known", "registered", "dynamic"]

    def fit(self, df: pd.DataFrame) -> FeaturePipeline:
        for column in df.columns:
            if pd.api.types.is_numeric_dtype(df[column]):
                values = pd.to_numeric(df.get(column), errors="coerce").to_numpy(dtype=float)
                values = values[np.isfinite(values)]
                minimum = float(values.min()) if len(values) else 0.0
                maximum = float(values.max()) if len(values) else minimum
                if maximum == minimum:
                    maximum = minimum + 1.0
                self.min[column] = minimum
                self.max[column] = maximum
                self.features.append(column)
            else:
                values = df.get(column, pd.Series(dtype=str)).fillna("-").astype(str)
                self.categories[column] = sorted(set(values.tolist()))
                self.features.extend(f"{column}={category}" for category in self.categories[column])

        if self.usar_porta:
            self.features.extend(f"resp_port={category}" for category in self.port_categories)
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        if not self.features:
            raise RuntimeError("FeaturePipeline não foi ajustada")

        columns: list[np.ndarray] = []    
        for column in df.columns:
            if pd.api.types.is_numeric_dtype(df[column]):
                values = pd.to_numeric(
                    df.get(column, pd.Series(np.nan, index=df.index)), errors="coerce"
                ).to_numpy(dtype=float)
                values = np.nan_to_num(values, nan=0.0, posinf=0.0, neginf=0.0)
                minimum = self.min[column]
                maximum = self.max[column]
                columns.append(np.clip((values - minimum) / (maximum - minimum), 0.0, 1.0))
 
            else:
                values = df.get(column, pd.Series("-", index=df.index)).fillna("-").astype(str).to_numpy()
                for category in self.categories[column]:
                    columns.append((values == category).astype(float))

        if self.usar_porta:
            ports = pd.to_numeric(
                df.get("resp_p", pd.Series(-1, index=df.index)), errors="coerce"
            ).fillna(-1).to_numpy(dtype=float)
            columns.extend([
                ((ports >= 0) & (ports <= 1023)).astype(float),
                ((ports >= 1024) & (ports <= 49151)).astype(float),
                ((ports >= 49152) & (ports <= 65535)).astype(float),
            ])

        if not len(df):
            return np.empty((0, len(columns)), dtype=float)
        return np.column_stack(columns).astype(float)


def top_features(data: pd.DataFrame) -> pd.DataFrame:

    labels = data["label"].astype("int")
    features_data = data.drop(columns=["label", "capture", "detailed_label", "partial", "history", "uid", "orig_h", "resp_h",])
    
    results = []
    for column in features_data.columns:
        values = features_data[column]
        if pd.api.types.is_numeric_dtype(values):
            values = np.log1p(values.replace([np.inf, -np.inf], np.nan).fillna(0)).values
            categories = pd.qcut(values, q=10, duplicates="drop").astype("string")
        else:
            categories = values.astype("string")

        table = pd.crosstab(categories.fillna("(missing)"), labels).to_numpy(dtype=float)
        sample_count = table.sum()
        row_count, class_count = table.shape
        expected = table.sum(axis=1, keepdims=True) @ (table.sum(axis=0, keepdims=True) / sample_count)

        denominator = min((row_count - ((row_count - 1) ** 2) / (sample_count - 1)) - 1, (class_count - ((class_count - 1) ** 2) / (sample_count - 1)) - 1)
        if denominator <= 0:
            continue
        score = ((max(0.0, ((((table - expected) ** 2 / expected).sum()) / sample_count)- ((row_count - 1) * (class_count - 1)) / (sample_count - 1))) / denominator) ** 0.5
        results.append({"feature": column, "association_score": score})

    ranking = pd.DataFrame(results).sort_values("association_score", ascending=False, ignore_index=True)
    return ranking.head(min(5, len(ranking)))
