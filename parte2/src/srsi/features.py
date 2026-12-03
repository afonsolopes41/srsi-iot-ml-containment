from __future__ import annotations

import json
from pathlib import Path
from typing import List, Union

import pandas as pd
import numpy as np

def top_features(data: pd.DataFrame) -> pd.DataFrame:

    labels = data["label"].astype("int")
    features_data = data.drop(columns=["label", "capture", "detailed_label", "partial", "history"])
    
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

def read_split(split_name: str) -> List[str]:
    with open(Path("./splits.json"), "r", encoding="utf-8") as split_file:
        splits = json.load(split_file)
    return splits.get(split_name)

def load_split(captures: List[str]) -> pd.DataFrame:
    frames = []
    for capture in captures:
        frames.append(pd.read_parquet(Path("./processed") / f"{capture}.parquet"))
    return pd.concat(frames, ignore_index=True)
