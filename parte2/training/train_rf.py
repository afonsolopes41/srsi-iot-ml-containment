"""Treina e valida o Random Forest com divisão por captura."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.srsi.features import FeaturePipeline, top_features
from src.srsi.models import ModelBundle, RFScore, save_bundle


def main():
    
    usar_porta = True
    
    splits = json.load(open(Path("parte2/data/splits.json"), "r", encoding="utf-8"))
    data = []
    for capture in splits.get("treino"):
        data.append(pd.read_parquet(Path(ROOT / "data/processed") / f"{capture}.parquet"))
    data = pd.concat(data, ignore_index=True)
    selected_features = top_features(data)["feature"].tolist()
    data_treino = data[selected_features]
    
    pipeline_treino = FeaturePipeline(usar_porta=usar_porta).fit(data_treino)
    data_treino = pipeline_treino.transform(data_treino)
    rf = RandomForestClassifier(n_estimators=200, class_weight="balanced_subsample", random_state=42, n_jobs=-1, verbose=1)
    rf.fit(data_treino, data["label"].astype(int).to_numpy())

    data_validacao = []
    for capture in splits.get("validacao"):
        data_validacao.append(pd.read_parquet(Path(ROOT / "data/processed") / f"{capture}.parquet"))
    data_validacao = pd.concat(data_validacao, ignore_index=True)
    data_validacao = data_validacao[selected_features]
    pipeline_validacao = FeaturePipeline(usar_porta=usar_porta).fit(data_validacao)
    data_validacao = pipeline_validacao.transform(data_validacao)
    scores = RFScore(rf)
    scores = RFScore.__call__(scores, data_validacao)
    
    # funcao das metrics
    
    RFBundle = ModelBundle(
        name="rf" if pipeline_validacao.usar_porta else "rf-sem-porta",
        scorer=scores,
        threshold=0.01,
        features=pipeline_validacao
    )

    save_bundle(RFBundle, Path(ROOT / "src/srsi/models" / RFBundle.name))


if __name__ == "__main__":
    main()
