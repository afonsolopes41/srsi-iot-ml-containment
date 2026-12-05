import json
from pathlib import Path

import numpy as np
import pandas as pd
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.srsi.models import RFScore, load_bundle


def rf_bundle(usar_porta: bool) -> None:
    
    if usar_porta:
        bundle = load_bundle(Path(ROOT / "src/srsi/models/rf"))
    else:
        bundle = load_bundle(Path(ROOT / "src/srsi/models/rf-sem-porta"))

    #assert isinstance(bundle.scorer, RFScore)
    #assert bundle.features is not None
    #assert bundle.features.usar_porta is usar_porta

    splits = json.load(open(Path(ROOT / "data/splits.json"), "r", encoding="utf-8"))
    data_teste = []
    for capture in splits.get("treino"):
        data_teste.append(pd.read_parquet(Path(ROOT / "data/processed") / f"{capture}.parquet"))
    data_teste = pd.concat(data_teste, ignore_index=True)

    pipeline_teste = FeaturePipeline(usar_porta=usar_porta).fit(data_teste)
    data_teste = pipeline_teste.transform(data_teste)
    bundle.score(data_teste)
    
    # metricas
    
    

    #scores = bundle.score(data[input_columns])
    #assert scores.shape == (len(data),)
    #assert np.isfinite(scores).all()
    #assert np.isin(data["label"].astype(int), [0, 1]).all()


def test_random_forest_bundle_sem_porta_nas_capturas_de_teste():
    rf_bundle(usar_porta=False)


def test_random_forest_bundle_com_porta_nas_capturas_de_teste():
    rf_bundle(usar_porta=True)
