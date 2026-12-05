"""Código partilhado pelos scripts de treino e avaliação: leitura das divisões por captura.

A divisão treino/validação/teste vem de ``data/splits.json`` (por captura, nunca por fluxo).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

SPLITS_PATH = ROOT / "data" / "splits.json"
PROCESSED_DIR = ROOT / "data" / "processed"
SPLIT_KEYS = ("treino", "validacao", "teste")


def load_split_names(split: str, splits_path: Path | None = None) -> list[str]:
    if split not in SPLIT_KEYS:
        raise ValueError(f"split tem de ser um de {SPLIT_KEYS}, recebi {split!r}")
    path = Path(splits_path or SPLITS_PATH)
    return list(json.loads(path.read_text(encoding="utf-8"))[split])


def load_scenarios(splits_path: Path | None = None) -> dict[str, list[str]]:
    """Cenários S1–S3 do splits.json -> {nome: [capturas]} (S3 junta 20-1 e 21-1)."""
    cen = json.loads(Path(splits_path or SPLITS_PATH).read_text(encoding="utf-8")).get("cenarios", {})
    return {k: ([v["captura"]] if isinstance(v["captura"], str) else list(v["captura"]))
            for k, v in cen.items()}


def load_captures(names: list[str], processed_dir: Path | None = None) -> pd.DataFrame:
    """Concatena os Parquet das capturas indicadas (esquema canónico) e descarta fluxos sem rótulo."""
    frames = []
    for name in names:
        path = Path(processed_dir or PROCESSED_DIR) / f"{name}.parquet"
        if not path.is_file():
            raise FileNotFoundError(f"{path} não existe (correr training/prepare_dataset.py)")
        frames.append(pd.read_parquet(path))
    df = pd.concat(frames, ignore_index=True)
    df = df[df["label"].notna()].reset_index(drop=True)
    df["label"] = df["label"].astype(int)
    return df


def subsample(df: pd.DataFrame, max_rows: int | None, seed: int) -> pd.DataFrame:
    """Amostra uniforme reprodutível (sem reposição) se ``max_rows`` > 0 e houver mais linhas.
    Com ``max_rows`` = 0/None usa todos os fluxos (é o que o splits.json prevê)."""
    if max_rows and len(df) > max_rows:
        return df.sample(n=max_rows, random_state=seed).reset_index(drop=True)
    return df
