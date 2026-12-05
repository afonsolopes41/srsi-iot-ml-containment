"""Avaliação offline da regra k-em-w com os scores reais dos modelos (complementa avaliar_kw.py).

Para cada captura de validação/teste e cada dispositivo (orig_h) com fluxos suficientes, os
fluxos são ordenados por ``ts`` e passados ao ``DecisionEngine`` (o mesmo código do gateway),
com ``flagged = score >= limiar`` de cada modelo. Regista-se a primeira quarentena:

* dispositivo infetado contido  -> quarentena em/depois do 1.º fluxo malicioso; T_det = t_q - t_ataque
* quarentena indevida           -> quarentena antes do 1.º fluxo malicioso, ou de dispositivo só benigno
* não contido                   -> dispositivo infetado sem quarentena depois do 1.º fluxo malicioso

Como no gateway, cada quarentena dura TIMEOUT_S (300 s); os fluxos durante a quarentena são
ignorados e a janela recomeça vazia depois da libertação.

Uso (na pasta parte2/):
    python experiments/avaliar_kw_modelos.py                  # todos os modelos em models/
    python experiments/avaliar_kw_modelos.py --modelos rf iforest
Saída: results/kw/kw_modelos.csv e results/kw/kw_modelos.md
"""
from __future__ import annotations

import argparse
import json
import sys
from ipaddress import ip_address, ip_network
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from srsi.decision import DecisionEngine  # noqa: E402
from srsi.models import load_bundle  # noqa: E402

KS = [1, 2, 3, 5]
WS = [5, 10, 20]
MIN_FLUXOS = 20
TIMEOUT_S = 300


REDES_LOCAIS = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _local(ip: str) -> bool:
    try:
        a = ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and any(a in n for n in REDES_LOCAIS) and not str(a).endswith((".0", ".1", ".255"))


def dispositivos(df: pd.DataFrame):
    """Dispositivos IoT da rede local (IPv4 privado, excluindo gateway/broadcast) com fluxos suficientes."""
    for (cap, ip), g in df.groupby(["capture", "orig_h"], sort=False):
        if len(g) >= MIN_FLUXOS and _local(ip):
            yield cap, ip, g.sort_values("ts", kind="stable")


def simular(g: pd.DataFrame, flags, k: int, w: int, timeout_s: float = TIMEOUT_S) -> list[float]:
    """Instantes de todas as quarentenas, como no gateway: durante a quarentena os fluxos são
    ignorados e, ao fim de timeout_s, o dispositivo é libertado (só contam fluxos posteriores)."""
    eng = DecisionEngine(k=k, w=w, timeout_s=timeout_s)
    eng.rede_iot = ip_network("0.0.0.0/0")          # IPs originais do IoT-23 (192.168.x)
    quarentenas: list[float] = []
    fim = None
    for ts, uid, ip, part, f in zip(g["ts"], g["uid"], g["orig_h"], g["partial"], flags):
        if fim is not None:
            if ts < fim:
                continue
            eng.libertar(ip, fim)
            fim = None
        r = eng.processar({"orig_h": ip, "uid": uid, "ts": ts, "partial": bool(part),
                           "flagged": bool(f), "model": "-", "threshold": 0})
        if r is not None:
            quarentenas.append(float(ts))
            eng.colocar_em_quarentena(ip)
            fim = float(ts) + timeout_s
    return quarentenas


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--modelos", nargs="*")
    args = ap.parse_args()
    nomes = args.modelos or sorted(p.name for p in (ROOT / "models").iterdir()
                                   if (p / "bundle.joblib").exists() and p.name != "baseline-placeholder")
    splits = json.loads((ROOT / "data/splits.json").read_text(encoding="utf-8"))
    caps = splits["validacao"] + splits["teste"]
    df = pd.concat([pd.read_parquet(ROOT / "data/processed" / f"{c}.parquet") for c in caps],
                   ignore_index=True)
    conjunto = {c: ("validacao" if c in splits["validacao"] else "teste") for c in caps}

    linhas = []
    for nome in nomes:
        b = load_bundle(ROOT / "models" / nome)
        df["_flag"] = b.flag(df)
        for cap, ip, g in dispositivos(df):
            mal = g[g["label"].astype(int) == 1]
            t_ataque = float(mal["ts"].min()) if len(mal) else None
            for w in WS:
                for k in KS:
                    if k > w:
                        continue
                    qs = simular(g, g["_flag"].to_numpy(), k, w)
                    if t_ataque is None:
                        indevidas, depois = len(qs), []
                    else:
                        indevidas = sum(q < t_ataque for q in qs)
                        depois = [q for q in qs if q >= t_ataque]
                    if t_ataque is None:
                        res = "indevida" if qs else "ok-benigno"
                    else:
                        res = "contido" if depois else "nao-contido"
                    linhas.append({"modelo": nome, "conjunto": conjunto[cap], "captura": cap,
                                   "dispositivo": ip, "fluxos": len(g), "maliciosos": len(mal),
                                   "k": k, "w": w, "resultado": res, "quarentenas": len(qs),
                                   "quarentenas_indevidas": indevidas,
                                   "T_det_s": (depois[0] - t_ataque) if depois else None})
        print(f"[kw] {nome} avaliado", flush=True)

    out = pd.DataFrame(linhas)
    dest = ROOT / "results/kw"
    dest.mkdir(parents=True, exist_ok=True)
    out.to_csv(dest / "kw_modelos.csv", index=False)

    infet = out[out["maliciosos"] > 0]
    ndisp = out[["captura", "dispositivo"]].drop_duplicates().shape[0]
    resumo = out.groupby(["modelo", "k", "w"]).apply(lambda g: pd.Series({
        "infetados_contidos": f"{(g['resultado'] == 'contido').sum()}/{(g['maliciosos'] > 0).sum()}",
        "quarentenas_indevidas": int(g["quarentenas_indevidas"].sum()),
        "dispositivos": len(g),
        "T_det_mediana_s": g["T_det_s"].median(),
    }), include_groups=False).reset_index()
    md = ["# Regra k-em-w com os scores reais dos modelos (validação + teste)", "",
          f"{ndisp} dispositivos IoT (IPv4 privado, pelo menos {MIN_FLUXOS} fluxos); {infet[['captura', 'dispositivo']].drop_duplicates().shape[0]} "
          "dispositivos com tráfego malicioso.", "",
          "| modelo | k | w | infetados contidos | quarentenas indevidas | T_det mediana (s) |",
          "|---|---|---|---|---|---|"]
    for r in resumo.itertuples():
        t = "-" if pd.isna(r.T_det_mediana_s) else f"{r.T_det_mediana_s:.1f}"
        md.append(f"| {r.modelo} | {r.k} | {r.w} | {r.infetados_contidos} | {r.quarentenas_indevidas} | {t} |")
    (dest / "kw_modelos.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
