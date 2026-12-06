import json
import sys
import pandas as pd

from pathlib import Path
from ipaddress import ip_network

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "src"))

from srsi.decision import DecisionEngine
from srsi.models import load_bundle
from avaliar_kw_modelos import simular


# Parametros da regra de decisao

KS = [1, 2, 3, 4, 5, 6, 8, 10]
WS = [3, 5, 10, 15, 20, 30]

TIMEOUT_S = 300


# Modelos a avaliar

MODELOS = [
    "rf",
    "rf-sem-porta",
    "iforest",
    "iforest-benignos",
    "autoencoder"
]


# Dispositivo principal de cada captura

DISPOSITIVOS = {
    "CTU-IoT-Malware-Capture-49-1": "192.168.1.193",
    "CTU-Honeypot-Capture-5-1": "192.168.2.3",
    "CTU-IoT-Malware-Capture-34-1": "192.168.1.195",
    "CTU-IoT-Malware-Capture-20-1": "192.168.100.103",
    "CTU-IoT-Malware-Capture-21-1": "192.168.100.113",
    "CTU-Honeypot-Capture-7-1": "192.168.1.158"
}


# Gerar todas as combinacoes validas de k e w

def criar_combinacoes():

    combinacoes = []

    for w in WS:
        for k in KS:

            if k <= w:
                combinacoes.append((k, w))

    return combinacoes


# Carregar os dispositivos de cada conjunto

def carregar_dispositivos(conjunto):

    splits = json.loads(
        (ROOT / "data/splits.json").read_text(
            encoding="utf-8"
        )
    )

    dispositivos = []

    for captura in splits[conjunto]:

        ip = DISPOSITIVOS[captura]

        df = pd.read_parquet(
            ROOT / "data/processed" / (captura + ".parquet")
        )

        g = df[df["orig_h"] == ip].copy()

        if g.empty:
            raise ValueError(
                f"Dispositivo {ip} nao encontrado em {captura}"
            )

        g = g.sort_values(
            "ts", kind="stable"
        ).reset_index(drop=True)

        maliciosos = int(
            (g["label"].astype(int) == 1).sum()
        )

        benignos = int(
            (g["label"].astype(int) == 0).sum()
        )

        dispositivos.append({
            "conjunto": conjunto,
            "captura": captura,
            "ip": ip,
            "fluxos": g,
            "total": len(g),
            "benignos": benignos,
            "maliciosos": maliciosos,
            "comprometido": maliciosos > 0
        })

    return dispositivos

# Classificar os fluxos utilizando um modelo treinado

def classificar_dispositivos(modelo, dispositivos):

    bundle = load_bundle(ROOT / "models" / modelo)

    print("\nModelo:", modelo)
    print("Limiar:", bundle.threshold)

    for d in dispositivos:

        flags = bundle.flag(d["fluxos"])

        d["flags"] = flags

        print(
            d["ip"],
            "| Fluxos:", d["total"],
            "| Sinalizados:", int(flags.sum())
        )

# Avaliar a regra de decisao para um dispositivo

def avaliar_dispositivo(d, k, w):

    g = d["fluxos"]

    quarentenas = simular(
        g,
        d["flags"],
        k,
        w,
        TIMEOUT_S
    )

    maliciosos = g[g["label"].astype(int) == 1]

    t_ataque = None

    if not maliciosos.empty:
        t_ataque = float(maliciosos["ts"].min())

    # Dispositivo legitimo

    if t_ataque is None:

        indevidas = len(quarentenas)
        depois = []

        if indevidas > 0:
            resultado = "FP"
        else:
            resultado = "TN"

    # Dispositivo comprometido

    else:

        indevidas = sum(
            q < t_ataque for q in quarentenas
        )

        depois = [
            q for q in quarentenas
            if q >= t_ataque
        ]

        if depois:
            resultado = "TP"
        else:
            resultado = "FN"

    # Tempo ate a primeira quarentena valida

    tempo = None

    if depois:
        tempo = depois[0] - t_ataque

    return {
        "conjunto": d["conjunto"],
        "captura": d["captura"],
        "ip": d["ip"],
        "k": k,
        "w": w,
        "resultado": resultado,
        "quarentenas": len(quarentenas),
        "quarentenas_indevidas": indevidas,
        "tempo_decisao_s": tempo
    }

# Calcular as metricas de classificacao por dispositivo

def calcular_metricas(resultados):

    TP = sum(r["resultado"] == "TP" for r in resultados)
    TN = sum(r["resultado"] == "TN" for r in resultados)
    FP = sum(r["resultado"] == "FP" for r in resultados)
    FN = sum(r["resultado"] == "FN" for r in resultados)

    total = TP + TN + FP + FN

    precisao = 0
    recall = 0
    f1 = 0
    accuracy = 0

    if TP + FP > 0:
        precisao = TP / (TP + FP)

    if TP + FN > 0:
        recall = TP / (TP + FN)

    if precisao + recall > 0:
        f1 = 2 * precisao * recall / (precisao + recall)

    if total > 0:
        accuracy = (TP + TN) / total

    quarentenas = sum(
        r["quarentenas"] for r in resultados
    )

    indevidas = sum(
        r["quarentenas_indevidas"] for r in resultados
    )

    tempos = [
        r["tempo_decisao_s"]
        for r in resultados
        if r["tempo_decisao_s"] is not None
    ]

    tempo_medio = None

    if tempos:
        tempo_medio = sum(tempos) / len(tempos)

    return {
        "dispositivos": total,
        "TP": TP,
        "TN": TN,
        "FP": FP,
        "FN": FN,
        "precisao": precisao,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "quarentenas": quarentenas,
        "quarentenas_indevidas": indevidas,
        "tempo_medio_s": tempo_medio
    }

# Avaliar todas as combinacoes de k e w

def avaliar_combinacoes(modelo, dispositivos):

    resultados = []
    resultados_dispositivos = []

    classificar_dispositivos(modelo, dispositivos)

    combinacoes = criar_combinacoes()

    for k, w in combinacoes:

        resultados_kw = []

        for d in dispositivos:

            resultado = avaliar_dispositivo(d, k, w)

            resultado["modelo"] = modelo

            resultados_kw.append(resultado)

            resultados_dispositivos.append(resultado)

        metricas = calcular_metricas(resultados_kw)

        metricas["modelo"] = modelo
        metricas["k"] = k
        metricas["w"] = w
        metricas["conjunto"] = dispositivos[0]["conjunto"]

        resultados.append(metricas)

    return resultados, resultados_dispositivos


# Ordenar as combinacoes pela qualidade da decisao

def ordenar_resultados(resultados):

    return sorted(
        resultados,
        key=lambda r: (
            -r["f1"],
            -r["accuracy"],
            r["FN"],
            r["FP"],
            r["quarentenas_indevidas"],
            r["tempo_medio_s"]
            if r["tempo_medio_s"] is not None
            else float("inf"),
            r["w"],
            r["k"]
        )
    )

# Exportar os resultados para CSV

def exportar_csv(resultados, nome):

    pasta = ROOT / "results" / "kw_final"

    pasta.mkdir(parents=True, exist_ok=True)

    df = pd.DataFrame(resultados)

    caminho = pasta / nome

    df.to_csv(
        caminho,
        index=False,
        sep=";",
        decimal=",",
        encoding="utf-8-sig"
    )

    print("Ficheiro guardado:", caminho)

# Avaliar as configuracoes selecionadas no conjunto de teste

def avaliar_teste():

    teste = carregar_dispositivos("teste")

    melhores = pd.read_csv(
        ROOT / "results/kw_final/melhores_combinacoes.csv",
        sep=";",
        decimal=",",
        encoding="utf-8-sig"
    )

    todos_resultados = []
    todos_dispositivos = []

    for modelo in MODELOS:

        classificar_dispositivos(modelo, teste)

        melhor = melhores[
            melhores["modelo"] == modelo
        ].iloc[0]

        melhor_k = int(melhor["k"])
        melhor_w = int(melhor["w"])

        configuracoes = [
            ("original", 3, 10),
            ("selecionada", melhor_k, melhor_w)
        ]

        for nome, k, w in configuracoes:

            resultados = []

            for d in teste:

                resultado = avaliar_dispositivo(d, k, w)

                resultado["modelo"] = modelo
                resultado["configuracao"] = nome

                resultados.append(resultado)

                todos_dispositivos.append(resultado)

            metricas = calcular_metricas(resultados)

            metricas["modelo"] = modelo
            metricas["configuracao"] = nome
            metricas["k"] = k
            metricas["w"] = w
            metricas["conjunto"] = "teste"

            todos_resultados.append(metricas)

            print("\nRESULTADO:", modelo, nome)

            print(
                json.dumps(
                    metricas,
                    indent=4,
                    ensure_ascii=False
                )
            )

    exportar_csv(
        todos_resultados,
        "teste.csv"
    )

    exportar_csv(
        todos_dispositivos,
        "teste_dispositivos.csv"
    )

    print("\nRESUMO DO TESTE")

    print(
        "Resultados agregados:",
        len(todos_resultados)
    )

    print(
        "Avaliacoes individuais:",
        len(todos_dispositivos)
    )



def main():

    validacao = carregar_dispositivos("validacao")

    todos_resultados = []
    todos_dispositivos = []
    melhores_combinacoes = []

    print("AVALIACAO DO CONJUNTO DE VALIDACAO")

    print("Modelos:", len(MODELOS))
    print("Combinacoes:", len(criar_combinacoes()))

    for modelo in MODELOS:

        resultados, dispositivos = avaliar_combinacoes(
            modelo,
            validacao
        )

        resultados = ordenar_resultados(resultados)

        todos_resultados.extend(resultados)
        todos_dispositivos.extend(dispositivos)

        melhor = resultados[0]

        melhores_combinacoes.append(melhor)

        print("\nMELHOR COMBINACAO:", modelo)

        print(
            json.dumps(
                melhor,
                indent=4,
                ensure_ascii=False
            )
        )

    print("\nRESUMO DA AVALIACAO")

    print("Resultados agregados:", len(todos_resultados))

    print(
        "Avaliacoes individuais:",
        len(todos_dispositivos)
    )

    exportar_csv(
        todos_resultados,
        "validacao.csv"
    )

    exportar_csv(
        todos_dispositivos,
        "validacao_dispositivos.csv"
    )

    exportar_csv(
        melhores_combinacoes,
        "melhores_combinacoes.csv"
    )


if __name__ == "__main__":

    if "--teste" in sys.argv:

        avaliar_teste()

    else:

        main()