import csv
from pathlib import Path
from srsi.decision import DecisionEngine


def avaliar_dispositivo(fluxos, ip, k, w):

    engine = DecisionEngine(k=k, w=w, timeout_s=300)

    for fluxo in fluxos:
        if fluxo["orig_h"] != ip:
            continue

        decisao = engine.processar(fluxo)

        if decisao is not None:
            return {"t_decisao": fluxo["t_observacao"], "decisao": decisao}

    return None


def criar_fluxo(uid, tempo, flagged):

    return {
        "orig_h": "10.10.3.10",
        "uid": uid,
        "ts": tempo,
        "t_observacao": tempo,
        "partial": False,
        "flagged": flagged,
        "model": "simulado",
        "threshold": 0.5,
    }


def avaliar_combinacoes(fluxos, ip):

    valores_k = [1, 2, 3, 4, 5, 6, 8, 10]
    valores_w = [3, 5, 10, 15, 20, 30]

    resultados = []

    for w in valores_w:
        for k in valores_k:
            if k > w:
                continue

            resultado = avaliar_dispositivo(fluxos, ip, k, w)

            if resultado is not None:
                quarentena = True
                t_decisao = resultado["t_decisao"]

            else:
                quarentena = False
                t_decisao = None

            resultados.append(
                {"k": k, "w": w, "quarentena": quarentena, "t_decisao": t_decisao}
            )

    return resultados

def criar_cenario(nome, comprometido, posicoes_suspeitas):

    fluxos = []

    for i in range(1, 31):

        flagged = i in posicoes_suspeitas

        fluxo = criar_fluxo(
            f"{nome}_F{i}", i, flagged
        )

        fluxos.append(fluxo)

    return {
        "nome": nome,
        "comprometido": comprometido,
        "fluxos": fluxos
    }

def criar_cenarios():

    return [
        criar_cenario("N1", False, []),

        criar_cenario("N2", False, [3, 15, 27]),

        criar_cenario("N3", False, [8, 9, 10]),

        criar_cenario("M1", True, range(1, 31)),

        criar_cenario("M2", True, [2, 4, 5, 12, 16, 20, 24, 28]),

        criar_cenario("M3", True, [5, 22])
    ]

def avaliar_cenarios(cenarios, k, w):

    TP = 0
    TN = 0
    FP = 0
    FN = 0

    tempos = []

    for cenario in cenarios:

        resultado = avaliar_dispositivo(
            cenario["fluxos"],
            "10.10.3.10",
            k,
            w
        )

        quarentena = resultado is not None
        comprometido = cenario["comprometido"]

        if comprometido and quarentena:

            TP += 1
            tempos.append(resultado["t_decisao"])

        elif not comprometido and not quarentena:

            TN += 1

        elif not comprometido and quarentena:

            FP += 1

        elif comprometido and not quarentena:

            FN += 1

    precision = TP / (TP + FP) if TP + FP > 0 else 0

    recall = TP / (TP + FN) if TP + FN > 0 else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall > 0 else 0
    )

    accuracy = (TP + TN) / len(cenarios)

    tempo_medio = (
        sum(tempos) / len(tempos)
        if len(tempos) > 0 else None
    )

    return {
        "k": k,
        "w": w,
        "TP": TP,
        "TN": TN,
        "FP": FP,
        "FN": FN,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "tempo_medio": tempo_medio
    }

def comparar_combinacoes(cenarios):

    valores_k = [1, 2, 3, 4, 5, 6, 8, 10]
    valores_w = [3, 5, 10, 15, 20, 30]

    resultados = []

    for w in valores_w:

        for k in valores_k:

            if k > w:
                continue

            resultado = avaliar_cenarios(
                cenarios, k, w
            )

            resultados.append(resultado)

    return resultados

def ordenar_resultados(resultados):

    return sorted(
        resultados,
        key=lambda r: (
            -r["f1"],
            -r["accuracy"],
            r["FN"],
            r["FP"],
            r["tempo_medio"]
            if r["tempo_medio"] is not None
            else float("inf")
        )
    )

def exportar_csv(resultados, caminho):

    caminho.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        caminho,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as ficheiro:

        writer = csv.DictWriter(
            ficheiro,
            fieldnames=list(resultados[0].keys()),
            delimiter=";"
        )

        writer.writeheader()

        for resultado in resultados:

            linha = {}

            for chave, valor in resultado.items():

                if isinstance(valor, float):

                    linha[chave] = str(valor).replace(
                        ".", ","
                    )

                else:

                    linha[chave] = valor

            writer.writerow(linha)


if __name__ == "__main__":

    cenarios = criar_cenarios()

    resultados = comparar_combinacoes(cenarios)

    resultados = ordenar_resultados(resultados)

    caminho = Path(__file__).resolve().parents[1] / \
        "results" / "kw_simulado.csv"

    exportar_csv(resultados, caminho)

    print("Total de cenarios:", len(cenarios))

    print("Total de combinacoes:", len(resultados))

    print("\nMelhores 5 combinacoes:\n")

    for resultado in resultados[:5]:

        print(resultado)

    print("\nResultados guardados em:")

    print(caminho)