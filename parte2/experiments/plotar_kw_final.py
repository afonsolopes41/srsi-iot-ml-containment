from pathlib import Path

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter
import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]

PASTA = ROOT / "results" / "kw_final"

OUT = PASTA / "graficos"


MODELOS = [
    "rf",
    "rf-sem-porta",
    "iforest",
    "iforest-benignos",
    "autoencoder"
]


NOMES = {
    "rf": "RF",
    "rf-sem-porta": "RF sem porta",
    "iforest": "IF",
    "iforest-benignos": "IF só benignos",
    "autoencoder": "Autoencoder",
    "baseline": "Zeek baseline"
}


KS = [1, 2, 3, 4, 5, 6, 8, 10]

WS = [3, 5, 10, 15, 20, 30]


# Ler os ficheiros CSV da avaliacao de k e w

def ler_kw(nome):

    return pd.read_csv(
        PASTA / nome,
        sep=";",
        decimal=",",
        encoding="utf-8-sig"
    )


# Guardar os graficos

def guardar(fig, nome):

    fig.tight_layout()

    fig.savefig(
        OUT / (nome + ".png"),
        dpi=300,
        bbox_inches="tight"
    )

    plt.close(fig)

    print("Guardado:", nome + ".png")


# Formatar os numeros em portugues

def numero_pt(v, pos=None):

    return f"{v:g}".replace(".", ",")


# Mapas de calor do F1-score na validacao

def mapas_f1(validacao, melhores):

    for modelo in MODELOS:

        dados = validacao[
            validacao["modelo"] == modelo
        ]

        matriz = dados.pivot(
            index="k",
            columns="w",
            values="f1"
        )

        matriz = matriz.reindex(
            index=KS,
            columns=WS
        ) * 100

        fig, ax = plt.subplots(
            figsize=(7.8, 5.5)
        )

        cmap = plt.get_cmap("Blues").copy()

        cmap.set_bad("#eeeeee")

        im = ax.imshow(
            matriz.to_numpy(),
            vmin=0,
            vmax=100,
            cmap=cmap,
            aspect="auto"
        )

        # Apresentar os valores de F1

        for i, k in enumerate(KS):

            for j, w in enumerate(WS):

                v = matriz.iloc[i, j]

                if pd.notna(v):

                    ax.text(
                        j,
                        i,
                        f"{v:.0f}",
                        ha="center",
                        va="center",
                        color="white" if v >= 65 else "black"
                    )

                else:

                    ax.text(
                        j,
                        i,
                        "-",
                        ha="center",
                        va="center",
                        color="#999999"
                    )

        # Destacar a combinacao selecionada

        melhor = melhores.loc[modelo]

        melhor_k = int(melhor["k"])
        melhor_w = int(melhor["w"])

        ax.add_patch(
            plt.Rectangle(
                (
                    WS.index(melhor_w) - 0.5,
                    KS.index(melhor_k) - 0.5
                ),
                1,
                1,
                fill=False,
                edgecolor="#d97706",
                linewidth=2.8
            )
        )

        ax.set_xticks(
            range(len(WS)), WS
        )

        ax.set_yticks(
            range(len(KS)), KS
        )

        ax.set_xlabel(
            "w - Tamanho da janela"
        )

        ax.set_ylabel(
            "k - Limiar de fluxos suspeitos"
        )

        ax.set_title(
            f"{NOMES[modelo]} - F1-score na validação\n"
            "Contorno: combinação selecionada | -: k > w"
        )

        fig.colorbar(
            im,
            ax=ax,
            label="F1-score (%)"
        )

        guardar(
            fig,
            "f1_validacao_" + modelo
        )


# Funcao auxiliar para criar graficos de barras

def barras(ax, grupos, series, largura=0.19):

    x = np.arange(len(grupos))

    for i, (rotulo, valores) in enumerate(series):

        pos = x + (
            i - (len(series) - 1) / 2
        ) * largura

        v = np.asarray(
            valores,
            dtype=float
        )

        ax.bar(
            pos,
            np.nan_to_num(v, nan=0.0),
            largura,
            label=rotulo
        )

        # Assinalar os casos sem resultados temporais

        for p in pos[np.isnan(v)]:

            ax.plot(
                p,
                0,
                marker="x",
                color="black",
                markersize=6,
                clip_on=False
            )

    ax.set_xticks(x, grupos)

    ax.set_axisbelow(True)

    ax.grid(
        axis="y",
        alpha=0.22
    )

    ax.legend(
        loc="upper center",
        bbox_to_anchor=(0.5, -0.12),
        ncol=2,
        frameon=False
    )

    ax.yaxis.set_major_formatter(
        FuncFormatter(numero_pt)
    )


# Comparar as configuracoes originais e selecionadas

def comparar_kw(validacao, melhores, teste):

    original = validacao[
        (validacao["k"] == 3) &
        (validacao["w"] == 10)
    ].set_index("modelo")

    teste_original = teste[
        teste["configuracao"] == "original"
    ].set_index("modelo")

    teste_selecionado = teste[
        teste["configuracao"] == "selecionada"
    ].set_index("modelo")

    fontes = [
        ("Validação - Original", original),
        ("Validação - Selecionada", melhores),
        ("Teste - Original", teste_original),
        ("Teste - Selecionada", teste_selecionado)
    ]

    metricas = [

        (
            "f1",
            "F1-score (%)",
            "comparacao_f1",
            100
        ),

        (
            "accuracy",
            "Accuracy (%)",
            "comparacao_accuracy",
            100
        ),

        (
            "quarentenas_indevidas",
            "Eventos de quarentena indevida",
            "comparacao_indevidas",
            1
        ),

        (
            "tempo_medio_s",
            "Tempo médio até à primeira contenção (s)",
            "comparacao_tempos_offline",
            1
        )
    ]

    for coluna, ylabel, nome, fator in metricas:

        fig, ax = plt.subplots(
            figsize=(10.5, 5.5)
        )

        series = []

        for rotulo, df in fontes:

            valores = (
                df.reindex(MODELOS)[coluna]
                .to_numpy(dtype=float) * fator
            )

            series.append(
                (rotulo, valores)
            )

        barras(
            ax,
            [NOMES[m] for m in MODELOS],
            series
        )

        ax.set_ylabel(ylabel)

        ax.set_title(
            f"{ylabel} - Original vs. Selecionada\n"
            "Validação: 2 dispositivos | Teste: 4 dispositivos"
        )

        if fator == 100:

            ax.set_ylim(0, 105)

        elif coluna == "tempo_medio_s":

            ax.set_yscale(
                "symlog",
                linthresh=1
            )

            ax.set_ylim(bottom=0)

            ax.set_title(
                "Tempo de contenção simulado\n"
                "Escala logarítmica acima de 1 s | "
                "x: sem contenção válida"
            )

        guardar(fig, nome)


# Comparacao dos modelos ML com a baseline no prototipo

def prototipo():

    dados = pd.read_csv(
        ROOT / "results" / "resumo_experiencias.csv"
    )

    modelos = [
        "baseline",
        "rf",
        "rf-sem-porta",
        "iforest",
        "autoencoder"
    ]

    cenarios = ["S1", "S2", "S3"]

    metricas = [

        (
            "cpu_media_pct",
            "CPU média do gateway (%)",
            "prototipo_cpu"
        ),

        (
            "mem_max_mib",
            "Memória máxima do gateway (MiB)",
            "prototipo_memoria"
        )
    ]

    # Graficos de CPU e memoria

    for coluna, titulo, nome in metricas:

        fig, ax = plt.subplots(
            figsize=(10, 5.5)
        )

        series = []

        for c in cenarios:

            d = dados[
                dados["cenario"] == c
            ].set_index("modelo")

            valores = (
                d.reindex(modelos)[coluna]
                .to_numpy(dtype=float)
            )

            series.append(
                (c, valores)
            )

        barras(
            ax,
            [NOMES[m] for m in modelos],
            series,
            largura=0.24
        )

        ax.set_ylabel(titulo)

        ax.set_title(
            titulo + " - Experiências no protótipo\n"
            "Uma execução por cenário e método | "
            "k=3 e w=10 no ML"
        )

        guardar(fig, nome)

    # Tempos de detecao e contencao no cenario S2

    s2 = dados[
        dados["cenario"] == "S2"
    ].set_index("modelo").reindex(modelos)

    fig, ax = plt.subplots(
        figsize=(10, 5.5)
    )

    series = [

        (
            "Primeira sinalização",
            s2["T_deteccao_s"].to_numpy(dtype=float)
        ),

        (
            "Primeira contenção válida",
            s2["T_c_s"].to_numpy(dtype=float)
        )
    ]

    barras(
        ax,
        [NOMES[m] for m in modelos],
        series,
        largura=0.32
    )

    ax.set_ylabel(
        "Tempo desde o início do ataque (s)"
    )

    ax.set_title(
        "S2 - Tempos medidos no protótipo\n"
        "x: evento não registado"
    )

    guardar(
        fig,
        "prototipo_tempos_s2"
    )


# Funcao principal

def main():

    print("A iniciar a criacao dos graficos...")

    validacao = ler_kw(
        "validacao.csv"
    )

    melhores = ler_kw(
        "melhores_combinacoes.csv"
    ).set_index("modelo")

    teste = ler_kw(
        "teste.csv"
    )

    # Verificar os resultados

    if (
        len(validacao) != 200 or
        len(melhores) != 5 or
        len(teste) != 10
    ):

        raise ValueError(
            "Esperados 200 resultados de validacao, "
            "5 selecoes e 10 resultados de teste."
        )

    # Criar a pasta dos graficos

    OUT.mkdir(
        parents=True,
        exist_ok=True
    )

    print("Pasta dos graficos:", OUT)

    # Gerar os graficos

    mapas_f1(validacao, melhores)

    comparar_kw(validacao, melhores, teste)

    prototipo()

    print("\nTodos os graficos foram criados.")

    print("Graficos guardados em:", OUT)


if __name__ == "__main__":
    main()