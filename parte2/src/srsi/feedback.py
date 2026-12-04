import argparse
import json

from pathlib import Path


def ler_jsonl(caminho):

    with open(caminho, encoding="utf-8") as f:

        return [
            json.loads(linha)
            for linha in f
            if linha.strip()
        ]


def gerar_feedback(decisoes, intervencoes):

    feedback = []

    for intervencao in intervencoes:

        if intervencao["action"] != "release":
            continue

        ip = intervencao["orig_h"]

        # Procurar quarentenas correspondentes
        candidatos = [
            d for d in decisoes
            if d["orig_h"] == ip
            and d["action"] == "quarantine"
            and d["t_applied"] <= intervencao["t"]
            and intervencao["t_applied"] <
            d["t_applied"] + d["timeout_s"]
        ]

        if not candidatos:
            continue

        # Selecionar a quarentena mais recente
        bloqueio = max(
            candidatos,
            key=lambda d: d["t_applied"]
        )

        resultado = {
            "orig_h": ip,
            "model": bloqueio["model"],
            "uids": bloqueio["uids"],
            "k": bloqueio["k"],
            "w": bloqueio["w"],
            "n_flagged": bloqueio["n_flagged"],
            "quarantine_t": bloqueio["t_applied"],
            "release_t": intervencao["t_applied"],
            "operator": intervencao["operator"],
            "reason": intervencao["reason"],
            "status": "pending_review",
            "simulated": bloqueio["model"] == "simulado",
            "eligible_for_training": False
        }

        feedback.append(resultado)

    return feedback


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--decisions",
        type=Path,
        required=True
    )

    parser.add_argument(
        "--actions",
        type=Path,
        required=True
    )

    parser.add_argument(
        "--out",
        type=Path,
        required=True
    )

    args = parser.parse_args()

    decisoes = ler_jsonl(args.decisions)

    intervencoes = ler_jsonl(args.actions)

    feedback = gerar_feedback(
        decisoes,
        intervencoes
    )

    args.out.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(args.out, "w", encoding="utf-8") as f:

        for registo in feedback:

            f.write(json.dumps(registo) + "\n")

    print(f"Registos de feedback: {len(feedback)}")

    print(f"Ficheiro guardado em: {args.out}")


if __name__ == "__main__":
    main()