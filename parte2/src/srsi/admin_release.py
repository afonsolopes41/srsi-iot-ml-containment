import argparse
import json
import time

from pathlib import Path

from srsi.containment import Containment


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--ip", required=True)

    parser.add_argument("--operator", required=True)

    parser.add_argument("--reason", required=True)

    parser.add_argument(
        "--out",
        type=Path,
        default=Path("/logs/gateway/admin_actions.jsonl")
    )

    args = parser.parse_args()

    containment = Containment()

    t_decisao = time.time()

    t_applied = containment.libertar(args.ip)

    if t_applied is None:

        print(f"O dispositivo {args.ip} nao esta em quarentena.")

        return

    resultado = {
        "t": t_decisao,
        "t_applied": t_applied,
        "orig_h": args.ip,
        "action": "release",
        "operator": args.operator,
        "reason": args.reason
    }

    args.out.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(args.out, "a", encoding="utf-8") as f:

        f.write(json.dumps(resultado) + "\n")

    print(
        f"Dispositivo {args.ip} libertado com sucesso."
    )

    print(json.dumps(resultado, indent=4))


if __name__ == "__main__":
    main()