
import argparse
import json
import time
from pathlib import Path
from ipaddress import ip_address, ip_network

from srsi.containment import Containment
from srsi.zeeklog import follow_jsonl


class BaselineService:

    def __init__(self, timeout_s=300):

        self.timeout_s = timeout_s
        self.containment = Containment()
        self.rede_iot = ip_network("10.10.0.0/16")

        self.inicio = time.time()
        self.fim_quarentena = {}

        self.alertas = {
            "Scan::Address_Scan",
            "Scan::Port_Scan",
            "Scan::Random_Scan"
        }

    def processar(self, alerta):

        # Apenas alertas de varrimento
        if alerta.get("note") not in self.alertas:
            return None

        ip = alerta.get("src")

        if ip is None:
            return None

        # Apenas dispositivos da rede IoT
        if ip_address(ip) not in self.rede_iot:
            return None

        # Ignorar alertas anteriores ao início do serviço
        if alerta["ts"] < self.inicio:
            return None

        # Ignorar dispositivos em quarentena
        if self.containment.em_quarentena(ip):
            return None

        # Ignorar alertas antigos recebidos com atraso
        if ip in self.fim_quarentena:
            if alerta["ts"] <= self.fim_quarentena[ip]:
                return None

        # Instante da decisão
        t_decisao = time.time()

        # Aplicar a quarentena
        t_applied = self.containment.bloquear(
            ip, self.timeout_s
        )

        if t_applied is None:
            return None

        self.fim_quarentena[ip] = (
            t_applied + self.timeout_s
        )

        # Registar a decisão
        return {
            "t": t_decisao,
            "orig_h": ip,
            "action": "quarantine",
            "model": "zeek-baseline",
            "k": None,
            "w": None,
            "n_flagged": None,
            "uids": [],
            "timeout_s": self.timeout_s,
            "notice": alerta["note"],
            "notice_ts": alerta["ts"],
            "reason": alerta.get("msg", ""),
            "t_applied": t_applied
        }


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--notices",
        type=Path,
        default=Path("/logs/zeek/notice.log")
    )

    parser.add_argument(
        "--out",
        type=Path,
        default=Path("/logs/gateway/decisions.jsonl")
    )

    parser.add_argument(
        "--timeout-s", type=int, default=300
    )

    args = parser.parse_args()

    if args.timeout_s <= 0:
        parser.error("O timeout deve ser positivo")

    servico = BaselineService(args.timeout_s)

    args.out.parent.mkdir(
        parents=True, exist_ok=True
    )

    print(
        f"[baseline] timeout={args.timeout_s}s",
        flush=True
    )

    with open(args.out, "a", encoding="utf-8") as out:

        for alerta in follow_jsonl(args.notices, from_start=True):

            resultado = servico.processar(alerta)

            if resultado is not None:

                out.write(json.dumps(resultado) + "\n")
                out.flush()

                print(
                    f"[baseline] IP {resultado['orig_h']} "
                    f"em quarentena",
                    flush=True
                )


if __name__ == "__main__":
    main()
