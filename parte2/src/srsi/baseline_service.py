
import argparse
import json
import time
import queue
import threading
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

        self.quarentena = set()
        self.expiracao_prevista = {}
        self.ultima_libertacao = {}

        self.alertas = {
            "Scan::Address_Scan",
            "Scan::Port_Scan",
            "Scan::Random_Scan"
        }

    # Sincronizar com o estado real do nftables
    def sincronizar(self):

        ips_nft = self.containment.consultar_quarentena()

        agora = time.time()

        # Verificar quarentenas ainda ativas
        for ip in ips_nft:

            if ip in self.expiracao_prevista:

                if agora >= self.expiracao_prevista[ip]:

                    self.expiracao_prevista.pop(ip)

        # Dispositivos libertados
        for ip in self.quarentena - ips_nft:

            expiracao = self.expiracao_prevista.pop(
                ip, None
            )

            if expiracao is not None:

                t_libertacao = min(agora, expiracao)

            else:

                t_libertacao = agora

            self.ultima_libertacao[ip] = t_libertacao

        self.quarentena = ips_nft.copy()

    # Processar um alerta do Zeek
    def processar(self, alerta):

        self.sincronizar()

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
        if ip in self.quarentena:
            return None

        # Ignorar alertas antigos recebidos com atraso
        if ip in self.ultima_libertacao:

            if alerta["ts"] <= self.ultima_libertacao[ip]:
                return None

        # Instante da decisão
        t_decisao = time.time()

        # Aplicar a quarentena
        t_applied = self.containment.bloquear(
            ip, self.timeout_s
        )

        if t_applied is None:

            self.sincronizar()
            return None

        self.quarentena.add(ip)

        self.expiracao_prevista[ip] = (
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


def seguir_alertas(path, fila):

    try:

        for alerta in follow_jsonl(path, from_start=True):

            fila.put(alerta)

    except Exception as erro:

        fila.put(erro)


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

    fila = queue.Queue()

    leitor = threading.Thread(
        target=seguir_alertas,
        args=(args.notices, fila),
        daemon=True
    )

    leitor.start()

    print(
        f"[baseline] timeout={args.timeout_s}s",
        flush=True
    )

    servico.sincronizar()

    with open(args.out, "a", encoding="utf-8") as out:

        while True:

            try:

                alerta = fila.get(timeout=0.2)

            except queue.Empty:

                # Verificar libertações mesmo sem alertas
                servico.sincronizar()
                continue

            if isinstance(alerta, Exception):
                raise alerta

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
