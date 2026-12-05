
import time
import argparse
import json
import queue
import threading
from pathlib import Path

from srsi.zeeklog import follow_jsonl

from srsi.decision import DecisionEngine
from srsi.containment import Containment


class DecisionService:

    def __init__(self, k=3, w=10, timeout_s=300, intervalo_sync=0.5):

        self.decision = DecisionEngine(k, w, timeout_s)
        self.containment = Containment()

        self.expiracao_prevista = {}

        self.intervalo_sync = intervalo_sync
        self.ultima_sync = float("-inf")

    # Sincronizar a decisão com o nftables
    def sincronizar(self):

        ips_nft = self.containment.consultar_quarentena()
        ips_decision = self.decision.quarentena.copy()

        agora = time.time()

        # Dispositivos que entraram em quarentena
        for ip in ips_nft - ips_decision:

            self.decision.colocar_em_quarentena(ip)

        # Verificar se algum bloqueio ultrapassou
        # o instante previsto de expiração
        for ip in ips_nft:
            if ip in self.expiracao_prevista:
                if agora >= self.expiracao_prevista[ip]:
                    self.expiracao_prevista.pop(ip)

        # Dispositivos que saíram da quarentena
        for ip in ips_decision - ips_nft:
            expiracao = self.expiracao_prevista.pop(ip, None)

            if expiracao is not None:
                t_libertacao = min(agora, expiracao)

            else:
                t_libertacao = agora

            self.decision.libertar(ip, t_libertacao)

    # Sincronizar no máximo a cada intervalo_sync segundos (evita um "nft list" por fluxo)
    def sincronizar_se_preciso(self):

        agora = time.monotonic()

        if agora - self.ultima_sync >= self.intervalo_sync:
            self.sincronizar()
            self.ultima_sync = agora

    # Processar um fluxo recebido do detetor
    def processar(self, fluxo):

        # Consultar o estado real da firewall
        self.sincronizar_se_preciso()

        # Aplicar a regra de decisão
        resultado = self.decision.processar(fluxo)

        if resultado is None:
            return None

        ip = resultado["orig_h"]

        # Instante da decisão
        resultado["t"] = time.time()

        # Aplicar o bloqueio
        t_applied = self.containment.bloquear(ip, resultado["timeout_s"])

        # Caso o dispositivo já esteja bloqueado
        if t_applied is None:

            self.sincronizar()
            return None

        # Registar a quarentena na decisão
        self.decision.colocar_em_quarentena(ip)

        # Guardar a referência temporal da expiração
        self.expiracao_prevista[ip] = t_applied + resultado["timeout_s"]

        # Instante de confirmação do bloqueio
        resultado["t_applied"] = t_applied

        return resultado
def seguir_fluxos(path, fila):

    try:
        for fluxo in follow_jsonl(path):
            fila.put(fluxo)

    except Exception as erro:
        fila.put(erro)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--flows", type=Path, default=Path("/logs/gateway/flows.jsonl"))

    parser.add_argument(
        "--out", type=Path, default=Path("/logs/gateway/decisions.jsonl")
    )

    parser.add_argument("--k", type=int, default=3)
    parser.add_argument("--w", type=int, default=10)
    parser.add_argument("--timeout-s", type=int, default=300)

    args = parser.parse_args()

    if args.timeout_s <= 0:
        parser.error("O timeout deve ser positivo")

    servico = DecisionService(k=args.k, w=args.w, timeout_s=args.timeout_s)

    args.out.parent.mkdir(parents=True, exist_ok=True)

    fila = queue.Queue()

    leitor = threading.Thread(
        target=seguir_fluxos, args=(args.flows, fila), daemon=True
    )

    leitor.start()

    print(f"[decisao] k={args.k}, w={args.w}, timeout={args.timeout_s}s", flush=True)

    servico.sincronizar()

    with open(args.out, "a", encoding="utf-8") as out:

        while True:

            try:
                fluxo = fila.get(timeout=0.2)

            except queue.Empty:

                # Verificar libertações mesmo sem novos fluxos
                servico.sincronizar_se_preciso()
                continue

            if isinstance(fluxo, Exception):
                raise fluxo

            resultado = servico.processar(fluxo)

            if resultado is not None:

                out.write(json.dumps(resultado) + "\n")
                out.flush()

                print(f"[decisao] IP {resultado['orig_h']} em quarentena", flush=True)


if __name__ == "__main__":
    main()
