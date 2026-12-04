import json
import time
import argparse

from pathlib import Path
from ipaddress import ip_address, ip_network

from srsi.zeeklog import follow_jsonl


class Inventory:

    def __init__(self, ips_gateway):

        self.rede_iot = ip_network("10.10.0.0/16")
        self.ips_gateway = ips_gateway

        self.dispositivos = {}

    def processar(self, fluxo):

        ip = fluxo.get("id.orig_h")

        if ip is None:
            return False

        # Apenas dispositivos da rede IoT
        if ip_address(ip) not in self.rede_iot:
            return False

        # Ignorar os endereços do próprio gateway
        if ip in self.ips_gateway:
            return False

        agora = time.time()

        # Registar um novo dispositivo
        if ip not in self.dispositivos:

            self.dispositivos[ip] = {
                "first_seen": agora,
                "last_seen": agora
            }

            print(
                f"[inventory] Novo dispositivo: {ip}",
                flush=True
            )

        else:

            # Atualizar um dispositivo existente
            self.dispositivos[ip]["last_seen"] = agora

        return True

    def guardar(self, caminho):

        caminho.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temporario = caminho.with_suffix(".tmp")

        with open(temporario, "w", encoding="utf-8") as f:

            json.dump(
                self.dispositivos,
                f,
                indent=4
            )

        temporario.replace(caminho)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--flows",
        type=Path,
        default=Path("/logs/zeek/conn.log")
    )

    parser.add_argument(
        "--out",
        type=Path,
        default=Path("/logs/gateway/inventory_zta.json")
    )

    args = parser.parse_args()

    with open(
        "/logs/gateway/interfaces.json",
        encoding="utf-8"
    ) as f:

        interfaces = json.load(f)

    ips_gateway = {
        interface["addr"]
        for interface in interfaces
        if interface.get("addr")
    }

    inventario = Inventory(ips_gateway)

    inventario.guardar(args.out)

    print(
        "[inventory] Monitorizacao iniciada",
        flush=True
    )

    for fluxo in follow_jsonl(args.flows):

        if inventario.processar(fluxo):

            inventario.guardar(args.out)


if __name__ == "__main__":
    main()