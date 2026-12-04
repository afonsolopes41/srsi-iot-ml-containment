
import subprocess
import json
import time
from ipaddress import ip_address, ip_network


class Containment:

    def __init__(self):

        self.rede_iot = ip_network("10.10.0.0/16")
        self.set_nft = ["inet", "srsi", "quarantine"]

    # Executar comandos nftables
    def executar(self, argumentos):

        resultado = subprocess.run(
            ["nft"] + argumentos,
            capture_output=True,
            text=True,
            check=True
        )

        return resultado.stdout

    # Validar o endereço IP
    def validar_ip(self, ip):

        if ip_address(ip) not in self.rede_iot:
            raise ValueError("IP fora da rede IoT")

    # Consultar os detalhes dos dispositivos em quarentena
    def consultar_detalhes_quarentena(self):

        resultado = self.executar(
            ["-j", "list", "set"] + self.set_nft
        )

        dados = json.loads(resultado)

        dispositivos = {}

        for objeto in dados["nftables"]:

            if "set" in objeto:

                elementos = objeto["set"].get("elem", [])

                for elemento in elementos:

                    if isinstance(elemento, str):

                        dispositivos[elemento] = {
                            "timeout": None,
                            "expires": None
                        }

                    elif "elem" in elemento:

                        info = elemento["elem"]

                        ip = info["val"]

                        dispositivos[ip] = {
                            "timeout": info.get("timeout"),
                            "expires": info.get("expires")
                        }

                return dispositivos

        raise RuntimeError("Set de quarentena não encontrado")

    # Consultar apenas os IPs em quarentena
    def consultar_quarentena(self):

        dispositivos = self.consultar_detalhes_quarentena()

        return set(dispositivos.keys())

    # Verificar se um IP está em quarentena
    def em_quarentena(self, ip):

        return ip in self.consultar_quarentena()

    # Colocar um dispositivo em quarentena
    def bloquear(self, ip, timeout_s=300):

        self.validar_ip(ip)

        if not isinstance(timeout_s, int) or timeout_s <= 0:
            raise ValueError("Timeout inválido")

        # Não renovar uma quarentena existente
        if self.em_quarentena(ip):
            return None

        self.executar(
            ["add", "element"] + self.set_nft +
            [f"{{ {ip} timeout {timeout_s}s }}"]
        )

        # Confirmar que o bloqueio foi aplicado
        if not self.em_quarentena(ip):
            raise RuntimeError("Não foi possível confirmar o bloqueio")

        return time.time()

    # Libertar manualmente um dispositivo
    def libertar(self, ip):

        self.validar_ip(ip)

        if not self.em_quarentena(ip):
            return None

        self.executar(
            ["delete", "element"] + self.set_nft +
            [f"{{ {ip} }}"]
        )

        # Confirmar que o dispositivo foi libertado
        if self.em_quarentena(ip):
            raise RuntimeError("Não foi possível confirmar a libertação")

        return time.time()
