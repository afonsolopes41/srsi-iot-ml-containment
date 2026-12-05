
from collections import defaultdict, OrderedDict
from ipaddress import ip_address, ip_network


class DecisionEngine:

    def __init__(self, k=3, w=10, timeout_s=300):

        if not 1 <= k <= w:
            raise ValueError("É necessário respeitar 1 <= k <= w")

        self.k = k
        self.w = w
        self.timeout_s = timeout_s

        self.rede_iot = ip_network("10.10.0.0/16")

        self.janelas = defaultdict(OrderedDict)
        self.uids_vistos = defaultdict(set)

        self.quarentena = set()
        self.ultima_libertacao = {}

    def processar(self, fluxo):

        ip = fluxo.get("orig_h")
        uid = fluxo.get("uid")

        # Apenas dispositivos da rede IoT (ignorar registos sem IP válido, ex. "-")
        try:
            if ip_address(ip) not in self.rede_iot:
                return None
        except (TypeError, ValueError):
            return None
        if not uid:
            return None

        # Ignorar dispositivos em quarentena
        if ip in self.quarentena:
            return None

        # Ignorar fluxos iniciados antes da libertação
        if ip in self.ultima_libertacao:
            if fluxo["ts"] <= self.ultima_libertacao[ip]:
                return None

        janela = self.janelas[ip]

        # Atualizar um fluxo já existente
        if uid in janela:

            # Um registo parcial não substitui um final
            if not janela[uid]["partial"] and fluxo["partial"]:
                return None

            janela[uid] = fluxo

        else:

            # Não voltar a inserir fluxos antigos
            if uid in self.uids_vistos[ip]:
                return None

            janela[uid] = fluxo
            self.uids_vistos[ip].add(uid)

            # Manter apenas os últimos w fluxos distintos
            if len(janela) > self.w:
                janela.popitem(last=False)

        # Identificar os fluxos suspeitos
        uids_suspeitos = [
            uid for uid, registo in janela.items()
            if registo["flagged"]
        ]

        n_flagged = len(uids_suspeitos)

        # Verificar se foi atingido o limiar
        if n_flagged >= self.k:

            return {
                "orig_h": ip,
                "action": "quarantine",
                "model": fluxo["model"],
                "k": self.k,
                "w": self.w,
                "n_flagged": n_flagged,
                "uids": uids_suspeitos,
                "timeout_s": self.timeout_s,
                "reason": (
                    f"{n_flagged} de {len(janela)} "
                    f"fluxos sinalizados "
                    f"({fluxo['model']}, "
                    f"limiar {fluxo['threshold']})"
                )
            }

        return None

    def colocar_em_quarentena(self, ip):

        self.quarentena.add(ip)
        self.janelas[ip].clear()
        self.uids_vistos[ip].clear()

    def libertar(self, ip, t_libertacao):

        self.quarentena.discard(ip)
        self.janelas[ip].clear()
        self.uids_vistos[ip].clear()

        self.ultima_libertacao[ip] = t_libertacao
