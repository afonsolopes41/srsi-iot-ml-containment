
import time
from srsi.decision_service import DecisionService


IP = "10.10.3.10"

servico = DecisionService(k=3, w=10, timeout_s=15)


def criar_fluxo(uid, ts=None):

    if ts is None:
        ts = time.time()

    return {
        "t": time.time(),
        "ts": ts,
        "uid": uid,
        "orig_h": IP,
        "resp_h": "10.20.0.10",
        "resp_p": 80,
        "proto": "tcp",
        "conn_state": "S0",
        "partial": False,
        "model": "baseline",
        "score": 1.0,
        "threshold": 0.5,
        "flagged": True
    }


assert not servico.containment.em_quarentena(IP)

try:

    # Teste 1: Atingir o limiar de quarentena

    assert servico.processar(criar_fluxo("C1")) is None
    assert servico.processar(criar_fluxo("C2")) is None

    resultado = servico.processar(criar_fluxo("C3"))

    assert resultado["action"] == "quarantine"
    assert servico.containment.em_quarentena(IP)

    print("Teste 1: Quarentena automatica - OK")


    # Teste 2: Ignorar fluxos durante a quarentena

    fluxo_antigo = criar_fluxo("Antigo")

    for i in range(10):

        resultado = servico.processar(
            criar_fluxo(f"Bloqueado{i}")
        )

        assert resultado is None

    assert len(servico.decision.janelas[IP]) == 0

    print("Teste 2: Fluxos em quarentena ignorados - OK")


    # Teste 3: Libertacao automatica

    limite = time.monotonic() + 20

    while servico.containment.em_quarentena(IP):

        assert time.monotonic() < limite
        time.sleep(1)

    servico.sincronizar()

    assert IP not in servico.decision.quarentena

    print("Teste 3: Libertacao automatica - OK")


    # Teste 4: Ignorar fluxos antigos recebidos com atraso

    assert servico.processar(fluxo_antigo) is None
    assert len(servico.decision.janelas[IP]) == 0

    print("Teste 4: Fluxos antigos ignorados - OK")


    # Teste 5: Nova quarentena apenas por reincidencia

    assert servico.processar(criar_fluxo("Novo1")) is None
    assert servico.processar(criar_fluxo("Novo2")) is None

    resultado = servico.processar(criar_fluxo("Novo3"))

    assert resultado["action"] == "quarantine"
    assert servico.containment.em_quarentena(IP)

    print("Teste 5: Quarentena por reincidencia - OK")

    print("\nTodos os testes passaram!")


finally:

    # Deixar a rede no estado original

    servico.containment.libertar(IP)
    servico.sincronizar()
