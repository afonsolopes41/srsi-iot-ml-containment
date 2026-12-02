
import unittest
from srsi.decision import DecisionEngine


def criar_fluxo(uid, flagged=True, ip="10.10.3.10",
                ts=1000, partial=False):

    return {
        "t": ts + 1,
        "ts": ts,
        "uid": uid,
        "orig_h": ip,
        "resp_h": "10.20.0.10",
        "resp_p": 80,
        "proto": "tcp",
        "conn_state": "S0" if flagged else "SF",
        "partial": partial,
        "model": "baseline",
        "score": 1.0 if flagged else 0.0,
        "threshold": 0.5,
        "flagged": flagged
    }


class TestDecision(unittest.TestCase):

    # Teste 1: Fluxos normais
    def test_fluxos_normais(self):

        d = DecisionEngine(k=3, w=10)

        for i in range(10):
            resultado = d.processar(
                criar_fluxo(f"C{i}", flagged=False)
            )
            self.assertIsNone(resultado)


    # Teste 2: Atingir o limiar
    def test_limiar_quarentena(self):

        d = DecisionEngine(k=3, w=10)

        self.assertIsNone(d.processar(criar_fluxo("C1")))
        self.assertIsNone(d.processar(criar_fluxo("C2")))

        resultado = d.processar(criar_fluxo("C3"))

        self.assertEqual(resultado["action"], "quarantine")
        self.assertEqual(resultado["n_flagged"], 3)


    # Teste 3: Fluxos duplicados
    def test_uid_repetido(self):

        d = DecisionEngine(k=3, w=10)

        for i in range(5):
            resultado = d.processar(
                criar_fluxo("C1", partial=True)
            )
            self.assertIsNone(resultado)

        self.assertEqual(len(d.janelas["10.10.3.10"]), 1)


    # Teste 4: Tamanho da janela
    def test_janela(self):

        d = DecisionEngine(k=3, w=5)

        d.processar(criar_fluxo("C1"))
        d.processar(criar_fluxo("C2"))

        for i in range(3, 8):
            d.processar(
                criar_fluxo(f"C{i}", flagged=False)
            )

        resultado = d.processar(criar_fluxo("C8"))

        self.assertIsNone(resultado)
        self.assertEqual(len(d.janelas["10.10.3.10"]), 5)


    # Teste 5: IP externo à rede IoT
    def test_ip_externo(self):

        d = DecisionEngine(k=3, w=10)

        for i in range(5):
            resultado = d.processar(
                criar_fluxo(f"C{i}", ip="10.20.0.10")
            )
            self.assertIsNone(resultado)


    # Teste 6: Ignorar fluxos durante a quarentena
    def test_durante_quarentena(self):

        d = DecisionEngine(k=3, w=10)

        d.colocar_em_quarentena("10.10.3.10")

        for i in range(20):
            resultado = d.processar(
                criar_fluxo(f"C{i}")
            )
            self.assertIsNone(resultado)

        self.assertEqual(len(d.janelas["10.10.3.10"]), 0)


    # Teste 7: Libertação e reincidência
    def test_apos_libertacao(self):

        d = DecisionEngine(k=3, w=10)

        d.colocar_em_quarentena("10.10.3.10")
        d.libertar("10.10.3.10", 2000)

        # Fluxos iniciados antes da libertação
        for i in range(10):
            resultado = d.processar(
                criar_fluxo(f"Antigo{i}", ts=1900)
            )
            self.assertIsNone(resultado)

        self.assertEqual(len(d.janelas["10.10.3.10"]), 0)

        # Novos fluxos após a libertação
        self.assertIsNone(
            d.processar(criar_fluxo("C1", ts=2001))
        )

        self.assertIsNone(
            d.processar(criar_fluxo("C2", ts=2002))
        )

        resultado = d.processar(
            criar_fluxo("C3", ts=2003)
        )

        self.assertEqual(resultado["action"], "quarantine")


if __name__ == "__main__":
    unittest.main()
