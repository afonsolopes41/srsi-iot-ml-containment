import unittest
from unittest.mock import Mock, patch

from srsi.decision_service import DecisionService


class TestDecisionServiceRelease(unittest.TestCase):

    def setUp(self):

        self.servico = DecisionService(
            k=3, w=10, timeout_s=300
        )

        self.ip = "10.10.3.10"

        self.servico.containment = Mock()

    def test_expiracao_automatica(self):

        self.servico.decision.colocar_em_quarentena(
            self.ip
        )

        self.servico.expiracao_prevista[self.ip] = 300

        self.servico.containment.consultar_quarentena.return_value = set()

        with patch("srsi.decision_service.time.time",
                   return_value=300.2):

            self.servico.sincronizar()

        self.assertNotIn(
            self.ip, self.servico.decision.quarentena
        )

        self.assertEqual(
            self.servico.decision.ultima_libertacao[self.ip],
            300
        )

    def test_libertacao_manual(self):

        self.servico.decision.colocar_em_quarentena(
            self.ip
        )

        self.servico.expiracao_prevista[self.ip] = 300

        self.servico.containment.consultar_quarentena.return_value = set()

        with patch("srsi.decision_service.time.time",
                   return_value=60):

            self.servico.sincronizar()

        self.assertNotIn(
            self.ip, self.servico.decision.quarentena
        )

        self.assertEqual(
            self.servico.decision.ultima_libertacao[self.ip],
            60
        )

        self.assertNotIn(
            self.ip, self.servico.expiracao_prevista
        )

    def test_bloqueio_externo(self):

        self.servico.containment.consultar_quarentena.return_value = {
            self.ip
        }

        self.servico.sincronizar()

        self.assertIn(
            self.ip, self.servico.decision.quarentena
        )

        self.servico.containment.consultar_quarentena.return_value = set()

        with patch("srsi.decision_service.time.time",
                   return_value=100):

            self.servico.sincronizar()

        self.assertNotIn(
            self.ip, self.servico.decision.quarentena
        )

        self.assertEqual(
            self.servico.decision.ultima_libertacao[self.ip],
            100
        )

    def test_expiracao_ultrapassada(self):

        self.servico.decision.colocar_em_quarentena(
            self.ip
        )

        self.servico.expiracao_prevista[self.ip] = 300

        self.servico.containment.consultar_quarentena.return_value = {
            self.ip
        }

        with patch("srsi.decision_service.time.time",
                   return_value=310):

            self.servico.sincronizar()

        self.assertIn(
            self.ip, self.servico.decision.quarentena
        )

        self.assertNotIn(
            self.ip, self.servico.expiracao_prevista
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)