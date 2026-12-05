import unittest
from unittest.mock import Mock, patch

from srsi.baseline_service import BaselineService


class TestBaselineService(unittest.TestCase):

    def setUp(self):

        self.agora = 0

        self.relogio = patch(
            "srsi.baseline_service.time.time",
            side_effect=lambda: self.agora
        )

        self.relogio.start()
        self.addCleanup(self.relogio.stop)

        self.servico = BaselineService(timeout_s=300)

        self.ip = "10.10.3.10"

        self.ativos = set()

        self.servico.containment = Mock()

        self.servico.containment.consultar_quarentena.side_effect = (
            lambda: self.ativos.copy()
        )

        self.servico.containment.bloquear.side_effect = (
            self.bloquear_simulado
        )

    def bloquear_simulado(self, ip, timeout_s):

        if ip in self.ativos:
            return None

        self.ativos.add(ip)

        return self.agora

    def criar_alerta(self, ts, note="Scan::Port_Scan",
                     ip="10.10.3.10"):

        return {
            "ts": ts,
            "note": note,
            "src": ip,
            "msg": "Alerta simulado"
        }

    def test_alerta_valido(self):

        self.agora = 1

        resultado = self.servico.processar(
            self.criar_alerta(1)
        )

        self.assertIsNotNone(resultado)

        self.assertEqual(resultado["action"], "quarantine")

        self.assertEqual(resultado["model"], "zeek-baseline")

        self.assertIn(self.ip, self.ativos)

        self.assertEqual(
            self.servico.expiracao_prevista[self.ip],
            301
        )

    def test_alerta_invalido(self):

        self.agora = 1

        alertas = [
            self.criar_alerta(1, note="Outro::Alerta"),
            self.criar_alerta(1, ip="8.8.8.8"),
            self.criar_alerta(1, ip=None),
            self.criar_alerta(-1)
        ]

        for alerta in alertas:

            resultado = self.servico.processar(alerta)

            self.assertIsNone(resultado)

        self.servico.containment.bloquear.assert_not_called()

    def test_durante_quarentena(self):

        self.agora = 1

        self.servico.processar(
            self.criar_alerta(1)
        )

        self.agora = 100

        resultado = self.servico.processar(
            self.criar_alerta(100)
        )

        self.assertIsNone(resultado)

        self.assertIn(self.ip, self.ativos)

        self.assertEqual(
            self.servico.expiracao_prevista[self.ip],
            301
        )

        self.servico.containment.bloquear.assert_called_once()

    def test_expiracao_automatica(self):

        self.agora = 1

        self.servico.processar(
            self.criar_alerta(1)
        )

        self.agora = 301.2

        self.ativos.remove(self.ip)

        self.servico.sincronizar()

        self.assertNotIn(
            self.ip, self.servico.quarentena
        )

        self.assertEqual(
            self.servico.ultima_libertacao[self.ip],
            301
        )

        # Alerta antigo recebido com atraso
        resultado = self.servico.processar(
            self.criar_alerta(200)
        )

        self.assertIsNone(resultado)

        # Novo alerta após a libertação
        self.agora = 302

        resultado = self.servico.processar(
            self.criar_alerta(302)
        )

        self.assertIsNotNone(resultado)

    def test_libertacao_manual(self):

        self.agora = 1

        self.servico.processar(
            self.criar_alerta(1)
        )

        # Libertação manual antecipada
        self.agora = 60

        self.ativos.remove(self.ip)

        self.servico.sincronizar()

        self.assertEqual(
            self.servico.ultima_libertacao[self.ip],
            60
        )

        self.assertNotIn(
            self.ip, self.servico.expiracao_prevista
        )

        # Ignorar alerta gerado durante a quarentena
        resultado = self.servico.processar(
            self.criar_alerta(40)
        )

        self.assertIsNone(resultado)

        # Aceitar um novo alerta antes dos 301 segundos
        self.agora = 70

        resultado = self.servico.processar(
            self.criar_alerta(70)
        )

        self.assertIsNotNone(resultado)

    def test_bloqueio_externo(self):

        self.ativos.add(self.ip)

        self.servico.sincronizar()

        self.assertIn(
            self.ip, self.servico.quarentena
        )

        self.agora = 50

        self.ativos.remove(self.ip)

        self.servico.sincronizar()

        self.assertNotIn(
            self.ip, self.servico.quarentena
        )

        self.assertEqual(
            self.servico.ultima_libertacao[self.ip],
            50
        )

    def test_expiracao_ultrapassada(self):

        self.agora = 1

        self.servico.processar(
            self.criar_alerta(1)
        )

        self.agora = 310

        self.servico.sincronizar()

        self.assertIn(
            self.ip, self.servico.quarentena
        )

        self.assertNotIn(
            self.ip, self.servico.expiracao_prevista
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)