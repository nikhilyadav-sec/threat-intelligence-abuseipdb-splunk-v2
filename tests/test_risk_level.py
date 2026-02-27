import unittest

from scripts.risk import risk_level


class RiskLevelTests(unittest.TestCase):
    def test_risk_level_bands(self) -> None:
        self.assertEqual(risk_level(95), "CRITICAL")
        self.assertEqual(risk_level(80), "HIGH")
        self.assertEqual(risk_level(65), "MEDIUM")
        self.assertEqual(risk_level(20), "LOW")


if __name__ == "__main__":
    unittest.main()
