import unittest

from scholar_proxy.certs import pin_matches, scholar_ca_fingerprint, scholar_ca_pem
from scholar_proxy.config import PINNED_FINGERPRINT


class CertTests(unittest.TestCase):
    def test_pinned_fingerprint(self) -> None:
        pem = scholar_ca_pem()
        self.assertIn("BEGIN CERTIFICATE", pem)
        fingerprint = scholar_ca_fingerprint()
        self.assertEqual(fingerprint, PINNED_FINGERPRINT)
        self.assertTrue(pin_matches(fingerprint))
        self.assertFalse(pin_matches("00" * 32))


if __name__ == "__main__":
    unittest.main()
