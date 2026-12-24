import io
import unittest
from contextlib import redirect_stdout

from scholar_proxy.cli import main


class CliTests(unittest.TestCase):
    def test_pac_contains_github(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["pac"])
        self.assertEqual(code, 0)
        text = buf.getvalue()
        self.assertIn("FindProxyForURL", text)
        self.assertIn("github.com", text)
        self.assertIn("PROXY 127.0.0.1:18080", text)

    def test_ca_prints_pem(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["ca"])
        self.assertEqual(code, 0)
        self.assertIn("BEGIN CERTIFICATE", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
