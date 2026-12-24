import unittest

from scholar_proxy.dnsmsg import a_records, build_query, pack_a_response, parse_response


class DnsMsgTests(unittest.TestCase):
    def test_roundtrip_a_record(self) -> None:
        query = build_query("github.com", qid=0x1234)
        response = pack_a_response(query, ["205.164.50.201", "205.164.50.202"], ttl=42)
        parsed = parse_response(response)
        self.assertEqual(parsed["id"], 0x1234)
        self.assertEqual(parsed["rcode"], 0)
        self.assertEqual(a_records(parsed), ["205.164.50.201", "205.164.50.202"])
        self.assertEqual(parsed["answers"][0]["ttl"], 42)

    def test_query_has_question(self) -> None:
        query = build_query("en.wikipedia.org", qid=7)
        self.assertGreater(len(query), 12)
        self.assertEqual(query[0:2], b"\x00\x07")


if __name__ == "__main__":
    unittest.main()
