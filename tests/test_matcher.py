import unittest

from scholar_proxy.matcher import DomainMatcher, is_channel_address, load_default_matcher


class MatcherTests(unittest.TestCase):
    def test_suffix_and_wildcard(self) -> None:
        matcher = DomainMatcher(["github.com", "*.googleusercontent.com", "zh.wikipedia.org"])
        self.assertTrue(matcher.match("github.com"))
        self.assertTrue(matcher.match("gist.github.com"))
        self.assertTrue(matcher.match("lh3.googleusercontent.com"))
        self.assertTrue(matcher.match("zh.wikipedia.org"))
        self.assertFalse(matcher.match("example.com"))
        self.assertFalse(matcher.match("127.0.0.1"))

    def test_channel_range(self) -> None:
        self.assertTrue(is_channel_address("205.164.50.201"))
        self.assertTrue(is_channel_address("205.164.0.1"))
        self.assertFalse(is_channel_address("205.163.50.201"))
        self.assertFalse(is_channel_address("8.8.8.8"))

    def test_default_list_covers_reference_hosts(self) -> None:
        matcher = load_default_matcher()
        for host in ("github.com", "huggingface.co", "www.google.com", "en.wikipedia.org", "chatgpt.com"):
            self.assertTrue(matcher.match(host), host)
        self.assertGreater(len(matcher), 700)


if __name__ == "__main__":
    unittest.main()
