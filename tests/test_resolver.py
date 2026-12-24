import unittest
from unittest.mock import AsyncMock, patch

from scholar_proxy.doh import DohError
from scholar_proxy.matcher import DomainMatcher
from scholar_proxy.resolver import Resolver


class ResolverTests(unittest.IsolatedAsyncioTestCase):
    async def test_doh_channel_answer(self) -> None:
        matcher = DomainMatcher(["github.com"])
        resolver = Resolver(matcher, endpoint="https://doh.example/dns-query", mode="auto")
        fake = AsyncMock(return_value={"addresses": ["205.164.50.201"], "ttl": 30, "answers": []})
        with patch("scholar_proxy.resolver.doh_resolve", fake):
            result = await resolver.resolve("github.com")
        self.assertTrue(result.channel)
        self.assertEqual(result.address, "205.164.50.201")
        self.assertEqual(result.source, "doh")

    async def test_non_candidate_skips_doh_in_auto_mode(self) -> None:
        matcher = DomainMatcher(["github.com"])
        resolver = Resolver(matcher, endpoint="https://doh.example/dns-query", mode="auto")
        fake = AsyncMock(side_effect=AssertionError("DoH should not run"))
        with patch("scholar_proxy.resolver.doh_resolve", fake), patch.object(
            resolver, "_system", AsyncMock(return_value=["1.2.3.4"])
        ):
            result = await resolver.resolve("example.com")
        self.assertFalse(result.channel)
        self.assertEqual(result.address, "1.2.3.4")
        self.assertEqual(result.source, "system")

    async def test_refused_falls_back_to_system_dns(self) -> None:
        matcher = DomainMatcher(["pypi.org"])
        resolver = Resolver(matcher, endpoint="https://doh.example/dns-query", mode="auto")
        fake = AsyncMock(side_effect=DohError("DoH REFUSED for pypi.org", policy=True))
        with patch("scholar_proxy.resolver.doh_resolve", fake), patch.object(
            resolver, "_system", AsyncMock(return_value=["9.9.9.9"])
        ):
            result = await resolver.resolve("pypi.org")
        self.assertFalse(result.channel)
        self.assertEqual(result.source, "system")
        self.assertIn("REFUSED", result.error or "")


if __name__ == "__main__":
    unittest.main()
