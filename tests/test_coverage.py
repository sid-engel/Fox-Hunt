from unittest import TestCase

from f35scan.reputation import Reputation
from f35scan.scanner import Response, Scanner


class Site:
    def get(self, url, *_):
        return Response(url, 200, b"Hello")


class CoverageTests(TestCase):
    def test_missing_provider_is_partial_without_changing_finding_severity(self):
        rep = Reputation(wayback=True)
        rep.archived_urls = lambda _: None
        result = Scanner(http=Site(), reputation=rep, probe=False, crawl=False,
                         iocs=False, spam_checks=False).scan("example.test")
        self.assertEqual(result.verdict, "clean")
        self.assertTrue(result.to_dict()["partial"])
        self.assertEqual(result.coverage["Site connection"], "completed")
        self.assertEqual(result.coverage["Wayback Machine"], "unavailable")

    def test_request_cap_marks_later_checks_skipped(self):
        result = Scanner(http=Site(), max_requests=1, probe=True, crawl=True).scan("example.test")
        self.assertTrue(result.partial)
        self.assertEqual(result.coverage["Known file names"], "partial")
        self.assertEqual(result.coverage["Open directories"], "skipped")
