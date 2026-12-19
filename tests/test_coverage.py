from unittest import TestCase

from f35scan.reputation import Reputation
from f35scan.scanner import DomainResult, Response, Scanner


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

    def test_archive_outage_and_one_failed_probe_keep_clean_assessment(self):
        class ProbeSite(Site):
            failed = False

            def get(self, url, *args):
                if url.endswith("/m.php") and not self.failed:
                    self.failed = True
                    return Response(url, 0, b"", "Network is unreachable")
                return super().get(url, *args)

        rep = Reputation(wayback=True, commoncrawl=True)
        rep.archived_urls = lambda _: None
        rep.commoncrawl_urls = lambda _: None
        result = Scanner(http=ProbeSite(), reputation=rep, threads=1, retries=False,
                         crawl=False, iocs=False, spam_checks=False).scan("example.test")
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.coverage["Known file names"], "partial")
        self.assertEqual(result.coverage["Wayback Machine"], "unavailable")
        self.assertTrue(result.partial)
        self.assertFalse(result.assessment_incomplete)

    def test_wholly_unavailable_direct_phase_leaves_assessment_incomplete(self):
        class ProbeSite(Site):
            def get(self, url, *args):
                if url != "https://example.test/":
                    return Response(url, 0, b"", "Network is unreachable")
                return super().get(url, *args)

        result = Scanner(http=ProbeSite(), retry_delay=0, slow_gap=0,
                         crawl=False, iocs=False, spam_checks=False).scan("example.test")
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.coverage["Known file names"], "unavailable")
        self.assertTrue(result.assessment_incomplete)
        self.assertEqual(result.request_failures, {"connection": result.target_requests - 1})

    def test_threshold_is_inclusive_and_ignores_optional_lookup_failures(self):
        result = DomainResult("example.test", target_requests=100, request_failures={"tls": 49},
                              coverage={"Wayback Machine": "timed out"}, incomplete="request cap reached")
        self.assertTrue(result.partial)
        self.assertFalse(result.assessment_incomplete)
        result.request_failures["timeout"] = 1
        self.assertTrue(result.assessment_incomplete)
        result = DomainResult("example.test", coverage={"Common Crawl": "timed out"})
        self.assertFalse(result.assessment_incomplete)
