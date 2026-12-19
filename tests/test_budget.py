import threading
import time
import unittest
from unittest.mock import Mock

from f35scan.budget import ProviderPool
from f35scan.scanner import Http, Scanner


class BudgetTests(unittest.TestCase):
    def test_deadline_expired_before_scan_does_not_make_a_request(self):
        http = Mock(spec=Http)
        result = Scanner(http=http, time_limit=1).scan("example.test", deadline=time.monotonic() - 1)
        http.get.assert_not_called()
        self.assertEqual(result.incomplete, "time limit (1s) reached")

    def test_provider_budget_keeps_completed_values_and_limits_backlog(self):
        release = threading.Event()
        pool = ProviderPool(2, seconds=0.05)
        try:
            self.assertEqual(pool.run([release.wait, lambda: "ready"], None), [None, "ready"])
            self.assertEqual(pool.run([lambda: "free", lambda: "extra"], time.monotonic() - 1), [None, None])
        finally:
            release.set()
            pool.shutdown()
