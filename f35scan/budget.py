"""Bound the time and worker capacity spent waiting on external providers."""

import concurrent.futures as cf
import threading
import time


class ProviderPool:
    def __init__(self, workers: int, seconds: float = 8.0):
        self.seconds = seconds
        self.slots = threading.BoundedSemaphore(workers)
        self.executor = cf.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="provider")

    def run(self, calls, deadline: float | None, *, missing=None):
        stop = time.monotonic() + self.seconds
        if deadline is not None:
            stop = min(stop, deadline)
        futures = []
        for call in calls:
            future = None
            if time.monotonic() < stop and self.slots.acquire(blocking=False):
                future = self.executor.submit(call)
                future.add_done_callback(lambda _: self.slots.release())
            futures.append(future)
        done, pending = cf.wait([future for future in futures if future is not None],
                                timeout=max(0.0, stop - time.monotonic()))
        for future in pending:
            future.cancel()
        return [future.result() if future in done else missing for future in futures]

    def shutdown(self):
        self.executor.shutdown(wait=False, cancel_futures=True)
