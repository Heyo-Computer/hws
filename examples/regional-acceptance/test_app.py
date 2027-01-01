import concurrent.futures
import json
import threading
import time
import unittest
import urllib.error
import urllib.request

from app import Probe


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.server = Probe(("127.0.0.1", 0), "immutable-revision", "US")
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def get(self, path, request_id=""):
        request = urllib.request.Request(self.base + path, headers={"X-Acceptance-Request": request_id})
        with urllib.request.urlopen(request, timeout=3) as response:
            self.assertEqual(response.headers.get_all("X-Heyo-Revision"), ["immutable-revision"])
            return json.load(response)

    def test_held_request_records_admission_before_completion(self):
        with concurrent.futures.ThreadPoolExecutor() as pool:
            held = pool.submit(self.get, "/?hold_ms=400", "held-1")
            deadline = time.monotonic() + 2
            while True:
                during = self.get("/events")
                if during["active"] == 1:
                    break
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.01)
            self.assertEqual(during["events"][0]["event"], "admitted")
            self.assertFalse(held.done())
            fast = self.get("/", "fast-2")
            self.assertEqual(fast["sequence"], 2)
            result = held.result()
        self.assertEqual(result["sequence"], 1)
        self.assertEqual(result["revision"], "immutable-revision")
        self.assertEqual(result["region"], "US")
        self.assertEqual(result["instance"], fast["instance"])
        self.assertEqual(self.get("/events")["active"], 0)

    def test_invalid_delay_never_admitted_and_unhealthy_is_real_503(self):
        self.assertEqual(self.get("/health")["revision"], "immutable-revision")
        for value in ["-1", "30001", "NaN", "0&hold_ms=1"]:
            with self.assertRaises(urllib.error.HTTPError) as error:
                self.get("/?hold_ms=" + value)
            self.assertEqual(error.exception.code, 400)
            error.exception.close()
        self.assertEqual(self.get("/events")["sequence"], 0)
        self.server.unhealthy = True
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.get("/health")
        self.assertEqual(error.exception.code, 503)
        error.exception.close()


if __name__ == "__main__":
    unittest.main()
