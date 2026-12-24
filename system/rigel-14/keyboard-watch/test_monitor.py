import io
import runpy
import unittest
from contextlib import redirect_stdout
from pathlib import Path

Monitor = runpy.run_path(str(Path(__file__).with_name("keyboard-watch.py")))["Monitor"]


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.monitor = Monitor()
        self.logs = self.enterContext(redirect_stdout(io.StringIO()))

    def test_release_and_unrelated_key(self):
        self.monitor.event(44, 1, 0, 0)
        self.monitor.event(44, 0, 100000, 0.1)
        self.monitor.event(30, 1, 0, 0)
        self.monitor.check(10)
        self.assertEqual(self.logs.getvalue(), "")

    def test_hold_once(self):
        self.monitor.event(28, 1, 0, 0)
        self.monitor.event(28, 2, 250000, 0.25)
        self.monitor.check(4)
        self.assertEqual(self.logs.getvalue(), "")
        self.monitor.check(5)
        self.monitor.check(70)
        self.assertEqual(self.logs.getvalue(), "key=ENTER suspect=held-5s\n")

    def test_burst(self):
        for i in range(8):
            self.monitor.event(44, 1, i * 60000, i * 0.06)
            self.monitor.event(44, 0, i * 60000 + 10000, i * 0.06 + 0.01)
        self.assertEqual(self.logs.getvalue(), "key=Z suspect=4-presses-in-250ms\n")
