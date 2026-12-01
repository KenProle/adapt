#
#  Automated Dynamic Application Penetration Testing (ADAPT)
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#

# Run from the repo root: python3 -m unittest discover tests

import itertools
import os
import sys
import types
import unittest

here = os.path.dirname(os.path.abspath(__file__))
for d in ("src", "bin", "lib", "var"):
	sys.path.insert(0, os.path.join(here, "..", d))

try:
	import zap_interface
except BaseException:   # needs ADAPT's venv (zapv2)
	zap_interface = None


class FakeBar:
	def __init__(self, maxval=100, **kwargs):
		self.values = []
	def start(self):
		pass
	def update(self, value):
		self.values.append(round(value))
	def finish(self):
		pass


@unittest.skipIf(zap_interface is None, "zap_interface not importable")
class PscanProgressTest(unittest.TestCase):
	def run_pscan(self, counts, zap_general=None, step=1):
		"""Run pscan over `counts` (a list, or an iterator of values or exceptions).
		A fake clock moves on `step` seconds per sleep. Returns the bar values."""
		self.messages = []
		self.reads = 0
		counts = iter(counts)
		outer = self
		class Pscan:
			@property
			def records_to_scan(self):
				outer.reads += 1
				value = next(counts)
				if isinstance(value, BaseException):
					raise value
				return value if isinstance(value, str) else str(value)
		bars = []
		def make_bar(**kwargs):
			bars.append(FakeBar(**kwargs))
			return bars[-1]
		clock = [0.0]
		def sleep(seconds):
			clock[0] += step
		zap = zap_interface.AdaptZap.__new__(zap_interface.AdaptZap)
		zap.printer = types.SimpleNamespace(aprint=lambda *a, **k: self.messages.append(a))
		zap.args = {"adapt_general": {"verbose": True}}
		if zap_general is not None:
			zap.args["zap_general"] = zap_general
		zap.already_opened = zap.already_connected = True
		zap.close_on_finish = False   # so __del__ -> close() has nothing to stop
		zap.p = None
		zap.zap = types.SimpleNamespace(pscan=Pscan())
		saved = (zap_interface.ProgressBar, zap_interface.time.sleep, zap_interface.time.monotonic)
		zap_interface.ProgressBar, zap_interface.time.sleep, zap_interface.time.monotonic = make_bar, sleep, lambda: clock[0]
		try:
			zap.pscan()
		finally:
			zap_interface.ProgressBar, zap_interface.time.sleep, zap_interface.time.monotonic = saved
		return bars[0].values

	def warnings(self):
		return [m[0] for m in self.messages if len(m) > 1 and m[1] == 1]

	def test_progress_rises(self):
		self.assertEqual(self.run_pscan([10, 10, 6, 2, 0]), [0, 0, 40, 80])

	def test_records_arriving_never_move_the_bar_back(self):
		values = self.run_pscan([10, 4, 9, 3, 0])
		self.assertEqual(values, sorted(values))

	def test_nothing_to_scan(self):
		# a first read of 0 used to be the total, and a later count divided by it (#73)
		self.assertEqual(self.run_pscan([0, 5, 0]), [])

	def test_normal_completion_logs_no_warning(self):
		self.run_pscan([10, 5, 0])
		self.assertEqual(self.warnings(), [])

	def test_stalled_count_trips_stall_limit(self):
		# stuck at 5 for 1s per pass; a 1 minute stall limit stops it after 60 passes
		self.run_pscan(itertools.repeat(5), {"pscan_stall_minutes": 1, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 61)
		self.assertEqual(len(self.warnings()), 1)
		self.assertIn("no progress", self.warnings()[0])
		self.assertIn("5 records left", self.warnings()[0])

	def test_default_stall_limit_is_ten_minutes(self):
		self.run_pscan(itertools.repeat(5))
		self.assertEqual(self.reads, 601)

	def test_rising_count_does_not_reset_the_stall_clock(self):
		# the lowest count (5) is never beaten, so the stall limit still trips
		self.run_pscan(itertools.chain([5], itertools.count(6)), {"pscan_stall_minutes": 1, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 61)

	def test_stall_limit_zero_means_off(self):
		counts = itertools.chain(itertools.repeat(5, 5000), [0])
		self.run_pscan(counts, {"pscan_stall_minutes": 0, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 5001)
		self.assertEqual(self.warnings(), [])

	def test_dropping_count_trips_overall_cap(self):
		# always going down, never reaching 0, so only the 2 minute cap can stop it
		self.run_pscan(iter(range(100000, 0, -1)), {"pscan_stall_minutes": 10, "pscan_max_minutes": 2})
		self.assertEqual(self.reads, 121)
		self.assertEqual(len(self.warnings()), 1)
		self.assertIn("overall limit", self.warnings()[0])

	def test_max_minutes_zero_disables_the_cap(self):
		# 100 minutes of steady progress finishes without tripping anything
		self.run_pscan(itertools.chain(range(6000, 0, -1), [0]), {"pscan_stall_minutes": 10, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 6001)
		self.assertEqual(self.warnings(), [])

	def test_failed_read_stops_the_loop(self):
		self.run_pscan([10, 8, ConnectionError("secret target detail")])
		self.assertEqual(self.reads, 3)
		self.assertEqual(len(self.warnings()), 1)
		self.assertIn("could not be read", self.warnings()[0])
		self.assertIn("ConnectionError", self.warnings()[0])
		self.assertNotIn("secret", self.warnings()[0])

	def test_non_numeric_read_stops_the_loop(self):
		self.run_pscan([10, "None"])
		self.assertEqual(self.reads, 2)
		self.assertEqual(len(self.warnings()), 1)
		self.assertIn("could not be read", self.warnings()[0])

	def test_keyboard_interrupt_is_not_swallowed(self):
		with self.assertRaises(KeyboardInterrupt):
			self.run_pscan([10, KeyboardInterrupt()])


if __name__ == "__main__":
	unittest.main()
