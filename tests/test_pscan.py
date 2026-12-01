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

import contextlib
import io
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
		self.ended = None
	def start(self):
		pass
	def update(self, value):
		self.values.append(round(value))
	def finish(self):
		self.ended = "finish"
	def stop(self):
		self.ended = "stop"


@unittest.skipIf(zap_interface is None, "zap_interface not importable")
class PscanProgressTest(unittest.TestCase):
	def run_pscan(self, counts, zap_general=None, step=1, stderr=None):
		"""Run pscan over `counts` (a list, or an iterator of values or exceptions).
		A fake clock moves on `step` seconds per sleep. Returns the bar values;
		pscan's return value, the bar and stderr are kept on self."""
		self.messages = []
		self.reads = 0
		self.read_timeouts = set()
		counts = iter(counts)
		def read_records_to_scan(timeout):
			# stands in for the API read; int() fails on a non-number as the real one does
			self.reads += 1
			self.read_timeouts.add(timeout)
			value = next(counts)
			if isinstance(value, BaseException):
				raise value
			return int(value)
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
		zap._read_records_to_scan = read_records_to_scan
		saved = (zap_interface.ProgressBar, zap_interface.time.sleep, zap_interface.time.monotonic)
		zap_interface.ProgressBar, zap_interface.time.sleep, zap_interface.time.monotonic = make_bar, sleep, lambda: clock[0]
		stderr = stderr if stderr is not None else io.StringIO()
		try:
			with contextlib.redirect_stderr(stderr):
				self.result = zap.pscan()
		finally:
			zap_interface.ProgressBar, zap_interface.time.sleep, zap_interface.time.monotonic = saved
		self.stderr = stderr.getvalue() if not stderr.closed else ""
		self.bar = bars[0]
		# every read is bounded, never left to zapv2's untimed call (#104 review)
		self.assertEqual(self.read_timeouts, {zap_interface.AdaptZap.PSCAN_READ_TIMEOUT})
		return bars[0].values

	def warnings(self):
		"""The warnings pscan printed to stderr (shown even when verbose is off)."""
		return [l for l in self.stderr.splitlines() if l.startswith("ADAPT: WARNING:")]

	def assert_stopped_early(self, *phrases):
		self.assertIs(self.result, False)
		self.assertEqual(len(self.warnings()), 1)
		for phrase in phrases:
			self.assertIn(phrase, self.warnings()[0])
		# the bar is left where it got to, not drawn full, and "Pscan done" isn't
		# logged; the stderr warning is the only report, not repeated by aprint
		self.assertEqual(self.bar.ended, "stop")
		self.assertEqual([m[0] for m in self.messages], ["Pscan start", "This could take a while. Please be patient."])

	def assert_finished(self):
		self.assertIs(self.result, True)
		self.assertEqual(self.warnings(), [])
		self.assertEqual(self.bar.ended, "finish")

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
		self.assert_finished()
		self.assertIn("Pscan done", [m[0] for m in self.messages])

	def test_stalled_count_trips_stall_limit(self):
		# stuck at 5 for 1s per pass; a 1 minute stall limit stops it after 60 passes
		values = self.run_pscan(itertools.repeat(5), {"pscan_stall_minutes": 1, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 61)
		self.assert_stopped_early("hasn't gone down for 1 minute,", "5 records left")
		self.assertNotIn(100, values)

	def test_default_stall_limit_is_ten_minutes(self):
		self.run_pscan(itertools.repeat(5))
		self.assertEqual(self.reads, 601)
		self.assert_stopped_early("hasn't gone down")

	def test_rising_count_trips_stall_limit(self):
		# a count that only ever goes up is not progress
		self.run_pscan(itertools.chain([5], itertools.count(6)), {"pscan_stall_minutes": 1, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 61)
		self.assert_stopped_early("hasn't gone down")

	def test_draining_after_a_burst_is_progress(self):
		# 5, then a burst to 2000, then down by 1 a second for 33 minutes: the count
		# never gets back below 5 until the end, but it goes down on every pass (#104 review)
		counts = itertools.chain([5, 2000], range(1999, 0, -1), [0])
		self.run_pscan(counts, {"pscan_stall_minutes": 10, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 2002)
		self.assert_finished()

	def test_stall_limit_zero_means_off(self):
		counts = itertools.chain(itertools.repeat(5, 5000), [0])
		self.run_pscan(counts, {"pscan_stall_minutes": 0, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 5001)
		self.assert_finished()

	def test_dropping_count_trips_overall_cap(self):
		# always going down, never reaching 0, so only the 2 minute cap can stop it
		self.run_pscan(iter(range(100000, 0, -1)), {"pscan_stall_minutes": 10, "pscan_max_minutes": 2})
		self.assertEqual(self.reads, 121)
		self.assert_stopped_early("overall limit of 2 minutes", "99880 records left")

	def test_max_minutes_zero_disables_the_cap(self):
		# 100 minutes of steady progress finishes without tripping anything
		self.run_pscan(itertools.chain(range(6000, 0, -1), [0]), {"pscan_stall_minutes": 10, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 6001)
		self.assert_finished()

	def test_one_failed_read_is_retried(self):
		self.run_pscan([10, ConnectionError("x"), 8, TimeoutError("x"), ValueError("x"), 4, 0])
		self.assertEqual(self.reads, 7)
		self.assert_finished()

	def test_three_failed_reads_in_a_row_stop_the_loop(self):
		err = ConnectionError("secret target detail")
		self.run_pscan([10, 8, err, err, err])
		self.assertEqual(self.reads, 5)
		self.assert_stopped_early("could not be read 3 times in a row", "ConnectionError")
		self.assertNotIn("secret", self.stderr)
		self.assertNotIn("secret", str(self.messages))

	def test_http_errors_name_the_status_but_not_the_message(self):
		# a 403 usually means a wrong api_key; the status says so without the text (#104 review)
		err = zap_interface.urllib.error.HTTPError("http://zap/", 403, "secret target detail", {}, None)
		self.addCleanup(err.close)   # the stand-in read raises it without the real read's close
		self.run_pscan([10, err, err, err])
		self.assert_stopped_early("could not be read 3 times in a row", "(HTTPError 403)")
		self.assertNotIn("secret", self.stderr)

	def test_non_numeric_reads_stop_the_loop(self):
		self.run_pscan([10, "None", "None", "None"])
		self.assertEqual(self.reads, 4)
		self.assert_stopped_early("could not be read", "ValueError")

	def test_failed_reads_still_count_towards_the_stall_limit(self):
		# reads keep failing, but never 3 in a row: the stall limit still trips
		counts = itertools.cycle([5, ConnectionError("x"), ConnectionError("x")])
		self.run_pscan(counts, {"pscan_stall_minutes": 1, "pscan_max_minutes": 0})
		self.assertEqual(self.reads, 61)
		self.assert_stopped_early("hasn't gone down", "5 records left")

	def test_limit_with_no_count_read_yet_says_unknown(self):
		# a slow clock (60s a pass) trips the 1 minute cap on the second failed read
		self.run_pscan([ConnectionError("x"), ConnectionError("x")], {"pscan_stall_minutes": 0, "pscan_max_minutes": 1}, step=60)
		self.assertEqual(self.reads, 2)
		self.assert_stopped_early("overall limit", "an unknown number of records left")

	def test_keyboard_interrupt_is_not_swallowed(self):
		with self.assertRaises(KeyboardInterrupt):
			self.run_pscan([10, KeyboardInterrupt()])

	def test_reads_that_time_out_count_as_failed(self):
		# a ZAP that holds the connection open without answering (#104 review)
		self.run_pscan([10, TimeoutError(), TimeoutError(), TimeoutError()])
		self.assert_stopped_early("could not be read 3 times in a row", "TimeoutError")

	def test_closed_stderr_does_not_stop_the_scan(self):
		class Closed(io.StringIO):
			def write(self, text):
				raise BrokenPipeError()
		self.run_pscan(itertools.repeat(5), {"pscan_stall_minutes": 1, "pscan_max_minutes": 0}, stderr=Closed())
		self.assertIs(self.result, False)
		self.assertEqual(self.bar.ended, "stop")

	def test_minutes_wording(self):
		self.assertEqual(zap_interface.minutes(60), "1 minute")
		self.assertEqual(zap_interface.minutes(600), "10 minutes")


class FakeResponse(io.BytesIO):
	def __enter__(self):
		return self
	def __exit__(self, *a):
		self.close()


@unittest.skipIf(zap_interface is None, "zap_interface not importable")
class ReadRecordsToScanTest(unittest.TestCase):
	def read(self, body):
		calls = []
		class Opener:
			def open(self, req, timeout=None):
				calls.append((req, timeout))
				if isinstance(body, BaseException):
					raise body
				return FakeResponse(body)
		handlers = []
		def build_opener(*h):
			handlers.extend(h)
			return Opener()
		zap = zap_interface.AdaptZap.__new__(zap_interface.AdaptZap)
		zap.host, zap.port, zap.api_key = "http://127.0.0.1", "8090", "k3y"
		zap.close_on_finish = False   # so __del__ -> close() has nothing to stop
		zap.p = None
		saved = zap_interface.urllib.request.build_opener
		zap_interface.urllib.request.build_opener = build_opener
		try:
			return zap._read_records_to_scan(30), calls, handlers
		finally:
			zap_interface.urllib.request.build_opener = saved

	def test_reads_the_count_with_a_timeout_and_no_proxy(self):
		count, calls, handlers = self.read(b'{"recordsToScan":"12"}')
		self.assertEqual(count, 12)
		req, timeout = calls[0]
		self.assertEqual(timeout, 30)
		self.assertEqual(req.full_url, "http://127.0.0.1:8090/JSON/pscan/view/recordsToScan/")
		self.assertEqual(req.get_header("X-zap-api-key"), "k3y")
		self.assertEqual(len(handlers), 1)
		self.assertEqual(handlers[0].proxies, {})

	def test_an_error_status_is_closed_and_raised(self):
		fp = io.BytesIO(b"error page")
		err = zap_interface.urllib.error.HTTPError("http://zap/", 500, "x", {}, fp)
		with self.assertRaises(zap_interface.urllib.error.HTTPError):
			self.read(err)
		self.assertTrue(fp.closed)

	def test_unexpected_answers_raise(self):
		for body in (b'{"recordsToScan":"many"}', b'{"other":"1"}', b"not json", b'{"recordsToScan":"' + b"1" * 2000 + b'"}'):
			with self.subTest(body=body[:30]), self.assertRaises(Exception):
				self.read(body)


if __name__ == "__main__":
	unittest.main()
