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

import os
import sys
import types
import unittest
import urllib.parse

here = os.path.dirname(os.path.abspath(__file__))
for d in ("src", "bin", "lib", "var"):
	sys.path.insert(0, os.path.join(here, "..", d))

import error

TOMCAT_500 = """<html><head><title>HTTP Status 500 - Internal Server Error</title></head><body>
<p><b>Type</b> Exception Report</p><pre>org.springframework.web.util.NestedServletException: Request processing failed; nested exception is java.lang.IndexOutOfBoundsException: Index 0 out of bounds for length 0
	org.springframework.web.servlet.FrameworkServlet.processRequest(FrameworkServlet.java:982)
</pre></body></html>"""

PLAIN_404 = "<html><head><title>404 Error</title></head><body>Error: page not found. An exception occurred.</body></html>"


def fake_create_report(name, basic_description="", severity="none", request="", confidence=1.0, misc=[], path="", cwe=None, related_cwes=[], preventions=[], owasp_association=None, error=False):
	return {"name": name, "basic_description": basic_description, "request": request, "misc": misc, "error": error}


class FakeZap:
	"""Answers send_request with whatever respond(request line) returns."""
	def __init__(self, respond, messages=()):
		self.respond = respond
		self.messages = list(messages)
		self.sent = []
	def send_request(self, request):
		self.sent.append(request)
		return self.respond(request.split("\r\n")[0])
	def spider_messages(self):
		return self.messages


def message(url, body="ok"):
	return {"requestHeader": "GET {} HTTP/1.1\r\nHost: t\r\n\r\n".format(url), "requestBody": "",
		"responseHeader": "HTTP/1.1 200 OK\r\n", "responseBody": body}

def response(status, body):
	return {"responseHeader": "HTTP/1.1 {} X\r\nContent-Type: text/html\r\n".format(status), "responseBody": body}

def params(request_line):
	query = request_line.split()[1].partition("?")[2]
	return dict(urllib.parse.parse_qsl(query, keep_blank_values=True))

ARGS = {"adapt_general": {"verbose": False}}


class ErrorTestBase(unittest.TestCase):
	def setUp(self):
		# error.py imports create_report from owasp_suite, which needs ZAP's
		# client; a stand-in keeps these tests free of ADAPT's venv
		self.saved = sys.modules.get("owasp_suite")
		sys.modules["owasp_suite"] = types.SimpleNamespace(create_report=fake_create_report)
		self.stderr = sys.stderr
		sys.stderr = open(os.devnull, "w")
	def tearDown(self):
		sys.stderr.close()
		sys.stderr = self.stderr
		if self.saved is None:
			del sys.modules["owasp_suite"]
		else:
			sys.modules["owasp_suite"] = self.saved


class TestSignatures(unittest.TestCase):
	def test_stack_traces_and_database_errors_match(self):
		for text in [
			TOMCAT_500,
			"\tat com.example.Foo.bar(Foo.java:12)",
			'Traceback (most recent call last):\n  File "app.py", line 3',
			"System.NullReferenceException: Object reference not set",
			"<b>Warning</b>:  mysqli_query() in <b>/var/www/x.php</b> on line <b>12</b>",
			"PHP Fatal error:  Uncaught Error in /var/www/a.php on line 9",
			"You have an error in your SQL syntax; check the manual",
			"ORA-00933: SQL command not properly ended",
			"    at Object.<anonymous> (/app/server.js:10:5)",
			"    at /app/server.js:10:5",
			"Traceback <em>(most recent call last)</em>",
			"app/models/user.rb:12:in 'Integer#/'",
			"app/models/user.rb:12:in `divide'",
			'ERROR: syntax error at or near "\'"',
			"Incorrect syntax near 'x'.",
			"org.postgresql.util.PSQLException: ERROR: unterminated quoted string",
			"com.mysql.cj.jdbc.exceptions.CommunicationsException",
		]:
			self.assertIsNotNone(error.find_error_signature(text), text)

	def test_all_signatures_found_once_each(self):
		text = "java.lang.NullPointerException ... java.lang.NullPointerException ... ORA-00933"
		self.assertEqual(error.find_error_signatures(text), ["java.lang.NullPointerException", "ORA-00933"])

	def test_linear_time_on_hostile_bodies(self):
		# With unbounded patterns some of these took seconds at 100 KB and
		# grew quadratically. Rather than a fixed limit, which a slow or busy
		# machine could miss, check how the time grows: four times the text
		# should take about four times as long, where quadratic would be 16.
		# Kept small so that a quadratic pattern fails in seconds, not hangs
		import time
		def best_time(body):
			times = []
			for _ in range(2):
				start = time.perf_counter()
				error.find_error_signatures(body)
				times.append(time.perf_counter() - start)
			return min(times)
		for unit in ["A", "foo at bar ", " ", "at ", "java.", "System.", "Warning: ", ".js:1:", "Server Error in '",
				"Warning: a.php on line 1 ", "x.php on line 1 ", "a" * 300 + ".php on line 1"]:
			small = unit * (25000 // len(unit))
			if(unit == " "):
				small = "Stack trace:" + small
			large = small * 4
			t_small, t_large = best_time(small), best_time(large)
			self.assertLess(t_large, 8 * t_small + 0.05, "{!r}: {:.3f}s for 25 KB, {:.3f}s for 100 KB".format(unit, t_small, t_large))

	def test_php_keys_linear_on_many_warnings(self):
		# Security re-review 3: keying ~6,000 distinct PHP warnings with long
		# word runs took seconds per response. Same growth check as above.
		import time
		def body(n):
			return "".join("Warning: {}{}.php on line 1\n".format("w" * 140, i) for i in range(n))
		def best_time(text):
			times = []
			for _ in range(2):
				start = time.perf_counter()
				for s in error.find_error_signatures(text):
					error.signature_key(s)
				times.append(time.perf_counter() - start)
			return min(times)
		t_small, t_large = best_time(body(500)), best_time(body(2000))
		self.assertLess(t_large, 8 * t_small + 0.05, "{:.3f}s for 500 warnings, {:.3f}s for 2000".format(t_small, t_large))

	def test_long_php_message_is_found(self):
		# Code re-review 3, F3: a message quoting the 2048-character attack
		text = "<b>Warning</b>: bad id '{}' in <b>/var/www/x.php</b> on line <b>3</b>".format("A" * 2048)
		self.assertEqual(error.find_error_signatures(text), [text[3:-4]])

	def test_level_word_pairs_with_the_next_file_and_line_only(self):
		text = "Warning: a in /x/a.php on line 1 then b in /x/b.php on line 2"
		self.assertEqual(error.find_error_signatures(text), ["Warning: a in /x/a.php on line 1"])

	def test_php_error_too_far_from_its_level_is_not_paired(self):
		text = "Warning: " + "x " * error.PHP_WINDOW + " in /x/a.php on line 1"
		self.assertEqual(error.find_error_signatures(text), [])

	def test_database_error_inside_a_php_warning_is_found_on_its_own(self):
		# Code re-review 3, F1
		text = "<b>Warning</b>: PDO::query(): SQLSTATE[42000]: You have an error in your SQL syntax in <b>/var/www/x.php</b> on line <b>7</b>"
		found = error.find_error_signatures(text)
		self.assertIn("SQLSTATE[", found)
		self.assertIn("You have an error in your SQL syntax", found)

	def test_ordinary_error_pages_do_not_match(self):
		for text in [PLAIN_404, "", None, "Warning: your session will expire", "javascript error handler", "see line 4 of the form"]:
			self.assertIsNone(error.find_error_signature(text), text)

	def test_status_code(self):
		self.assertEqual(error.status_code("HTTP/1.1 500 Internal Server Error\r\n"), 500)
		self.assertEqual(error.status_code("HTTP/2 404\r\n"), 404)
		self.assertIsNone(error.status_code("garbage"))
		self.assertIsNone(error.status_code(""))
		self.assertIsNone(error.status_code(None))


class TestAttack(ErrorTestBase):
	def test_one_parameter_attacked_at_a_time(self):
		zap = FakeZap(lambda line: response(200, "ok"))
		error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?a=1&b=2"))
		attacks = 2 + len(error.error_suite(ARGS, zap).build_sql_injections())
		self.assertEqual(len(zap.sent), 2 * attacks)
		for i, req in enumerate(zap.sent):
			p = params(req.split("\r\n")[0])
			if i < attacks:
				self.assertEqual(p["b"], "2")    # b untouched while a is attacked
			else:
				self.assertEqual(p["a"], "1")    # a restored before b is attacked

	def test_reports_stack_trace_not_plain_error_page(self):
		def respond(line):
			p = params(line)
			if p.get("a") == "":
				return response(500, TOMCAT_500)
			return response(404, PLAIN_404)
		reports = error.error_suite(ARGS, FakeZap(respond)).attack_url_via_get1_v2(message("/p?a=1"))
		self.assertEqual(len(reports), 1)
		self.assertTrue(reports[0]["misc"][0].startswith("Matched: "))
		self.assertFalse(reports[0]["error"])

	def test_trace_on_200_page_is_reported(self):
		zap = FakeZap(lambda line: response(200, "You have an error in your SQL syntax"))
		reports = error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?a=1"))
		self.assertEqual(len(reports), len(zap.sent))

	def test_trace_already_on_the_page_is_not_reported(self):
		zap = FakeZap(lambda line: response(500, TOMCAT_500))
		reports = error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?a=1", TOMCAT_500))
		self.assertEqual(reports, [])

	def test_error_that_echoes_the_input_is_not_new(self):
		def page(value):
			return "<b>Warning</b>: bad id '{}' in <b>/var/www/x.php</b> on line <b>3</b>".format(value)
		zap = FakeZap(lambda line: response(200, page(params(line).get("a", ""))))
		reports = error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?a=123", page("123")))
		self.assertEqual(reports, [])

	def test_signature_key(self):
		key = error.signature_key
		# PHP: the quoted input doesn't matter...
		self.assertEqual(key("Warning</b>: f(): bad 'x' in <b>/a/x.php</b> on line <b>3"),
			key("Warning</b>: f(): other 'y' in <b>/a/x.php</b> on line <b>3"))
		# ...but the level and function do
		self.assertNotEqual(key("Notice</b>: Undefined index: q in <b>/a/x.php</b> on line <b>12"),
			key("Warning</b>: mysqli_query(): bad in <b>/a/x.php</b> on line <b>12"))
		self.assertNotEqual(key("Warning</b>: f(): x in <b>/a/x.php</b> on line <b>3"),
			key("Warning</b>: g(): x in <b>/a/x.php</b> on line <b>3"))
		# "PHP Fatal error" (CLI and logs) and "Fatal error" are the same error
		self.assertEqual(key("PHP Fatal error:  Uncaught Error in /a/x.php on line 9"),
			key("Fatal error: Uncaught Error in /a/x.php on line 9"))
		# the function is only taken from right after the level (F2): a name
		# followed by "()" later in the message may be quoted input
		self.assertEqual(key("Warning: bad id 'foo()' in /a/x.php on line 3"),
			key("Warning: bad id 'bar' in /a/x.php on line 3"))
		self.assertEqual(key("Warning: PDO::query(): x in /a/x.php on line 3"), "php:warning:PDO::query:/a/x.php on line 3")
		# anything else is compared as it is
		self.assertEqual(key("(FrameworkServlet.java:982)"), "(FrameworkServlet.java:982)")

	def test_sql_error_inside_a_php_warning_already_on_the_page_is_new(self):
		# Code re-review 3, F1: the page always shows a PDO warning; an attack
		# makes the same warning carry an SQL syntax error
		def page(extra):
			return "<b>Warning</b>: PDO::query(): {}in <b>/var/www/x.php</b> on line <b>7</b>".format(extra)
		def respond(line):
			if params(line).get("a") == "":
				return response(200, page("SQLSTATE[42000]: You have an error in your SQL syntax "))
			return response(200, page(""))
		reports = error.error_suite(ARGS, FakeZap(respond)).attack_url_via_get1_v2(message("/p?a=1", page("")))
		self.assertEqual(len(reports), 1)
		self.assertIn("SQL", reports[0]["misc"][0])

	def test_quoted_function_name_is_not_a_new_error(self):
		# Code re-review 3, F2: the reference value looks like a call
		def page(value):
			return "<b>Warning</b>: bad id '{}' in <b>/var/www/x.php</b> on line <b>3</b>".format(value)
		zap = FakeZap(lambda line: response(200, page(params(line).get("a", ""))))
		reports = error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?a=foo()", page("foo()")))
		self.assertEqual(reports, [])

	def test_trace_containing_the_parameter_value_is_not_new(self):
		# The parameter's value (982) happens to be in the trace on every page
		zap = FakeZap(lambda line: response(500, TOMCAT_500))
		reports = error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?id=982", TOMCAT_500))
		self.assertEqual(reports, [])

	def test_different_php_error_on_the_same_line_is_new(self):
		notice = "<b>Notice</b>: Undefined index: q in <b>/var/www/q.php</b> on line <b>12</b>"
		warning = "<b>Warning</b>: mysqli_query(): bad in <b>/var/www/q.php</b> on line <b>12</b>"
		zap = FakeZap(lambda line: response(200, notice + warning))
		reports = error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?a=1", notice))
		self.assertEqual(len(reports), len(zap.sent))

	def test_same_error_with_another_line_is_new(self):
		zap = FakeZap(lambda line: response(200, "<b>Warning</b>: x in <b>/var/www/x.php</b> on line <b>9</b>"))
		notice = "<b>Warning</b>: x in <b>/var/www/x.php</b> on line <b>3</b>"
		reports = error.error_suite(ARGS, zap).attack_url_via_get1_v2(message("/p?a=1", notice))
		self.assertEqual(len(reports), len(zap.sent))

	def test_new_error_on_a_page_with_a_notice_is_reported(self):
		notice = "<b>Deprecated</b>: old() in <b>/var/www/x.php</b> on line <b>3</b>"
		def respond(line):
			if params(line).get("a") == "":
				return response(200, notice+" You have an error in your SQL syntax")
			return response(200, notice)
		reports = error.error_suite(ARGS, FakeZap(respond)).attack_url_via_get1_v2(message("/p?a=1", notice))
		self.assertEqual(len(reports), 1)
		self.assertEqual(reports[0]["misc"][0], "Matched: You have an error in your SQL syntax")


class TestFailures(ErrorTestBase):
	def test_failed_requests_keep_other_results(self):
		def respond(line):
			p = params(line)
			if p.get("a") == "":
				raise Exception("ZAP sendRequest failed")
			if p.get("a", "").startswith("AAAA"):
				return {"responseHeader": "HTTP/1.1", "responseBody": ""}   # too short to hold a status
			return response(500, TOMCAT_500)
		zap = FakeZap(respond, [message("/p?a=1"), {"requestHeader": "nonsense"}, message("/q?a=1")])
		reports = error.error_suite(ARGS, zap).run()
		findings = [r for r in reports if not r["error"]]
		errors = [r for r in reports if r["error"]]
		per_page = len(error.error_suite(ARGS, zap).build_sql_injections())
		self.assertEqual(len(findings), 2 * per_page)
		self.assertEqual(len(errors), 1)
		# 2 failed requests per page, plus the message that couldn't be read
		self.assertIn("4 request(s) failed", errors[0]["basic_description"])
		self.assertIn("1 spider message(s) couldn't be read", errors[0]["basic_description"])

	def test_failure_text_is_short_and_has_no_exception_text(self):
		def respond(line):
			raise Exception("ZAP said: GET /p HTTP/1.1\r\nCookie: JSESSIONID=secret")
		reports = error.error_suite(ARGS, FakeZap(respond, [message("/p?a=1")])).run()
		self.assertEqual(len(reports), 1)
		text = reports[0]["basic_description"]
		self.assertNotIn("secret", text)
		self.assertLess(len(text), 400)    # the "A"*2048 request line is cut short

	def test_failure_text_has_no_query_or_path_params(self):
		def respond(line):
			raise Exception("down")
		reports = error.error_suite(ARGS, FakeZap(respond, [message("/p;jsessionid=SECRET1?sid=SECRET2&a=1")])).run()
		text = reports[-1]["basic_description"]
		self.assertNotIn("SECRET", text)
		self.assertIn("GET /p (parameter", text)

	def test_stops_after_failed_pages_in_a_row(self):
		def respond(line):
			raise Exception("ZAP is gone")
		# 3 parameters x 10 attacks per page: each page is cut short at 20
		zap = FakeZap(respond, [message("/p{}?a=1&b=2&c=3".format(i)) for i in range(10)])
		reports = error.error_suite(ARGS, zap).run()
		self.assertEqual(len(zap.sent), error.MAX_FAILED_PAGES_IN_A_ROW * error.MAX_FAILURES_IN_A_ROW)
		self.assertEqual(len(reports), 1)
		self.assertIn("stopped after 3 pages", reports[0]["basic_description"])
		self.assertIn("3 page(s) cut short", reports[0]["basic_description"])

	def test_one_failing_endpoint_does_not_stop_the_run(self):
		# #94 review, finding 2: an endpoint that always times out is cut
		# short; the pages after it are still tested
		def respond(line):
			if line.split()[1].startswith("/slow"):
				raise Exception("timeout")
			return response(200, "ok")
		zap = FakeZap(respond, [message("/slow?a=1&b=2&c=3")] + [message("/p{}?a=1".format(i)) for i in range(3)])
		suite = error.error_suite(ARGS, zap)
		reports = suite.run()
		self.assertEqual(len(zap.sent), error.MAX_FAILURES_IN_A_ROW + 3 * 10)
		self.assertFalse(suite.stopped)
		self.assertIn("1 page(s) cut short", reports[-1]["basic_description"])
		self.assertNotIn("stopped", reports[-1]["basic_description"])

	def test_failed_pages_must_be_in_a_row(self):
		def respond(line):
			if line.split()[1].startswith("/down"):
				raise Exception("down")
			return response(200, "ok")
		pages = []
		for i in range(4):
			pages += [message("/down{}?a=1".format(i)), message("/down{}b?a=1".format(i)), message("/up{}?a=1".format(i))]
		suite = error.error_suite(ARGS, FakeZap(respond, pages))
		suite.run()
		self.assertFalse(suite.stopped)

	def test_unreadable_messages_do_not_stop_it(self):
		zap = FakeZap(lambda line: response(500, TOMCAT_500), [{"requestHeader": "nonsense"}] * 25 + [message("/p?a=1")])
		reports = error.error_suite(ARGS, zap).run()
		self.assertEqual(len(zap.sent), 10)    # the last page is still attacked
		self.assertNotIn("stopped", reports[-1]["basic_description"])
		self.assertIn("25 spider message(s)", reports[-1]["basic_description"])

	def test_not_stopped_when_the_last_request_is_the_20th_failure(self):
		def respond(line):
			raise Exception("down")
		# 2 parameters x 10 attacks = exactly 20 requests, all failing
		zap = FakeZap(respond, [message("/p?a=1&b=2")])
		suite = error.error_suite(ARGS, zap)
		reports = suite.run()
		self.assertEqual(len(zap.sent), 20)
		self.assertFalse(suite.stopped)
		self.assertNotIn("stopped", reports[-1]["basic_description"])

	def test_a_success_resets_the_count(self):
		# every other request fails: never 20 in a row, so every page is tried
		def respond(line):
			p = params(line)
			if p.get("a", "x") == "" or p.get("a", "").startswith("'"):
				raise Exception("flaky")
			return response(200, "ok")
		zap = FakeZap(respond, [message("/p{}?a=1".format(i)) for i in range(10)])
		reports = error.error_suite(ARGS, zap).run()
		self.assertEqual(len(zap.sent), 10 * 10)
		self.assertNotIn("stopped", reports[-1]["basic_description"])

	def test_a_failure_while_writing_keeps_the_page_findings(self):
		zap = FakeZap(lambda line: response(500, TOMCAT_500))
		suite = error.error_suite(ARGS, zap)
		msg = message("/p?a=1&b=2")
		real_write = error.HTTPRequest.write
		def write(req):
			if req.path_params.get("b") == "":
				raise ValueError("cannot write")
			return real_write(req)
		error.HTTPRequest.write = write
		try:
			reports = suite.attack_url_via_get1_v2(msg)
		finally:
			error.HTTPRequest.write = real_write
		attacks = 2 + len(suite.build_sql_injections())
		self.assertEqual(len(reports), 2 * attacks - 1)
		# No request was sent, so it isn't a failed request (security re-review 3, low)
		self.assertEqual(suite.failures, 0)
		self.assertEqual(suite.unbuilt, 1)
		self.assertEqual(suite.in_a_row, 0)

	def test_no_error_entry_when_nothing_failed(self):
		zap = FakeZap(lambda line: response(200, "ok"), [message("/p?a=1")])
		self.assertEqual(error.error_suite(ARGS, zap).run(), [])


if __name__ == "__main__":
	unittest.main()
