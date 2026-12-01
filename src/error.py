#
#  Automated Dynamic Application Penetration Testing (ADAPT)
#
#  Copyright (C) 2018 Applied Visions - http://securedecisions.com
#
#  Written by Siege Technologies - http://www.siegetechnologies.com/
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

'''
----------------------------------
ADAPT ERROR GENERATING TEST CASES
----------------------------------
This python module is attempt to address the OTG-ERR-002 requirements defined in the OWASP Testing Guide.
Below are the general points in this penetration testing:
        1) Use Zap scans messages and URLs
        2) Run a suite of test cases on these urls with invalid input to try to cause an exception and/or stack trace
        returned back to the client.

The goal of this penetration testing is create an exception on the backend services so we can try to do stack analysis to
determine specific details about the application.
'''
import bisect
import re
import sys
from httpparser.httprequest import HTTPRequest
from progress import ProgressBar

# Text that shows the server leaked an exception, a stack trace or a database
# error, rather than an ordinary error page. A bare "error" or "exception" is
# not enough: most 404 pages contain one of those words.
#
# The response comes from the target, which may be hostile. Every pattern
# starts with literal text and bounds each repeat, so a search stays linear
# in the body's length and a crafted page can't stall the scan (each one
# with an unbounded repeat took seconds on a 100 KB line).
ERROR_SIGNATURES = [
	# Java: a stack frame (Tomcat prints them without "at "), an exception name
	r"\([\w$]{1,256}\.java:\d{1,7}\)",
	r"\bjava\.[\w.$]{1,150}?(?:Exception|Error)\b",
	r"Exception in thread \"",
	# JDBC drivers outside java.*
	r"\b(?:org\.postgresql|com\.mysql|org\.mariadb|com\.microsoft\.sqlserver|oracle\.jdbc|org\.h2|org\.hsqldb|org\.sqlite)\.[\w.$]{1,150}?(?:Exception|Error)\b",
	# Python, including Werkzeug's debugger: "Traceback <em>(most recent call last)</em>",
	# and each frame, so a new error on a page that already shows a traceback
	# is told apart by where it happened
	r"Traceback\s{0,5}(?:<\w{1,10}>\s{0,5})?\(most recent call last\)",
	r"File (?:\"|&quot;)[^\"&<\r\n]{1,256}(?:\"|&quot;), line \d{1,7}",
	# .NET. File-and-line patterns below include the file name, so two errors
	# in different files aren't taken for the same one. They start at the
	# start of a name only, so each position is tried once
	r"\bSystem\.[\w.]{1,150}?Exception\b",
	r"Server Error in '[^'\r\n]{0,256}' Application",
	r"(?<![\w.$-])[\w.$-]{1,100}\.(?:cs|vb):line \d{1,7}",
	# PHP (errors with a level, file and line are found by find_php_errors)
	r"Stack trace:\s{0,20}(?:<br\s{0,5}/?>\s{0,20})?#0 ",
	# Ruby (3.4+ quotes the method with ' instead of `), Node.js
	r"(?<![\w.$-])[\w.$-]{1,100}\.rb:\d{1,7}:in [`']",
	r"(?<![\w.$-])[\w.$-]{1,100}\.js:\d{1,7}:\d{1,7}\b",
	# Databases
	r"You have an error in your SQL syntax",
	r"\bORA-\d{5}\b",
	r"Unclosed quotation mark after the character string",
	r"Incorrect syntax near",
	r"syntax error at or near",
	r"unterminated quoted string at or near",
	r"\bSQLSTATE\[",
	r"\bSQLITE_ERROR\b",
	r"Microsoft OLE DB Provider",
	r"\bPG::\w{1,100}?Error\b",
	r"\bSQLite3?::\w{0,100}?Exception\b",
]
_ERROR_RE = re.compile("|".join("(?:{})".format(p) for p in ERROR_SIGNATURES), re.IGNORECASE | re.DOTALL)

# Only the start of a very large body is searched
MAX_SEARCH = 1000000

# After this many failed requests in a row on one page, the rest of that page
# is skipped: one endpoint that always times out mustn't stall the scan...
MAX_FAILURES_IN_A_ROW = 20
# ...and after this many pages in a row on which every request failed, ZAP or
# the target has probably gone, so err_002 stops (unless a page's unmodified
# request still answers)...
MAX_FAILED_PAGES_IN_A_ROW = 3
# ...and if that happens this many times with no page answering in between, a
# cache or proxy is probably answering for a dead backend, so it stops anyway
MAX_RESENDS_IN_A_ROW = 3

# A PHP error: its level, then its message, then the file and line, as in
# "<b>Warning</b>: mysqli_query(): ... in <b>/var/www/x.php</b> on line <b>12</b>".
# The message can quote the input (the 2048-character attack, say), so it is
# found in two linear passes rather than one pattern with a long gap: every
# file-and-line, then the nearest level word before it, within PHP_WINDOW.
_PHP_LEVEL_RE = re.compile(r"\b(?:PHP\s{1,5})?(Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:", re.IGNORECASE)
# Starts at the start of a token only, so each position is tried once. Covers
# .php, .php5, .phtml and .inc files, eval()'d code, and the line number in
# <b> (PHP's HTML errors) or <i> (Xdebug's, as on WAMP and XAMPP)
_PHP_LOCATION_RE = re.compile(r"(?<![^\s<>'\"])[^\s<>'\"]{1,256}\.(?:php\d?|phtml|inc)(?:</[bi]>)?(?:\(\d{1,7}\) : eval\(\)'d code)? on line (?:<[bi]>)?\d{1,7}", re.IGNORECASE)
PHP_WINDOW = 4096

def find_php_errors(text):
	"""Return (start, text) for each PHP error in text, in order."""
	levels = [m.start() for m in _PHP_LEVEL_RE.finditer(text)]
	found = []
	floor = 0       # a level word pairs with the first file-and-line after it only
	for loc in _PHP_LOCATION_RE.finditer(text):
		i = bisect.bisect_left(levels, loc.start()) - 1
		if(i >= 0 and levels[i] >= floor and loc.start() - levels[i] <= PHP_WINDOW):
			found.append((levels[i], text[levels[i]:loc.end()]))
		floor = loc.end()
	return found

def find_error_signatures(text):
	"""Return the stack-trace and database-error texts in text, in order, without repeats.

	A database error quoted inside a PHP warning is found on its own as well,
	so a PHP error that is already on the page can't hide it."""
	text = (text or "")[:MAX_SEARCH]
	matches = [(m.start(), m.group(0)) for m in _ERROR_RE.finditer(text)] + find_php_errors(text)
	found = {}
	for _, signature in sorted(matches, key=lambda m: m[0]):
		found.setdefault(signature, None)
	return list(found)

def find_error_signature(text):
	"""Return the first stack-trace or database-error text in text, or None."""
	found = find_error_signatures(text)
	return found[0] if found else None

# The function a PHP error names, right after its level: "Warning: PDO::query(): ...".
# Taken only from there, since a name followed by "()" later in the message
# may be quoted input.
_PHP_KEY_RE = re.compile(r"(?:PHP\s{1,5})?(Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:\s{0,20}(?:([\w\\:]{1,100})\(\))?", re.IGNORECASE)

def signature_key(signature):
	"""What a signature is compared by, between the unmodified page and an
	attack's response.

	A PHP error's message can quote the input, so an error that is on every
	page would look new on each attack: it is compared by its level, the
	function it names, the start of its message and its file and line
	instead. The start of the message is PHP's own wording, up to the first
	quote, colon, bracket, "$" or tag, where a value would begin ("Undefined
	variable", "A non-numeric value encountered"), without digits. No other
	pattern can match echoed input (they match fixed text, names and
	numbers), so those are compared as they are."""
	level = _PHP_KEY_RE.match(signature)
	if(level):
		location = _PHP_LOCATION_RE.search(signature, max(0, len(signature) - 400))
		if(location):
			message = signature[level.end():location.start()].lstrip(" :")
			wording = _PHP_VALUE_START_RE.split(message, maxsplit=1)[0]
			wording = " ".join(re.sub(r"\d", "", wording[:200]).split()).lower()
			if(wording.endswith(" in") or wording == "in"):
				wording = wording[:-2].rstrip()
			return "php:{}:{}:{}:{}".format(level.group(1).lower(), level.group(2) or "", wording[:80], location.group(0))
	return signature

_PHP_VALUE_START_RE = re.compile(r"['\"(:$<]")

def status_code(response_header):
	"""Return the status code from a response's status line, or None."""
	m = re.match(r"\s*HTTP/\S+\s+(\d{3})\b", response_header or "")
	return int(m.group(1)) if m else None

class error_suite():
	#
	# Constructor
	#
	def __init__(self, args, zapper):
		self.zapper = zapper
		self.args = args
		# Failed requests are counted and skipped, so that one failure
		# doesn't throw away everything found so far
		self.failures = 0
		self.unreadable = 0     # spider messages that couldn't be parsed
		self.unbuilt = 0        # attack requests that couldn't be written, so weren't sent
		self.first_failure = None
		# ...but a page that fails MAX_FAILURES_IN_A_ROW times in a row is
		# cut short, and after MAX_FAILED_PAGES_IN_A_ROW pages on which every
		# request failed, ZAP or the target has probably gone and every
		# remaining request would fail too, perhaps each after a timeout:
		# stop rather than stall the scan
		self.in_a_row = 0           # failed requests in a row on this page
		self.pages_cut_short = 0
		self.failed_pages_in_a_row = 0
		self.stopped = False
		# The unmodified request of the last page that answered. Pages next
		# to each other often share a backend, so failed pages in a row may
		# be one dead section of the site: before stopping, this is sent
		# again, and if it still answers, testing goes on
		self.last_answered = None
		# The unmodified request of the last page attacked, re-sent instead
		# when no page has answered yet
		self.last_tried = None
		self.went_on = 0
		self.resends_in_a_row = 0   # re-sends that answered with no page answering since
		self.analysis_failures = 0  # errors in err_002's own checks or report

	def __still_answering(self, request):
		# A proxy's 502 or 503 isn't the application answering
		try:
			resp = self.zapper.send_request(request)
			status = status_code(resp.get('responseHeader'))
			return status is not None and status < 500
		except Exception:
			return False

	def __should_stop(self):
		# Checked before the next page, so "stopped" means something was
		# actually skipped
		if(self.failed_pages_in_a_row >= MAX_FAILED_PAGES_IN_A_ROW):
			probe = self.last_answered or self.last_tried
			if(self.resends_in_a_row < MAX_RESENDS_IN_A_ROW and probe is not None and self.__still_answering(probe)):
				self.went_on += 1
				self.resends_in_a_row += 1
				self.failed_pages_in_a_row = 0
			else:
				self.stopped = True
		return self.stopped

	def __failed(self, what, reason, kind="request"):
		# Only the method, the path without its query or ;params, and a
		# reason: an exception's own text can quote the whole request,
		# session cookies included, a URL can carry a session token, and
		# this goes to stderr and into the report.
		# A spider message that can't be parsed ("unreadable") or an attack
		# that can't be written ("unbuilt") sent no request, so it says
		# nothing about ZAP or the target and doesn't count toward a stop
		if(kind == "request"):
			self.failures += 1
			self.in_a_row += 1
		elif(kind == "unbuilt"):
			self.unbuilt += 1
		elif(kind == "analysis"):
			self.analysis_failures += 1
		else:
			self.unreadable += 1
		if(self.first_failure is None):
			if(len(what) > 200):
				what = what[:200]+"..."
			self.first_failure = "{}: {}".format(what, reason)

	@staticmethod
	def __describe(req, param):
		path = re.split(r"[?;#]", req.path, maxsplit=1)[0]
		# ASP.NET cookieless sessions put session IDs and auth tickets in a
		# path segment: /(S(id))/ or /(A(anon)S(id)F(ticket))/, of any length
		path = "/".join("(...)" if s.startswith("(") and s.endswith(")") else s for s in path.split("/"))
		return "{} {} (parameter {})".format(req.verb, path, param)

	#
	# Method to iterate over the Zap msgs to try to product exceptions via invalid input and SQL injections
	#
	def attack_url_via_get1_v2( self, ref_zapmsg ):
		from owasp_suite import create_report
		report_list = []
		ref_request = HTTPRequest.read( ref_zapmsg['requestHeader'] + ref_zapmsg['requestBody'] )
		# Errors that are already on the unmodified page (a PHP notice, say)
		# weren't caused by these attacks; report only the new ones
		ref_keys = {signature_key(s) for s in find_error_signatures( str(ref_zapmsg.get('responseBody', "")) )}
		get1_attacks = [ "A"*2048, "" ]
		sqlInjectList = self.build_sql_injections()
		get1_attacks += sqlInjectList
		req_copy = ref_request.copy()
		self.in_a_row = 0
		sent = answered = 0
		cut_short = False
		for k,ref_val in req_copy.path_params.items():
			for atk in get1_attacks :
				if( self.in_a_row >= MAX_FAILURES_IN_A_ROW ):
					cut_short = True
					break
				where = self.__describe(req_copy, k)
				# One failed attack mustn't lose the findings so far
				try:
					req_copy.path_params[k] = atk
					req1 = req_copy.write()
				except Exception as e:
					self.__failed(where, type(e).__name__, kind="unbuilt")
					continue
				sent += 1
				try:
					resp = self.zapper.send_request( req1 )
					# Only checks that it is an HTTP response: the status
					# doesn't matter, since PHP and others often print
					# errors on a 200 page
					if( status_code(resp.get('responseHeader')) is None ):
						self.__failed(where, "the response has no HTTP status line")
						continue
				except Exception as e:
					self.__failed(where, type(e).__name__)
					continue
				self.in_a_row = 0
				answered += 1
				# A failure in err_002's own checks says nothing about ZAP or
				# the target: it is counted apart and keeps the page's reports
				try:
					responseBody = str(resp.get('responseBody', ""))
					new = [s for s in find_error_signatures( responseBody ) if signature_key(s) not in ref_keys]
					if( new ):
						report = create_report("err_002", "Found exception in HTTP response", "medium", req1 , 1.0, ["Matched: "+new[0], responseBody], owasp_association="6")
						report_list.append( report )
				except Exception as e:
					self.__failed(where, type(e).__name__, kind="analysis")
			# Attack one parameter at a time: put this one back before the next
			req_copy.path_params[k] = ref_val
			if( cut_short ):
				break
		if( cut_short ):
			self.pages_cut_short += 1
		# A page counts toward the stop only if requests were sent and none answered
		unmodified = ref_zapmsg['requestHeader'] + ref_zapmsg['requestBody']
		if( sent and not answered ):
			self.failed_pages_in_a_row += 1
			self.last_tried = unmodified
		elif( answered ):
			self.failed_pages_in_a_row = 0
			self.resends_in_a_row = 0
			self.last_answered = unmodified
		return report_list


	#
	# Build basic SQL innjection list
	#
	def build_sql_injections(self):
		l = [ "' OR '1'='1' --", "\' OR\'1\'=\'1\' --", "' OR '1'='1' ({", "' OR '1'='1' /*", "' AND 1=2'", "1 or x=1", "\' OR x=1", "\' union select 1" ]
		return l

	def run(self):
		report_list = []
		# one call: each one costs a ZAP API request per spidered URL
		messages = self.zapper.spider_messages()
		if messages:
			bar = ProgressBar(maxval=len(messages))
			if(self.args["adapt_general"]["verbose"]):bar.start()
			for i in range(len(messages)):
				if(self.__should_stop()):
					break
				if(self.args["adapt_general"]["verbose"]):bar.update(i)
				try:
					reports = self.attack_url_via_get1_v2( messages[i] )
				except Exception as e:
					# HTTPRequest.read and the message's fields; the attacks
					# catch their own failures
					self.__failed("spider message {}".format(i), type(e).__name__, kind="unreadable")
					continue
				if (reports):
					report_list += reports
			if(self.args["adapt_general"]["verbose"]):bar.finish()

		if(self.failures or self.unreadable or self.unbuilt or self.analysis_failures):
			# Recorded as an error entry, so skipped requests can't look
			# like a clean result
			from owasp_suite import create_report
			parts = []
			if(self.stopped):
				parts.append("stopped after {} pages in a row on which every request failed and {}, so the remaining pages weren't tested".format(MAX_FAILED_PAGES_IN_A_ROW,
					"a page re-sent unmodified had kept answering {} times with no attack answered".format(MAX_RESENDS_IN_A_ROW) if self.resends_in_a_row >= MAX_RESENDS_IN_A_ROW
					else "a page re-sent unmodified didn't answer with a status below 500"))
			if(self.went_on):
				parts.append("{} time(s) {} pages in a row failed but the target still answered, so testing went on".format(self.went_on, MAX_FAILED_PAGES_IN_A_ROW))
			if(self.pages_cut_short):
				parts.append("{} page(s) cut short after {} failed requests in a row".format(self.pages_cut_short, MAX_FAILURES_IN_A_ROW))
			if(self.failures):
				parts.append("{} request(s) failed and were skipped".format(self.failures))
			if(self.unbuilt):
				parts.append("{} attack request(s) couldn't be written and weren't sent".format(self.unbuilt))
			if(self.unreadable):
				parts.append("{} spider message(s) couldn't be read and were skipped".format(self.unreadable))
			if(self.analysis_failures):
				parts.append("{} response(s) couldn't be checked".format(self.analysis_failures))
			msg = "err_002: {}; the first: {}".format("; ".join(parts), self.first_failure)
			print("ADAPT: "+msg, file=sys.stderr)
			report_list.append(create_report("err_002", "ERROR: "+msg, error=True))
		return report_list

