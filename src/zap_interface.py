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

import os, sys, stat, contextlib, tempfile, time, datetime, logging, subprocess, json, html, urllib, urllib.error, urllib.parse, urllib.request, re, importlib, socket
#from httpparser.httprequest import HTTPRequest
from zapv2 import ZAPv2
from aprint import aprint
from progress import ProgressBar
import zap_listener

# A logout keyword as a word of its own in a URL path: logout, log-out,
# log_out, logoff, signout, sign-off, ... in any case, either after a
# non-letter (/logout, j_spring_security_logout, /LOGOUT.do) or as the
# capitalised part of a camelCase name (/doLogout, /signOut). Not inside
# other words (blogoffers, /log_output.jsp, /log-outage).
LOGOUT_WORD = ("(?:(?<![A-Za-z])(?i:(?:log|sign)[-_]?o(?:ut|ff))"
	"|(?<=[a-z])(?:L(?i:og)|S(?i:ign))[-_]?(?i:o(?:ut|ff)))(?![a-z])")


def minutes(seconds):
	"""A whole number of minutes for messages: "1 minute", "10 minutes"."""
	n = seconds // 60
	return str(n)+(" minute" if n == 1 else " minutes")


def logout_exclusions(context):
	"""Java regexes (ZAP matches context exclusions against the whole URL) for
	logout URLs under the context. Following a logout link ends the logged-in
	session, so everything spidered or tested after it only sees the login
	page (#67). re.escape's output is also a valid Java regex.
	1. A logout word in the path (not the host): /logout, /doLogout, ...
	2. A query parameter whose name or value is exactly a logout word:
	   ?action=logout (WordPress), ?do=logout, ?logout=1. Not ?log_offset=10
	   or ?next=/logout."""
	word = "(?i:(?:log|sign)[-_]?o(?:ut|ff))"
	return [
		re.escape(context) + "[^?#]*" + LOGOUT_WORD + ".*",
		re.escape(context) + "[^#]*[?&](?:[^=&#]*=)?" + word + "(?:[=&#].*)?",
	]


class AdaptZap():
	# Seconds to wait for ZAP's API to come up before giving up
	ZAP_STARTUP_TIMEOUT = 180

	def __init__(self, args):
		self.args = args
		self.printer = aprint(self.args["adapt_general"]["verbose"], "zap_interface")

		# ZAP is started with -host 127.0.0.1, so connect there whatever the config says
		self.host = "http://127.0.0.1"
		if(not self.is_loopback_host(self.args["zap_general"].get("host"))):
			print("ADAPT: WARNING: ignoring zap_general.host {!r}: ADAPT binds ZAP to 127.0.0.1 and connects there".format(self.args["zap_general"].get("host")), file=sys.stderr)
		self.port = self.args["zap_general"]["port"]
		self.api_key = self.args["zap_general"]["api_key"]
		if(self.api_key is None):
			self.api_key = self.gen_random_api_key()

		self.zap_path = self.args["zap_general"]["path"]
		self.zap_opts = self.args["zap_general"]["opts"]
		self.close_on_finish = self.args["zap_general"]["close_on_finish"]
		self.target = self.args["adapt_general"]["target_name"]
		self.context = self.args["adapt_general"]["context_name"]

		self.already_connected = False
		self.already_opened = False

		# this is the spearate zap process 
		self.p = None

		self.context_name = "ADAPT Context"
		self.session_counter = 0
		self.spiderid = None

		if(not self.open()):
			raise Exception("Could not open zap")
		if(not self.connect()):
			raise Exception("Unable to establish zap proxy")

		self.contextid = self.__setup_context(self.args["zap_general"]["excluded"], self.context_name)

		# Attempt to use login function as test of verified ability 
		try:
			#self.auth_module.service_auth(self.args["adapt_general"]["username"], self.args["adapt_general"]["password"])
			self.auth_module = importlib.import_module(self.args["adapt_general"]["auth_module"][:-3])
			self.create_new_session(self.args["adapt_general"]["username"], self.args["adapt_general"]["password"])
			self.auth_success = True
			self.printer.aprint("Authentication succeeded")
		except Exception as e:
			self.printer.aprint("Authentication failed: "+str(e), 1)
			self.auth_success = False

		self.printer.aprint("Finished setup")

	def get_results(self):
		return {
			"hosts":self.zap.core.hosts,
			"sites":self.zap.core.sites,
			"urls":self.zap.core.urls(),
			"alerts":self.zap.core.alerts()
		}

	def spider_messages(self):
		if(self.spiderid is None):
			return []   # the spider didn't run (spider_scan = off)
		in_scope_results = self.zap.spider.full_results(self.spiderid)[0]['urlsInScope']
		messages = []
		for res in in_scope_results:
			messages.append(self.zap.core.message(id=res["messageId"]))
		return messages

	def spider_urls(self):
		if(self.spiderid is None):
			return []
		return self.zap.spider.full_results(self.spiderid)[0]["urlsInScope"]

	def send_request(self, request):
		resp = self.zap.core.send_request(request)
		if( not isinstance(resp, list) or not isinstance(resp[0], dict)):
			# Only the request line: the rest may hold session cookies, and
			# this message can end up in the report's errors list
			raise Exception("ZAP sendRequest failed for request {!r}: expected a ZAP message, got: {}".format(request.split("\r\n")[0], resp))
		return resp[0]

	def create_new_session(self, username, password):
		new_sess = self.get_session(username, password)[0]
		return chain_zap_ops([
			lambda:self.zap.forcedUser.set_forced_user_mode_enabled(False),
			lambda:self.zap.httpsessions.set_active_session(self.target, new_sess)
		])

	def gen_random_api_key(self):
		from string import ascii_letters,digits
		from secrets import choice
		char_pool = ascii_letters + digits
		return ''.join(choice(char_pool) for i in range(32))

	def __sess_val(self):
		self.session_counter+=1
		return "session"+str(self.session_counter)

	def test_login(self, username, password, uid_name="test_logins"):
		return self.auth_module.service_auth(username, password)

	def get_session(self, username, password):
		for i in range(0,3):
			preexisting_sessions = self.zap.httpsessions.sessions(self.target)
			login_msg = self.test_login(username, password)
			if(login_msg == None):
				raise Exception("Error in authentication")
			if(login_msg["successful"] == True):
				new_sess = self.__sess_val()
				self.zap.httpsessions.create_empty_session(self.target, new_sess)
				for key,value in login_msg["cookies"].items():
					self.zap.httpsessions.add_session_token(self.target, key)
					self.zap.httpsessions.set_session_token_value(self.target, new_sess, key, value)
				new_sessions = self.zap.httpsessions.sessions(self.target)
				assert(len(preexisting_sessions) == len(new_sessions)-1)
				return (new_sess, new_sessions[-1]['session'])
			raise Exception("Cannot authenticate after 3 attempts, either login script is incorrect or ZAP has changed this user's password in the database.")

	def __del__(self):
		self.close()

	def __stop_zap(self, use_api):
		# Stop ZAP gently so it can finish writing its config: a SIGKILL while
		# it saves leaves zap/config.xml truncated, and every later run then
		# reports a config parse error. API shutdown first (if connected), then
		# SIGTERM, and SIGKILL only if it still hasn't exited.
		if(getattr(self, "_stopped", False)):
			return   # close() runs again from __del__
		self._stopped = True
		running = self.p is not None and self.p.poll() is None
		api_ok = False
		try:
			if(use_api and getattr(self, "zap", None) is not None):
				# Also when our launcher has already exited (it may have started ZAP
				# in the background): the API is then the only way to stop ZAP.
				api_ok = self.__api_shutdown()
			if(not running):
				return
			try:
				# ZAP saves its session and config while shutting down: give it
				# time after a successful API request before escalating
				self.p.wait(timeout=120 if api_ok else 0.1)
				return
			except subprocess.TimeoutExpired:
				pass
			if(api_ok):
				self.printer.aprint("ZAP did not exit within 120s of the shutdown request; sending SIGTERM", 1)
			self.p.terminate()
			self.p.wait(timeout=15)
		except subprocess.TimeoutExpired:
			self.printer.aprint("ZAP did not exit after SIGTERM; killing it", 1)
		finally:
			# Whatever happened above (including a Ctrl-C while waiting), don't
			# leave ZAP running
			if(self.p is not None and self.p.poll() is None):
				self.p.kill()
				self.p.wait()

	def __api_shutdown(self):
		# zapv2's own call has no timeout, so a wedged ZAP could hang ADAPT on
		# exit; call the API directly, with one
		url = "{}:{}/JSON/core/action/shutdown/".format(self.host, self.port)
		req = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.api_key})
		no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
		try:
			with no_proxy.open(req, timeout=10) as resp:
				resp.read()
			return True
		except Exception as e:
			self.printer.aprint("ZAP shutdown request failed: {}".format(e), 1)
			return False

	# Idle timeout for one read of the passive scan backlog (#104 review): urllib
	# restarts it whenever data arrives, so it stops a ZAP that doesn't answer,
	# not one that answers a byte at a time
	PSCAN_READ_TIMEOUT = 30

	def _read_records_to_scan(self, timeout):
		# zapv2's own call has no timeout, so a ZAP that holds the connection
		# open without answering would block pscan() past all its limits; call
		# the API directly, with one, as __api_shutdown does
		url = "{}:{}/JSON/pscan/view/recordsToScan/".format(self.host, self.port)
		req = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.api_key})
		no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
		try:
			resp = no_proxy.open(req, timeout=timeout)
		except urllib.error.HTTPError as e:
			# an error status raises before there is a response to close; close
			# it here, as __wait_for_api does
			e.close()
			raise
		with resp:
			# the answer is {"recordsToScan": "<n>"}; anything much longer isn't it
			return int(json.loads(resp.read(1000).decode("utf-8"))["recordsToScan"])

	def close_zap_process(self):
		# Used when startup fails: stop the ZAP we launched, whatever close_on_finish says
		self.__stop_zap(use_api=False)

	def close(self):
		self.already_connected = False
		self.already_opened = False
		if(self.close_on_finish):
			self.__stop_zap(use_api=True)

	def __setup_context(self, excluded_paths, context_name):
		contextid = self.zap.context.new_context(context_name)
		self.zap.context.include_in_context(context_name, self.context+".*")
		for e in excluded_paths:
			self.printer.aprint("Excluded path: {}".format(e))
			self.zap.context.exclude_from_context(context_name, "{}{}".format(self.context,e))
		for logout in logout_exclusions(self.context):
			self.printer.aprint("Excluded logout URLs: {}".format(logout))
			if(re.fullmatch(logout, self.target)):
				print("ADAPT: WARNING: the target URL {} looks like a logout URL, so ZAP won't spider or scan it".format(self.target), file=sys.stderr)
			self.zap.context.exclude_from_context(context_name, logout)
		return contextid

	def __warn_no_owner_check(self, why):
		print("ADAPT: WARNING: not checking that the process listening on {}:{} is the ZAP ADAPT started ({}); "
			"ZAP's API key goes to whatever listens there".format(self.host, self.port, why), file=sys.stderr)

	def __launcher_exited_error(self):
		return Exception("ZAP's launch command exited before ZAP was listening on 127.0.0.1:{} (ZAP exits like this when its port is "
			"already taken), so ADAPT stopped rather than send ZAP's API key unchecked. zap_general.path must run ZAP in the "
			"foreground, as zap.sh does.".format(self.port))

	def __listener_refusal(self, state):
		"""The error for a listener state that must stop ADAPT before it sends the
		key: UNREADABLE, NOT_OURS, or (NO_LISTENER/UNAVAILABLE after something
		accepted a connection) a listener the check can't see."""
		if(state == zap_listener.UNREADABLE):
			return Exception("ADAPT can't check who is listening on port {} because /proc/net/tcp or /proc/net/tcp6 can't be read, or has a line too long to be a real table row, "
				"so it won't send ZAP's API key.".format(self.port))
		if(state == zap_listener.NOT_OURS):
			# Say why if the launcher has exited since the loop's poll
			exit_code = self.p.poll()
			if(exit_code is None):
				return Exception("A process that ADAPT didn't start, or one it can't see as ZAP's, is listening on port {} (127.0.0.1). "
					"ADAPT won't send ZAP's API key to it; stop that process and run ADAPT again.".format(self.port))
			if(exit_code != 0):
				return Exception("ZAP exited during startup (exit code {}). Check that {} runs on its own and that Java 17+ is installed.".format(exit_code, self.zap_path))
			return self.__launcher_exited_error()
		return Exception("Something is listening on port {} (127.0.0.1), but ADAPT's ownership check can't see who "
			"(this system's /proc/net/tcp doesn't list it for ZAP), so it won't send ZAP's API key.".format(self.port))

	@staticmethod
	def is_loopback_host(host):
		"""Whether a configured zap_general.host is http://127.0.0.1 (a trailing
		slash and the case of the scheme don't matter; a port or anything that
		doesn't parse does)."""
		try:
			parts = urllib.parse.urlsplit(str(host))
			return parts.scheme.lower() == "http" and parts.hostname == "127.0.0.1" and parts.port is None
		except ValueError:
			return False

	def __port_accepts_connections(self):
		# A plain connect, no data and no key: does anything accept connections there?
		try:
			with socket.create_connection(("127.0.0.1", int(self.port)), timeout=1) as s:
				# In the ephemeral port range Linux lets a socket connect to itself with
				# nothing listening: that isn't a listener
				return s.getsockname() != s.getpeername()
		except OSError:
			return False

	def __wait_for_api(self, version_req, opener, start):
		next_report = 15
		launcher_exited = False
		check_owner = True
		while(True):
			exit_code = self.p.poll()
			# Before the key goes anywhere: is whatever listens on our port the ZAP we started?
			state = None
			if(check_owner):
				state = zap_listener.listener_state(self.port, self.p.pid)
				if(state == zap_listener.UNAVAILABLE):
					check_owner = False
					self.__warn_no_owner_check("this system is not Linux, so there is no /proc/net/tcp to check")
			if(exit_code is not None and not launcher_exited):
				if(exit_code != 0):
					raise Exception("ZAP exited during startup (exit code {}). Check that {} runs on its own and that Java 17+ is installed.".format(exit_code, self.zap_path))
				if(check_owner):
					raise self.__launcher_exited_error()
				# Only where the owner can't be checked (not Linux, e.g. macOS): a launcher that
				# starts ZAP in the background and exits 0, so keep polling the API
				launcher_exited = True
				msg = "the ZAP launch command exited (code 0); assuming it started ZAP in the background. ADAPT can't stop that ZAP process itself."
				print("ADAPT: "+msg, file=sys.stderr)
			may_send = True
			if(check_owner):
				if(state in (zap_listener.UNREADABLE, zap_listener.NOT_OURS)):
					raise self.__listener_refusal(state)
				elif(state == zap_listener.NO_LISTENER):
					may_send = False   # not listening yet: keep waiting, unless something is there that the check can't see
					if(self.__port_accepts_connections()):
						# ZAP may have bound the port since the check; look again
						recheck = zap_listener.listener_state(self.port, self.p.pid)
						if(recheck == zap_listener.OURS):
							may_send = True
						else:
							raise self.__listener_refusal(recheck)
			try:
				if(not may_send):
					raise ConnectionError("not listening yet")
				with opener.open(version_req, timeout=2) as resp:
					return json.loads(resp.read().decode("utf-8"))["version"]
			except urllib.error.HTTPError as e:
				if(e.code in (400, 401, 403)):
					# ZAP is up but refused the request (e.g. API key rejected):
					# waiting won't help, so stop with the real reason.
					raise Exception("ZAP is running on {}:{} but its API refused the request: HTTP {} {}".format(self.host, self.port, e.code, e.reason))
				# other statuses (e.g. 5xx while starting): keep waiting
				e.close()
			except (urllib.error.URLError, ConnectionError, TimeoutError, socket.timeout):
				pass   # not listening yet
			elapsed = time.monotonic() - start
			if(elapsed > self.ZAP_STARTUP_TIMEOUT):
				extra = " The launch command had exited with code 0." if launcher_exited else ""
				raise Exception("ZAP did not answer on {}:{} within {} seconds; giving up.{}".format(self.host, self.port, self.ZAP_STARTUP_TIMEOUT, extra))
			if(elapsed > next_report):
				self.printer.aprint("Still waiting for ZAP ({:.0f}s)...".format(elapsed))
				next_report += 15
			time.sleep(1)

	def __write_api_key_file(self, directory=None):
		# ZAP applies the key=value lines of a -configfile at startup. Passing the
		# API key this way keeps it off the command line, where any local user
		# could read it with ps. mkstemp creates the file readable by us only; it
		# goes in ZAP's private -dir when there is one, so even if ADAPT is killed
		# before removing it, it isn't left in a shared /tmp.
		# Java properties format: \uXXXX-escape (UTF-16 units) everything but ASCII
		# letters and digits, so backslashes, '#', '=' or spaces in a configured key survive
		escaped = ""
		for c in self.api_key:
			if(c.isascii() and c.isalnum()):
				escaped += c
			else:
				units = c.encode("utf-16-be")
				escaped += "".join("\\u{:02x}{:02x}".format(units[i], units[i+1]) for i in range(0, len(units), 2))
		# Create the file only once the content is ready, so a failure above leaves nothing behind
		fd, path = tempfile.mkstemp(prefix="adapt-zap-", suffix=".properties", dir=directory)
		try:
			with os.fdopen(fd, "w", encoding="ascii") as f:
				f.write("api.key="+escaped+"\n")
		except BaseException:
			os.remove(path)
			raise
		return path

	def __protect_zap_home(self):
		# ZAP saves the API key in <dir>/config.xml (and logs it in <dir>/zap.log),
		# and the scanned traffic (cookies, credentials) under <dir>/db, all readable
		# by every local user with the usual umask. Keep its -dir private to us, and
		# don't start ZAP if that isn't possible (e.g. on a /mnt/c drive in WSL, or
		# a directory owned by someone else, which could also hold a planted config).
		opts = list(self.zap_opts)
		if("-dir" not in opts or opts.index("-dir")+1 >= len(opts)):
			return None
		zap_home = opts[opts.index("-dir")+1]
		try:
			os.makedirs(zap_home, mode=0o700, exist_ok=True)
			os.chmod(zap_home, 0o700)
			st = os.stat(zap_home)
		except OSError as e:
			raise Exception("Could not make ZAP's directory {} private: {}".format(zap_home, e))
		if(not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0):
			raise Exception("ZAP's directory {} must be a directory owned by you with mode 0700 (it is uid {}, mode {:o}), "
				"or other local users could read ZAP's API key and session data. Run ADAPT from a Linux filesystem you own "
				"(not e.g. /mnt/c in WSL).".format(zap_home, st.st_uid, stat.S_IMODE(st.st_mode)))
		return zap_home

	# ZAP config keys that set the address of its main proxy (its API listens there
	# too). Matched exactly and case-sensitively (ZAP 2.17 matches the option names, -host and
	# -config, case-insensitively, but the keys case-sensitively).
	ZAP_ADDRESS_KEYS = ("network.localServers.mainProxy.address", "proxy.ip")

	def __without_host_option(self, opts):
		# ADAPT binds ZAP to 127.0.0.1 and connects there: a -host, or a -config that
		# sets the main proxy address, in the opts would move ZAP (and the API key)
		# elsewhere, so drop it, with its value. A -config with no value is dropped too,
		# or ADAPT's own -configfile would become its value. Only the option names and
		# the config key are printed, never other values.
		kept = []
		i = 0
		while(i < len(opts)):
			# The next token is the option's value only if it isn't another option
			has_value = i+1 < len(opts) and not str(opts[i+1]).startswith("-")
			name = str(opts[i]).lower()   # ZAP compares option names ignoring case
			if(name == "-host"):
				print("ADAPT: WARNING: ignoring -host in zap_general.opts: ADAPT binds ZAP to 127.0.0.1", file=sys.stderr)
				i += 2 if has_value else 1
				continue
			if(name == "-config" and not has_value):
				print("ADAPT: WARNING: ignoring -config with no value in zap_general.opts", file=sys.stderr)
				i += 1
				continue
			if(name == "-config"):
				key = str(opts[i+1]).partition("=")[0]
				if(key in self.ZAP_ADDRESS_KEYS):
					print("ADAPT: WARNING: ignoring -config {} in zap_general.opts: ADAPT binds ZAP to 127.0.0.1".format(key), file=sys.stderr)
					i += 2
					continue
			kept.append(opts[i])
			i += 1
		return kept

	def open(self):
		self.printer.aprint("open zap daemon "+str(self.zap_path))
		zap_home = self.__protect_zap_home()
		key_file = None
		try:
			key_file = self.__write_api_key_file(zap_home)
			# An argument list, not a shell command, so nothing in the path or
			# opts is interpreted by a shell
			opts = self.__without_host_option(list(self.zap_opts))
			zap_cmd = [self.zap_path] + opts + ["-configfile", key_file, "-host", "127.0.0.1", "-port", str(self.port)]
			try:
				self.p = subprocess.Popen(zap_cmd, stdout=subprocess.DEVNULL)
			except OSError as e:
				raise Exception("Could not start ZAP ({}). Check that zap_general.path in var/configuration.json points to an executable zap.sh.".format(e))
			self.printer.aprint("Waiting for zap startup... ")

			# Poll ZAP's API until it answers, instead of sleeping a fixed time:
			# stop early if the ZAP process exits, and give up after a timeout.
			# The key goes in a header, not the URL, so it isn't in any URL that gets logged or shown
			version_url = "{}:{}/JSON/core/view/version/".format(self.host, self.port)
			version_req = urllib.request.Request(version_url, headers={"X-ZAP-API-Key": self.api_key})
			no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))
			start = time.monotonic()
			version = self.__wait_for_api(version_req, no_proxy, start)
		except BaseException:
			# Any failure while starting (including Ctrl-C or an unexpected
			# reply) stops the ZAP we launched instead of leaving it running.
			self.close_zap_process()
			raise
		finally:
			# ZAP has read the key file by the time its API answers (or we have given up)
			if(key_file is not None):
				with contextlib.suppress(FileNotFoundError):
					os.remove(key_file)

		self.printer.aprint("ZAP {} ready after {:.0f}s".format(version, time.monotonic() - start))
		self.already_opened = True
		return True

	def connect(self):
		px = {"http":self.host+":"+self.port, "https":self.host+":"+self.port}
		self.printer.aprint("Connecting to zap... ")
		self.zap = ZAPv2(apikey=self.api_key, proxies=px)
		self.printer.aprint("Opening url")
		self.zap.urlopen(self.target, timeout=5)
		self.already_connected = True
		return True

	def check(self):
		assert(self.already_opened)
		assert(self.already_connected)

	def spider(self):
		self.printer.aprint("Spider start")
		self.check()
		self.printer.aprint(self.context_name)
		scanid = self.zap.spider.scan(self.target, contextname=self.context_name)

		if("not in the required context" in scanid):
			pass
		self.spiderid = scanid

		self.printer.aprint("scanid: "+str(scanid))

		bar = ProgressBar(maxval=100)

		if(self.args["adapt_general"]["verbose"]):bar.start()
		while(True):
			scan_progress = int(self.zap.spider.status(scanid))
			if(self.args["adapt_general"]["verbose"]):bar.update(scan_progress)
			if(scan_progress >= 100):
				break
			time.sleep(1)
		if(self.args["adapt_general"]["verbose"]):bar.finish()
		self.printer.aprint("Spider done")

	def pscan(self):
		self.printer.aprint("Pscan start")
		self.check()
		bar = ProgressBar(maxval=100)
		self.printer.aprint("This could take a while. Please be patient.")
		if(self.args["adapt_general"]["verbose"]):bar.start()
		# Show the share of records scanned so far: scanned / (scanned + left).
		# Records can keep arriving while ZAP scans, so count each drop in the
		# remaining number as scanned rather than fixing a total up front.
		# Read the count once per pass, so it can't change between the check
		# and the division (a later 0 would divide by zero).
		scanned = 0
		previous = None
		shown = 0   # new records can lower the share done; don't move the bar back
		# Don't wait forever on a wedged ZAP, or on records that arrive as fast as
		# they are scanned: stop when the count hasn't gone down for a while, after
		# an overall cap, or when it can't be read several times in a row. 0 turns
		# either time limit off.
		zap_opts = self.args["zap_general"] if "zap_general" in self.args else {}
		stall_limit = 60 * zap_opts.get("pscan_stall_minutes", 10)
		max_wait = 60 * zap_opts.get("pscan_max_minutes", 60)
		max_failed_reads = 3
		started = progressed_at = time.monotonic()
		failed_reads = 0
		stop_reason = None
		while(True):
			try:
				remaining = self._read_records_to_scan(self.PSCAN_READ_TIMEOUT)
				failed_reads = 0
			except Exception as e:
				# A busy ZAP can fail or time out on one read: retry, within the
				# limits below.
				# Only the type name, and ZAP's HTTP status (403 is usually a wrong
				# api_key): the text could carry data from the target.
				remaining = None
				failed_reads += 1
				if(failed_reads >= max_failed_reads):
					cause = type(e).__name__
					if(isinstance(e, urllib.error.HTTPError) and isinstance(e.code, int)):
						cause += " "+str(e.code)
					stop_reason = "the number of records left could not be read "+str(failed_reads)+" times in a row ("+cause+")"
					break
			if(remaining is not None and remaining <= 0):
				break
			now = time.monotonic()
			# Any drop since the last read is progress, even after the backlog
			# grew; a count that keeps growing back is what the overall cap is for.
			if(remaining is not None and previous is not None and remaining < previous):
				progressed_at = now
			left = remaining if remaining is not None else previous
			left = (str(left) if left is not None else "an unknown number of")+" records left"
			if(max_wait > 0 and now - started >= max_wait):
				stop_reason = "the overall limit of "+minutes(max_wait)+" was reached with "+left
				break
			if(stall_limit > 0 and now - progressed_at >= stall_limit):
				stop_reason = "the count hasn't gone down for "+minutes(stall_limit)+", with "+left
				break
			if(remaining is not None):
				if(previous is not None):
					scanned += max(0, previous - remaining)
				previous = remaining
				shown = max(shown, 100 * scanned / (scanned + remaining))
				if(self.args["adapt_general"]["verbose"]):bar.update(shown)
			time.sleep(1)
		if(stop_reason is None):
			if(self.args["adapt_general"]["verbose"]):bar.finish()
			self.printer.aprint("Pscan done")
			return True
		# Leave the bar where it got to, and warn even when verbose is off: the
		# results will be missing whatever the passive scan didn't get to.
		# (Only here: aprint would repeat it, labelled INFO, in verbose mode.)
		if(self.args["adapt_general"]["verbose"]):bar.stop()
		try:
			print("ADAPT: WARNING: stopped waiting for the passive scan: "+stop_reason+". Carrying on; passive scan results may be incomplete.", file=sys.stderr)
		except (OSError, ValueError):
			pass   # a closed stderr (e.g. "2>&1 | head") must not stop the scan
		return False

	def ascan(self):
		self.printer.aprint("Ascan start")
		self.check()
		scanid = self.zap.ascan.scan(contextid=self.contextid)
		bar = ProgressBar(maxval=100)
		if(self.args["adapt_general"]["verbose"]):bar.start()
		while(True):
			scan_progress = int(self.zap.ascan.status(scanid))
			if(self.args["adapt_general"]["verbose"]):bar.update(scan_progress)
			if(scan_progress >= 100):
				break
			time.sleep(2)
		if(self.args["adapt_general"]["verbose"]):bar.finish()
		self.printer.aprint("Ascan done")

def chain_zap_ops(lof):
	for f in lof:
		res = f()
		if(res != "OK"):
			return res
	return res

