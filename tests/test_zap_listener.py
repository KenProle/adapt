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
# Covers the listener ownership check (src/zap_listener.py) and how
# zap_interface uses it before sending ZAP's API key (#102).

import os
import sys
import tempfile
import unittest
from unittest import mock

here = os.path.dirname(os.path.abspath(__file__))
for d in ("src", "bin", "lib", "var"):
	sys.path.insert(0, os.path.join(here, "..", d))

import zap_listener

try:
	import zap_interface
except ImportError:   # zapv2 isn't installed
	zap_interface = None

PORT = 8090
OUR_PID = 4242
OTHER_PID = 777
HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
LOOPBACK4 = "0100007F"
ANY4 = "00000000"
ANY6 = "00000000" * 4
MAPPED6 = "0000000000000000FFFF00000100007F"
MAPPED_ANY6 = "0000000000000000FFFF000000000000"   # ::ffff:0.0.0.0
LOOPBACK6 = "00000000000000000000000001000000"   # ::1


def row(n, address, port, state="0A", inode=1000):
	rem = "00000000:0000" if len(address) == 8 else "00000000000000000000000000000000:0000"
	return "{:4d}: {}:{:04X} {} {} 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0000000000000000 100 0 0 10 0\n".format(
		n, address, port, rem, state, inode)


class FakeProc:
	"""A temp-dir /proc with net/tcp, net/tcp6 and per-pid fd listings. Real
	symlinks need privileges on Windows, so the fd entries are empty files and
	os.readlink is patched to answer for them."""
	def __init__(self, tcp=None, tcp6=None, fds=None, procs=None):
		self.dir = tempfile.TemporaryDirectory()
		self.root = self.dir.name
		self.links = {}
		os.makedirs(os.path.join(self.root, "net"))
		if(tcp is not None):
			self.write("tcp", HEADER + "".join(tcp))
		if(tcp6 is not None):
			self.write("tcp6", HEADER + "".join(tcp6))
		for pid, (ppid, comm) in (procs or {}).items():   # /proc/<pid>/stat
			os.makedirs(os.path.join(self.root, str(pid)), exist_ok=True)
			with open(os.path.join(self.root, str(pid), "stat"), "w") as f:
				f.write("{} ({}) S {} {} 0 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 5000 1000000 100\n".format(pid, comm, ppid, pid))
		for pid, inodes in (fds or {}).items():
			fd_dir = os.path.join(self.root, str(pid), "fd")
			os.makedirs(fd_dir)
			for i, inode in enumerate(inodes):
				path = os.path.join(fd_dir, str(i))
				open(path, "w").close()
				self.links[path] = "socket:[{}]".format(inode)
			path = os.path.join(fd_dir, "99")   # not a socket
			open(path, "w").close()
			self.links[path] = "/dev/null"

	def write(self, name, text):
		with open(os.path.join(self.root, "net", name), "w", encoding="latin-1", newline="\n") as f:
			f.write(text)

	def state(self, port=PORT, pid=OUR_PID):
		real = os.readlink
		with mock.patch("os.readlink", side_effect=lambda p: self.links[p] if p in self.links else real(p)):
			return zap_listener.listener_state(port, pid, self.root, platform="linux")

	def __enter__(self):
		return self

	def __exit__(self, *exc):
		self.dir.cleanup()


class ListenerStateTest(unittest.TestCase):
	def test_listener_is_ours(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.OURS)

	def test_another_pid_holds_the_port(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [5], OTHER_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_another_pid_on_wildcard_ipv4_while_ours_is_on_loopback(self):
		tcp = [row(0, LOOPBACK4, PORT, inode=1000), row(1, ANY4, PORT, inode=2000)]
		with FakeProc(tcp=tcp, tcp6=[], fds={OUR_PID: [1000], OTHER_PID: [2000]}) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_another_pid_on_wildcard_ipv6_while_ours_is_on_loopback(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[row(0, ANY6, PORT, inode=2000)],
				fds={OUR_PID: [1000], OTHER_PID: [2000]}) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_another_pid_on_ipv4_mapped_loopback(self):
		with FakeProc(tcp=[], tcp6=[row(0, MAPPED6, PORT, inode=2000)], fds={OUR_PID: [1], OTHER_PID: [2000]}) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_another_pid_on_the_ipv4_mapped_wildcard(self):
		with FakeProc(tcp=[], tcp6=[row(0, MAPPED_ANY6, PORT, inode=2000)], fds={OUR_PID: [1], OTHER_PID: [2000]}) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_a_big_table_of_other_sockets_still_parses(self):
		busy = [row(i, LOOPBACK4, 40000 + i % 1000, state="01" if i % 2 else "06", inode=5000 + i) for i in range(50000)]
		with FakeProc(tcp=busy + [row(99999, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertGreater(os.path.getsize(os.path.join(p.root, "net", "tcp")), 4 * 1024 * 1024)
			self.assertEqual(p.state(), zap_listener.OURS)
		with FakeProc(tcp=busy, tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.NO_LISTENER)

	def test_an_over_long_line_is_unreadable(self):
		for length in (zap_listener._MAX_LINE_BYTES + 7, zap_listener._MAX_LINE_BYTES * 5):
			huge = "x" * length + chr(10)
			with FakeProc(tcp=[huge, row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [1000]}) as p:
				self.assertEqual(p.state(), zap_listener.UNREADABLE)
		# also as the last line, with no newline
		with FakeProc(tcp=["x" * (zap_listener._MAX_LINE_BYTES * 2)], tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.UNREADABLE)

	def test_a_last_row_without_a_trailing_newline_still_parses(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000).rstrip(chr(10))], tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.OURS)

	def test_a_read_error_part_way_through_is_unreadable(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [1000]}) as p:
			with mock.patch.object(zap_listener, "_parse_listener", side_effect=OSError("I/O error")):
				self.assertEqual(p.state(), zap_listener.UNREADABLE)

	def test_proc_addresses_in_both_byte_orders(self):
		loopback = bytes([127, 0, 0, 1])
		mapped = bytes(10) + bytes([255, 255])
		self.assertEqual(zap_listener.proc_address(loopback, "little"), "0100007F")
		self.assertEqual(zap_listener.proc_address(loopback, "big"), "7F000001")
		self.assertEqual(zap_listener.proc_address(bytes(4), "little"), "00000000")
		self.assertEqual(zap_listener.proc_address(mapped + loopback, "little"), "0000000000000000FFFF00000100007F")
		self.assertEqual(zap_listener.proc_address(mapped + loopback, "big"), "00000000000000000000FFFF7F000001")
		self.assertEqual(zap_listener.proc_address(mapped + bytes(4), "little"), "0000000000000000FFFF000000000000")
		self.assertEqual(zap_listener.proc_address(bytes(16), "little"), "0" * 32)
		self.assertEqual(zap_listener.proc_address(loopback), zap_listener.proc_address(loopback, sys.byteorder))

	def test_ours_on_several_addresses(self):
		with FakeProc(tcp=[row(0, ANY4, PORT, inode=1000)], tcp6=[row(0, ANY6, PORT, inode=1001)],
				fds={OUR_PID: [1000, 1001]}) as p:
			self.assertEqual(p.state(), zap_listener.OURS)

	def test_ipv6_loopback_listener_is_not_reachable_from_127_0_0_1(self):
		with FakeProc(tcp=[], tcp6=[row(0, LOOPBACK6, PORT, inode=2000)], fds={OUR_PID: [1]}) as p:
			self.assertEqual(p.state(), zap_listener.NO_LISTENER)

	def test_no_listener(self):
		with FakeProc(tcp=[], tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.NO_LISTENER)

	def test_only_a_different_port(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT+1, inode=2000)], tcp6=[], fds={OUR_PID: [1], OTHER_PID: [2000]}) as p:
			self.assertEqual(p.state(), zap_listener.NO_LISTENER)

	def test_connections_that_are_not_listening_are_ignored(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, state="06", inode=2000)], tcp6=[], fds={OUR_PID: [1]}) as p:
			self.assertEqual(p.state(), zap_listener.NO_LISTENER)

	def test_malformed_lines_are_skipped(self):
		junk = ["garbage\n", "\n", "  0: zz:zz\n", "  1: 0100007F:ZZZZ 0:0 0A 0:0 0:0 0 0 0 1000\n",
			"  2: 0100007F:1F9A 0:0 0A 0:0 0:0 0 0 0 notanumber\n", "\x00\xff binary \n"]
		with FakeProc(tcp=junk + [row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.OURS)
		with FakeProc(tcp=junk, tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.NO_LISTENER)

	def test_missing_ipv6_table_is_fine(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(p.state(), zap_listener.OURS)

	def test_a_process_that_cannot_be_read_does_not_own_the_listener(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={}) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_listener_held_by_a_child_of_our_pid_is_ours(self):
		procs = {OUR_PID: (1, "zap.sh"), 5000: (OUR_PID, "java"), OTHER_PID: (1, "other")}
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [5], 5000: [1000]}, procs=procs) as p:
			self.assertEqual(p.state(), zap_listener.OURS)

	def test_listener_held_by_a_grandchild_is_ours(self):
		procs = {OUR_PID: (1, "zap.sh"), 5000: (OUR_PID, "sh"), 5001: (5000, "java")}
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={5001: [1000]}, procs=procs) as p:
			self.assertEqual(p.state(), zap_listener.OURS)

	def test_unrelated_listener_is_not_ours_even_when_our_tree_holds_one(self):
		procs = {OUR_PID: (1, "zap.sh"), 5000: (OUR_PID, "java"), OTHER_PID: (1, "other")}
		tcp = [row(0, LOOPBACK4, PORT, inode=1000), row(1, ANY4, PORT, inode=2000)]
		with FakeProc(tcp=tcp, tcp6=[], fds={5000: [1000], OTHER_PID: [2000]}, procs=procs) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_a_process_that_only_has_us_as_a_sibling_is_not_ours(self):
		procs = {OUR_PID: (1, "zap.sh"), OTHER_PID: (1, "other")}
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=2000)], tcp6=[], fds={OTHER_PID: [2000]}, procs=procs) as p:
			self.assertEqual(p.state(), zap_listener.NOT_OURS)

	def test_stat_line_with_parentheses_and_spaces_in_the_command_name(self):
		stat = "5000 (a) (b c) S 4242 5000 0 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 5000 1000000 100\n"
		self.assertEqual(zap_listener._parent_pid(stat), 4242)
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={5000: [1000]}, procs={OUR_PID: (1, "zap.sh")}) as p:
			with open(os.path.join(p.root, "5000", "stat"), "w") as f:
				f.write(stat)
			self.assertEqual(p.state(), zap_listener.OURS)

	def test_malformed_stat_lines_are_skipped(self):
		for stat in ("", "no parens", "1 (x)", "1 (x) S notanumber", "1 (x) S"):
			self.assertIsNone(zap_listener._parent_pid(stat))

	def test_unreadable_proc_net_tcp_is_unreadable(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [1000]}) as p:
			with mock.patch.object(zap_listener, "_listener_inodes", side_effect=PermissionError("denied")):
				self.assertEqual(p.state(), zap_listener.UNREADABLE)

	def test_no_proc_at_all(self):
		with tempfile.TemporaryDirectory() as d:
			for root in (os.path.join(d, "nope"), d):
				self.assertEqual(zap_listener.listener_state(PORT, OUR_PID, root, platform="linux"), zap_listener.UNREADABLE)
				self.assertEqual(zap_listener.listener_state(PORT, OUR_PID, root, platform="linux2"), zap_listener.UNREADABLE)
				self.assertEqual(zap_listener.listener_state(PORT, OUR_PID, root, platform="darwin"), zap_listener.UNAVAILABLE)

	def test_not_linux_is_unavailable_without_touching_proc(self):
		with FakeProc(tcp=[row(0, LOOPBACK4, PORT, inode=1000)], tcp6=[], fds={OUR_PID: [1000]}) as p:
			self.assertEqual(zap_listener.listener_state(PORT, OUR_PID, p.root, platform="darwin"), zap_listener.UNAVAILABLE)
			self.assertEqual(zap_listener.listener_state(PORT, OUR_PID, p.root, platform="win32"), zap_listener.UNAVAILABLE)


class FakeResponse:
	def __enter__(self):
		return self

	def __exit__(self, *exc):
		return False

	def read(self):
		return b'{"version":"2.17.0"}'


class FakeOpener:
	def __init__(self):
		self.requests = []

	def open(self, req, timeout=None):
		self.requests.append(req)
		return FakeResponse()


class FakeSocket:
	"""What socket.create_connection returns: a connection to a listener, or
	(self_connected) a socket that connected to itself."""
	def __init__(self, self_connected=False):
		self.self_connected = self_connected

	def __enter__(self):
		return self

	def __exit__(self, *exc):
		return False

	def getsockname(self):
		return ("127.0.0.1", 8090 if self.self_connected else 54321)

	def getpeername(self):
		return ("127.0.0.1", 8090)


class FakeProcess:
	pid = OUR_PID

	def __init__(self, polls=(None,)):
		self.polls = list(polls)   # successive poll() results; the last one repeats

	def poll(self):
		return self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]


@unittest.skipIf(zap_interface is None, "zap_interface not importable")
class ZapInterfaceOwnershipTest(unittest.TestCase):
	def make_zap(self):
		zap = zap_interface.AdaptZap.__new__(zap_interface.AdaptZap)
		zap.host, zap.port, zap.api_key = "http://127.0.0.1", "8090", "s3cr3t-key"
		zap.close_on_finish = False
		zap.p = FakeProcess()
		zap.zap_path = "zap.sh"
		zap.printer = mock.Mock()
		return zap

	def wait(self, zap, opener, states, accepts=False):
		"""accepts: whether a plain TCP connect to the port succeeds"""
		req = zap_interface.urllib.request.Request("http://127.0.0.1:8090/JSON/core/view/version/", headers={"X-ZAP-API-Key": zap.api_key})
		if(accepts):
			self.connects = mock.MagicMock(return_value=accepts if isinstance(accepts, FakeSocket) else FakeSocket())
		else:
			self.connects = mock.MagicMock(side_effect=ConnectionRefusedError("refused"))
		with mock.patch.object(zap_interface.zap_listener, "listener_state", side_effect=states), \
				mock.patch.object(zap_interface.socket, "create_connection", self.connects), \
				mock.patch.object(zap_interface.time, "sleep"):
			return zap._AdaptZap__wait_for_api(req, opener, zap_interface.time.monotonic())

	def test_foreign_listener_raises_without_any_request(self):
		zap, opener = self.make_zap(), FakeOpener()
		with self.assertRaises(Exception) as ctx:
			self.wait(zap, opener, [zap_listener.NOT_OURS])
		self.assertEqual(opener.requests, [])
		self.assertIn("8090", str(ctx.exception))
		self.assertNotIn("s3cr3t-key", str(ctx.exception))

	def test_waits_while_there_is_no_listener_then_sends_once_it_is_ours(self):
		zap, opener = self.make_zap(), FakeOpener()
		version = self.wait(zap, opener, [zap_listener.NO_LISTENER, zap_listener.NO_LISTENER, zap_listener.OURS])
		self.assertEqual(version, "2.17.0")
		self.assertEqual(len(opener.requests), 1)

	def test_a_listener_that_turns_foreign_after_a_wait_is_refused(self):
		zap, opener = self.make_zap(), FakeOpener()
		with self.assertRaises(Exception):
			self.wait(zap, opener, [zap_listener.NO_LISTENER, zap_listener.NOT_OURS])
		self.assertEqual(opener.requests, [])

	def test_key_is_in_the_header_and_not_the_url(self):
		zap, opener = self.make_zap(), FakeOpener()
		self.wait(zap, opener, [zap_listener.OURS])
		req = opener.requests[0]
		self.assertEqual(req.get_header("X-zap-api-key"), "s3cr3t-key")
		self.assertNotIn("s3cr3t-key", req.full_url)
		self.assertNotIn("apikey", req.full_url)

	def stderr_text(self, err):
		return "".join(c.args[0] for c in err.write.call_args_list)

	def test_unreadable_proc_raises_without_any_request(self):
		zap, opener = self.make_zap(), FakeOpener()
		with self.assertRaises(Exception) as ctx:
			self.wait(zap, opener, [zap_listener.UNREADABLE])
		self.assertEqual(opener.requests, [])
		self.assertIn("/proc/net/tcp", str(ctx.exception))
		self.assertNotIn("s3cr3t-key", str(ctx.exception))

	def test_launcher_exited_zero_without_a_confirmed_listener_is_an_error(self):
		for state in (zap_listener.NO_LISTENER, zap_listener.OURS, zap_listener.NOT_OURS):
			zap, opener = self.make_zap(), FakeOpener()
			zap.p = FakeProcess([0])
			with self.assertRaises(Exception) as ctx:
				self.wait(zap, opener, [state])
			self.assertEqual(opener.requests, [])
			self.assertIn("launch command exited before ZAP was listening", str(ctx.exception))
			self.assertIn("8090", str(ctx.exception))
			self.assertNotIn("s3cr3t-key", str(ctx.exception))

	def refused_after_connect(self, recheck, polls=(None,)):
		zap, opener = self.make_zap(), FakeOpener()
		zap.p = FakeProcess(list(polls))
		with self.assertRaises(Exception) as ctx:
			self.wait(zap, opener, [zap_listener.NO_LISTENER, recheck], accepts=True)
		self.assertEqual(opener.requests, [])
		self.assertNotIn("s3cr3t-key", str(ctx.exception))
		return str(ctx.exception)

	def test_connect_path_recheck_not_ours_with_the_launcher_running(self):
		self.assertIn("didn't start", self.refused_after_connect(zap_listener.NOT_OURS))

	def test_connect_path_recheck_not_ours_after_the_launcher_exited_zero(self):
		# the loop's poll still saw it running; the re-poll sees it gone
		msg = self.refused_after_connect(zap_listener.NOT_OURS, polls=(None, 0))
		self.assertIn("launch command exited before ZAP was listening", msg)

	def test_connect_path_recheck_not_ours_after_the_launcher_failed(self):
		self.assertIn("exited during startup", self.refused_after_connect(zap_listener.NOT_OURS, polls=(None, 3)))

	def test_connect_path_recheck_unreadable(self):
		self.assertIn("can't be read", self.refused_after_connect(zap_listener.UNREADABLE))

	def test_connect_path_recheck_no_listener(self):
		self.assertIn("can't see who", self.refused_after_connect(zap_listener.NO_LISTENER))

	def test_init_pins_the_host_and_warns_about_a_different_one(self):
		for host, warns in (("http://localhost", True), ("http://127.0.0.1", False), ("http://127.0.0.1/", False),
				("HTTP://127.0.0.1", False), ("http://127.0.0.1:8080", True), ("https://127.0.0.1", True),
				("http://[::1]", True), ("http://127.0.0.1:bad", True), (None, True)):
			args = {
				"adapt_general": {"verbose": False, "target_name": "http://t", "context_name": "http://t", "auth_module": "no_such_module.py", "username": "u", "password": "p"},
				"zap_general": {"host": host, "port": "8090", "api_key": "k", "path": "zap.sh", "opts": [], "close_on_finish": False, "excluded": []},
			}
			with mock.patch("sys.stderr") as err, \
					mock.patch.object(zap_interface.AdaptZap, "open", return_value=True), \
					mock.patch.object(zap_interface.AdaptZap, "connect", return_value=True), \
					mock.patch.object(zap_interface.AdaptZap, "_AdaptZap__setup_context", return_value=1):
				zap = zap_interface.AdaptZap(args)
			self.assertEqual(zap.host, "http://127.0.0.1")
			self.assertEqual(self.stderr_text(err).count("WARNING"), 1 if warns else 0)

	def test_launcher_exited_zero_where_the_check_is_unavailable_warns_and_sends(self):
		zap, opener = self.make_zap(), FakeOpener()
		zap.p = FakeProcess([0])
		with mock.patch("sys.stderr") as err:
			version = self.wait(zap, opener, [zap_listener.UNAVAILABLE])
		self.assertEqual(version, "2.17.0")
		self.assertEqual(len(opener.requests), 1)
		self.assertIn("WARNING", self.stderr_text(err))

	def test_launcher_exiting_zero_between_the_poll_and_the_check_is_an_error(self):
		zap, opener = self.make_zap(), FakeOpener()
		zap.p = FakeProcess([None, 0])   # running at the loop's poll, exited at the re-poll
		with self.assertRaises(Exception) as ctx:
			self.wait(zap, opener, [zap_listener.NOT_OURS])
		self.assertEqual(opener.requests, [])
		self.assertIn("launch command exited before ZAP was listening", str(ctx.exception))

	def test_foreign_listener_while_the_launcher_runs_says_so(self):
		zap, opener = self.make_zap(), FakeOpener()
		with self.assertRaises(Exception) as ctx:
			self.wait(zap, opener, [zap_listener.NOT_OURS])
		self.assertIn("didn't start", str(ctx.exception))

	def test_a_connection_the_check_cannot_see_is_refused_without_a_request(self):
		zap, opener = self.make_zap(), FakeOpener()
		with self.assertRaises(Exception) as ctx:
			self.wait(zap, opener, [zap_listener.NO_LISTENER, zap_listener.NO_LISTENER], accepts=True)
		self.assertEqual(opener.requests, [])
		self.assertIn("can't see", str(ctx.exception))
		self.assertNotIn("s3cr3t-key", str(ctx.exception))
		self.connects.assert_called_once()
		self.assertEqual(self.connects.call_args.args[0], ("127.0.0.1", 8090))

	def test_a_connection_to_a_zap_that_just_bound_the_port_is_fine(self):
		zap, opener = self.make_zap(), FakeOpener()
		version = self.wait(zap, opener, [zap_listener.NO_LISTENER, zap_listener.OURS], accepts=True)
		self.assertEqual(version, "2.17.0")
		self.assertEqual(len(opener.requests), 1)

	def test_a_self_connected_socket_is_not_a_listener(self):
		zap, opener = self.make_zap(), FakeOpener()
		version = self.wait(zap, opener, [zap_listener.NO_LISTENER, zap_listener.OURS], accepts=FakeSocket(self_connected=True))
		self.assertEqual(version, "2.17.0")   # no refusal: it kept waiting
		self.assertEqual(len(opener.requests), 1)
		with self.assertRaises(Exception):   # and a real connection is still refused
			self.wait(zap, FakeOpener(), [zap_listener.NO_LISTENER, zap_listener.NO_LISTENER], accepts=True)

	def test_socket_errors_while_checking_mean_nothing_is_listening(self):
		zap = self.make_zap()
		broken = FakeSocket()
		broken.getpeername = mock.Mock(side_effect=OSError("not connected"))
		with mock.patch.object(zap_interface.socket, "create_connection", return_value=broken):
			self.assertFalse(zap._AdaptZap__port_accepts_connections())
		with mock.patch.object(zap_interface.socket, "create_connection", return_value=FakeSocket()):
			self.assertTrue(zap._AdaptZap__port_accepts_connections())

	def test_refused_connect_keeps_waiting_until_the_listener_is_ours(self):
		zap, opener = self.make_zap(), FakeOpener()
		version = self.wait(zap, opener, [zap_listener.NO_LISTENER, zap_listener.NO_LISTENER, zap_listener.OURS])
		self.assertEqual(version, "2.17.0")
		self.assertEqual(len(opener.requests), 1)
		self.assertEqual(self.connects.call_count, 2)

	def test_launcher_failing_between_the_poll_and_the_check_reports_the_exit(self):
		zap, opener = self.make_zap(), FakeOpener()
		zap.p = FakeProcess([None, 3])
		with self.assertRaises(Exception) as ctx:
			self.wait(zap, opener, [zap_listener.NOT_OURS])
		self.assertIn("exited during startup", str(ctx.exception))
		self.assertEqual(opener.requests, [])

	def test_warns_exactly_once_over_several_passes(self):
		class FlakyOpener(FakeOpener):
			def open(self, req, timeout=None):
				self.requests.append(req)
				if(len(self.requests) == 1):
					raise zap_interface.urllib.error.URLError("not up yet")
				return FakeResponse()
		zap, opener = self.make_zap(), FlakyOpener()
		with mock.patch("sys.stderr") as err:
			self.wait(zap, opener, [zap_listener.UNAVAILABLE, AssertionError("checked again")])
		self.assertEqual(len(opener.requests), 2)
		self.assertEqual(self.stderr_text(err).count("WARNING"), 1)

	def test_without_proc_it_warns_once_and_sends(self):
		zap, opener = self.make_zap(), FakeOpener()
		with mock.patch("sys.stderr") as err:
			self.wait(zap, opener, [zap_listener.UNAVAILABLE])
		self.assertEqual(len(opener.requests), 1)
		self.assertIn("WARNING", "".join(c.args[0] for c in err.write.call_args_list))

	def test_open_pins_zap_to_loopback_and_keeps_the_key_off_the_url(self):
		zap = self.make_zap()
		zap.zap_opts = []
		zap.api_key = "s3cr3t-key"
		started = []
		def popen(cmd, **kw):
			started.append(cmd)
			return FakeProcess()
		seen = []
		def wait(req, opener, start):
			seen.append(req)
			return "2.17.0"
		with tempfile.TemporaryDirectory() as d, \
				mock.patch.object(zap_interface.subprocess, "Popen", popen), \
				mock.patch.object(zap, "_AdaptZap__wait_for_api", wait), \
				mock.patch.object(zap, "_AdaptZap__protect_zap_home", return_value=d):
			self.assertTrue(zap.open())
		cmd = started[0]
		self.assertEqual(cmd[cmd.index("-host")+1], "127.0.0.1")
		self.assertEqual(cmd[cmd.index("-port")+1], "8090")
		self.assertNotIn("s3cr3t-key", " ".join(cmd))
		self.assertNotIn("s3cr3t-key", seen[0].full_url)
		self.assertEqual(seen[0].get_header("X-zap-api-key"), "s3cr3t-key")

	def test_user_host_option_is_dropped_with_a_warning(self):
		zap = self.make_zap()
		zap.zap_opts = ["-daemon", "-host", "0.0.0.0", "-config", "x=y"]
		started = []
		def popen(cmd, **kw):
			started.append(cmd)
			return FakeProcess()
		with tempfile.TemporaryDirectory() as d, \
				mock.patch("sys.stderr") as err, \
				mock.patch.object(zap_interface.subprocess, "Popen", popen), \
				mock.patch.object(zap, "_AdaptZap__wait_for_api", lambda *a: "2.17.0"), \
				mock.patch.object(zap, "_AdaptZap__protect_zap_home", return_value=d):
			zap.open()
		cmd = started[0]
		self.assertEqual(cmd.count("-host"), 1)
		self.assertEqual(cmd[cmd.index("-host")+1], "127.0.0.1")
		self.assertNotIn("0.0.0.0", cmd)
		self.assertIn("-daemon", cmd)
		self.assertIn("x=y", cmd)
		self.assertEqual(zap.zap_opts, ["-daemon", "-host", "0.0.0.0", "-config", "x=y"])   # not changed in place
		self.assertIn("WARNING", self.stderr_text(err))


	def open_with_opts(self, opts):
		zap = self.make_zap()
		zap.zap_opts = opts
		started = []
		def popen(cmd, **kw):
			started.append(cmd)
			return FakeProcess()
		with tempfile.TemporaryDirectory() as d, \
				mock.patch("sys.stderr") as err, \
				mock.patch.object(zap_interface.subprocess, "Popen", popen), \
				mock.patch.object(zap, "_AdaptZap__wait_for_api", lambda *a: "2.17.0"), \
				mock.patch.object(zap, "_AdaptZap__protect_zap_home", return_value=d):
			zap.open()
		return started[0], self.stderr_text(err)

	def test_config_options_that_set_the_proxy_address_are_dropped(self):
		opts = ["-daemon", "-config", "network.localServers.mainProxy.address=0.0.0.0", "-config", "proxy.ip=10.1.2.3",
			"-config", "api.disablekey=false", "-config", "dirs=/x"]
		cmd, err = self.open_with_opts(opts)
		self.assertNotIn("0.0.0.0", cmd)
		self.assertNotIn("10.1.2.3", cmd)
		self.assertNotIn("network.localServers.mainProxy.address=0.0.0.0", cmd)
		self.assertEqual(cmd.count("-host"), 1)
		self.assertIn("api.disablekey=false", cmd)
		self.assertIn("dirs=/x", cmd)
		self.assertIn("-daemon", cmd)
		self.assertIn("network.localServers.mainProxy.address", err)
		self.assertIn("proxy.ip", err)
		self.assertNotIn("10.1.2.3", err)
		self.assertNotIn("0.0.0.0", err)

	def test_other_config_keys_and_case_variants_are_kept(self):
		opts = ["-config", "proxy.ipx=1", "-config", "Proxy.IP=1", "-config", "network.localServers.mainProxy.port=1"]
		cmd, err = self.open_with_opts(opts)
		self.assertEqual(cmd.count("-config"), 3)   # the ones ADAPT adds are "-configfile"
		for value in ("proxy.ipx=1", "Proxy.IP=1", "network.localServers.mainProxy.port=1"):
			self.assertIn(value, cmd)
		self.assertNotIn("WARNING", err)

	def test_a_trailing_config_or_host_with_no_value_is_dropped(self):
		cmd, err = self.open_with_opts(["-daemon", "-config"])
		self.assertIn("-daemon", cmd)
		self.assertNotIn("-config", cmd)
		self.assertIn("WARNING", err)
		# ADAPT's own -configfile still gets its key file, not a user's -config
		self.assertTrue(cmd[cmd.index("-configfile")+1].endswith(".properties"))
		cmd, err = self.open_with_opts(["-daemon", "-host"])
		self.assertEqual(cmd.count("-host"), 1)
		self.assertEqual(cmd[cmd.index("-host")+1], "127.0.0.1")


	def test_an_option_is_not_swallowed_as_the_value_of_host_or_config(self):
		cmd, err = self.open_with_opts(["-host", "-daemon"])
		self.assertIn("-daemon", cmd)
		self.assertEqual(cmd.count("-host"), 1)
		self.assertEqual(cmd[cmd.index("-host")+1], "127.0.0.1")
		self.assertIn("WARNING", err)
		cmd, err = self.open_with_opts(["-config", "-daemon"])
		self.assertIn("-daemon", cmd)
		self.assertNotIn("-config", cmd)   # a -config with no value is dropped; -daemon stays
		self.assertIn("WARNING", err)
		self.assertTrue(cmd[cmd.index("-configfile")+1].endswith(".properties"))

	def test_option_names_are_matched_ignoring_case(self):
		opts = ["-HOST", "0.0.0.0", "-Config", "network.localServers.mainProxy.address=0.0.0.0", "-CONFIG", "proxy.ip=10.1.2.3",
			"-Config", "Proxy.IP=1", "-Daemon"]
		cmd, err = self.open_with_opts(opts)
		self.assertNotIn("0.0.0.0", cmd)
		self.assertNotIn("-HOST", cmd)
		self.assertNotIn("-Config", cmd[:cmd.index("Proxy.IP=1")-1])
		self.assertIn("Proxy.IP=1", cmd)   # a key with different case is a different key
		self.assertIn("-Daemon", cmd)
		self.assertEqual(cmd.count("-host"), 1)
		self.assertNotIn("0.0.0.0", err)
		self.assertNotIn("10.1.2.3", err)
		self.assertGreaterEqual(err.count("WARNING"), 3)


if __name__ == "__main__":
	unittest.main()
