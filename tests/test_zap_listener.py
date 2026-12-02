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
LOOPBACK6 = "00000000000000000000000001000000"   # ::1


def row(n, address, port, state="0A", inode=1000):
	rem = "00000000:0000" if len(address) == 8 else "00000000000000000000000000000000:0000"
	return "{:4d}: {}:{:04X} {} {} 00000000:00000000 00:00000000 00000000  1000        0 {} 1 0000000000000000 100 0 0 10 0\n".format(
		n, address, port, rem, state, inode)


class FakeProc:
	"""A temp-dir /proc with net/tcp, net/tcp6 and per-pid fd listings. Real
	symlinks need privileges on Windows, so the fd entries are empty files and
	os.readlink is patched to answer for them."""
	def __init__(self, tcp=None, tcp6=None, fds=None):
		self.dir = tempfile.TemporaryDirectory()
		self.root = self.dir.name
		self.links = {}
		os.makedirs(os.path.join(self.root, "net"))
		if(tcp is not None):
			self.write("tcp", HEADER + "".join(tcp))
		if(tcp6 is not None):
			self.write("tcp6", HEADER + "".join(tcp6))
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
			return zap_listener.listener_state(port, pid, self.root)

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

	def test_no_proc_at_all(self):
		with tempfile.TemporaryDirectory() as d:
			self.assertEqual(zap_listener.listener_state(PORT, OUR_PID, os.path.join(d, "nope")), zap_listener.UNAVAILABLE)
			self.assertEqual(zap_listener.listener_state(PORT, OUR_PID, d), zap_listener.UNAVAILABLE)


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


class FakeProcess:
	pid = OUR_PID

	def poll(self):
		return None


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

	def wait(self, zap, opener, states):
		req = zap_interface.urllib.request.Request("http://127.0.0.1:8090/JSON/core/view/version/", headers={"X-ZAP-API-Key": zap.api_key})
		with mock.patch.object(zap_interface.zap_listener, "listener_state", side_effect=states), \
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


if __name__ == "__main__":
	unittest.main()
