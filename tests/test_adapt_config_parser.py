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

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, "..", "bin"))

import adapt_config_parser


class AdaptConfigParserTest(unittest.TestCase):
	def get_defaults(self, edit=None):
		"""Run get_config_defaults on the committed configuration, from a temp
		directory holding a copy of adapt.config (it reads ./adapt.config)."""
		config_dir = os.path.dirname(here)
		with open(os.path.join(config_dir, "var", "configuration.json")) as config_file:
			contents = json.load(config_file)
		with tempfile.TemporaryDirectory() as temp_dir:
			shutil.copy(os.path.join(config_dir, "adapt.config"), temp_dir)
			if edit is not None:
				path = os.path.join(temp_dir, "adapt.config")
				with open(path) as f:
					text = f.read()
				with open(path, "w") as f:
					f.write(edit(text))
			old_cwd = os.getcwd()
			os.chdir(temp_dir)
			try:
				return adapt_config_parser.get_config_defaults(contents)
			finally:
				os.chdir(old_cwd)

	def test_zap_host_is_forced_to_ipv4_loopback(self):
		# also when an older var/configuration.json still says localhost
		config_dir = os.path.dirname(here)
		with open(os.path.join(config_dir, "var", "configuration.json")) as config_file:
			contents = json.load(config_file)
		contents["zap_general"]["host"] = "http://localhost"
		with tempfile.TemporaryDirectory() as temp_dir:
			shutil.copy(os.path.join(config_dir, "adapt.config"), temp_dir)
			old_cwd = os.getcwd()
			os.chdir(temp_dir)
			try:
				contents = adapt_config_parser.get_config_defaults(contents)
			finally:
				os.chdir(old_cwd)
		self.assertEqual(contents["zap_general"]["host"], "http://127.0.0.1")

	def test_ephemeral_zap_port_probe_binds_to_loopback(self):
		with mock.patch.object(adapt_config_parser.socket, "socket") as make_socket:
			sock = make_socket.return_value
			sock.getsockname.return_value = ("127.0.0.1", 12345)
			contents = self.get_defaults()
		sock.bind.assert_called_once_with(("127.0.0.1", 0))
		sock.close.assert_called_once_with()
		self.assertEqual(contents["zap_general"]["port"], "12345")

	def test_port_probe_failure_is_reported(self):
		# A bind error (e.g. no IPv4 loopback) gives the usual message, not a traceback
		with mock.patch.object(adapt_config_parser.socket, "socket") as make_socket, \
				mock.patch("builtins.print") as printed:
			make_socket.return_value.bind.side_effect = OSError("Cannot assign requested address")
			with self.assertRaises(SystemExit):
				self.get_defaults()
		printed.assert_any_call("Could not find available port for zap.")

	def set_option(self, name, value):
		def edit(text):
			lines = [l for l in text.splitlines() if not l.startswith(name+" ")]
			i = lines.index("[OWASP_ZAP_OPTIONS]")
			lines.insert(i+1, name+" = "+value)
			return "\n".join(lines)+"\n"
		return edit

	def test_pscan_minutes_defaults_from_committed_config(self):
		zap_general = self.get_defaults()["zap_general"]
		self.assertEqual(zap_general["pscan_stall_minutes"], 10)
		self.assertEqual(zap_general["pscan_max_minutes"], 60)

	def test_pscan_minutes_are_read(self):
		contents = self.get_defaults(self.set_option("pscan_max_minutes", " 0 "))
		self.assertEqual(contents["zap_general"]["pscan_max_minutes"], 0)
		contents = self.get_defaults(self.set_option("pscan_stall_minutes", "25"))
		self.assertEqual(contents["zap_general"]["pscan_stall_minutes"], 25)

	def test_pscan_minutes_reject_bad_values(self):
		for name in ("pscan_stall_minutes", "pscan_max_minutes"):
			for bad in ("-1", "1.5", "abc", "", "+5", "1_0", "9999999"):
				with self.subTest(name=name, value=bad), mock.patch("builtins.print") as printed:
					with self.assertRaises(SystemExit):
						self.get_defaults(self.set_option(name, bad))
				self.assertIn(name, printed.call_args_list[0].args[0])

	def test_minutes_value_rejects_non_ascii_digits(self):
		# int() accepts these; the config reader's locale encoding can't carry them on every platform
		with mock.patch("builtins.print"), self.assertRaises(SystemExit):
			adapt_config_parser.minutes_value("٥", "pscan_max_minutes")

	def test_pscan_minutes_missing_keys_use_defaults(self):
		def drop(text):
			return "\n".join(l for l in text.splitlines() if not l.startswith("pscan_"))+"\n"
		zap_general = self.get_defaults(drop)["zap_general"]
		self.assertEqual((zap_general["pscan_stall_minutes"], zap_general["pscan_max_minutes"]), (10, 60))


if __name__ == "__main__":
	unittest.main()
