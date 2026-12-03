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

# Who is listening on 127.0.0.1:<port>? ADAPT picks ZAP's port with a probe and
# starts ZAP afterwards, so another local process could take the port in
# between. Before any request carrying ZAP's API key, check on Linux that
# every socket that could receive a connection to 127.0.0.1:<port> belongs to
# the ZAP process we launched.

import os
import sys

NO_LISTENER = "no listener"       # nothing listens there yet
OURS = "ours"                     # at least one listener, all held by the pid
NOT_OURS = "not ours"             # some listener is held by another process
UNAVAILABLE = "unavailable"       # not Linux (e.g. macOS): there is no /proc to check
UNREADABLE = "unreadable"         # on Linux, /proc/net/tcp is missing or can't be read: can't tell

def proc_address(packed, byteorder=sys.byteorder):
	"""How /proc/net/tcp{,6} prints an address: each 32-bit word of the packed
	(network order) address as one hex number in the host's byte order, so
	127.0.0.1 is 0100007F on a little-endian host and 7F000001 on a big-endian one."""
	return "".join(int.from_bytes(packed[i:i+4], "big").to_bytes(4, byteorder).hex().upper() for i in range(0, len(packed), 4))


_V4_MAPPED = bytes(10) + bytes([255, 255])
# Local addresses in /proc/net/tcp{,6} that accept a connection to 127.0.0.1.
_TCP4_ADDRESSES = {proc_address(bytes([127, 0, 0, 1])), proc_address(bytes(4))}
# /proc/net/tcp6 doesn't show IPV6_V6ONLY, so a listener on [::] that only takes
# IPv6 connections is counted too: conservative, it can only cause a refusal.
_TCP6_ADDRESSES = {
	proc_address(bytes(16)),                                # ::
	proc_address(_V4_MAPPED + bytes([127, 0, 0, 1])),       # ::ffff:127.0.0.1
	proc_address(_V4_MAPPED + bytes(4)),                    # ::ffff:0.0.0.0 (an IPv4 wildcard seen on a v6 socket)
}
_LISTEN = "0A"
_MAX_LINE_BYTES = 1024               # a real row is about 150; a longer line is junk
_MAX_STAT_BYTES = 4096


def _parse_listener(line, addresses, port):
	"""The socket inode of one table row if it is a LISTEN row at <port> on one of
	<addresses>, else None. Anything malformed gives None."""
	fields = line.split()
	if(len(fields) < 10 or fields[3] != _LISTEN):
		return None
	address, sep, hex_port = fields[1].upper().partition(":")
	if(not sep or address not in addresses):
		return None
	try:
		if(int(hex_port, 16) != port):
			return None
	except ValueError:
		return None
	if(fields[9].isascii() and fields[9].isdigit()):
		return fields[9]
	return None


def _listener_inodes(table_path, addresses, port):
	"""Socket inodes of the LISTEN rows of one /proc/net table that accept
	connections to 127.0.0.1:<port>. Malformed rows are skipped. Raises OSError
	if the table can't be read, or has a line that doesn't end within
	_MAX_LINE_BYTES (the kernel never writes one, and skipping it could hide a row)."""
	inodes = set()
	newline = chr(10)
	with open(table_path, "r", encoding="ascii", errors="replace") as table:
		first = True
		while(True):
			# One line at a time: a table with many sockets in other states, or one
			# huge line, costs no memory
			line = table.readline(_MAX_LINE_BYTES)
			if(line == ""):
				break
			if(len(line) >= _MAX_LINE_BYTES and not line.endswith(newline)):
				raise OSError("{} has a line longer than {} bytes".format(table_path, _MAX_LINE_BYTES))
			if(first):
				first = False   # the header
			else:
				inode = _parse_listener(line, addresses, port)
				if(inode is not None):
					inodes.add(inode)
	return inodes


def _socket_inodes_of(pid, proc_root):
	"""Inodes of the sockets the process has open (empty if it can't be read)."""
	fd_dir = os.path.join(proc_root, str(int(pid)), "fd")
	inodes = set()
	try:
		names = os.listdir(fd_dir)
	except OSError:
		return inodes
	for name in names:
		try:
			target = os.readlink(os.path.join(fd_dir, name))
		except OSError:
			continue   # closed since the listing, or not ours to read
		if(target.startswith("socket:[") and target.endswith("]")):
			inodes.add(target[len("socket:["):-1])
	return inodes


def _parent_pid(stat_text):
	"""The parent pid (field 4) from the text of /proc/<n>/stat, or None. The
	command name (field 2) is in parentheses and may itself contain spaces and
	parentheses, so the fields after it start after the LAST ')'."""
	end = stat_text.rfind(")")
	if(end < 0):
		return None
	fields = stat_text[end+1:].split()
	# fields[0] is the state (field 3), fields[1] the parent pid (field 4)
	if(len(fields) < 2 or not (fields[1].isascii() and fields[1].isdigit())):
		return None
	return int(fields[1])


def _process_tree(pid, proc_root):
	"""The pid and all its descendants, from the parent pids in /proc/<n>/stat.
	Entries that vanish or can't be read are skipped."""
	try:
		entries = os.listdir(proc_root)
	except OSError:
		return {int(pid)}
	children = {}
	for name in entries:
		if(not (name.isascii() and name.isdigit())):
			continue
		try:
			with open(os.path.join(proc_root, str(int(name)), "stat"), "r", encoding="ascii", errors="replace") as f:
				parent = _parent_pid(f.read(_MAX_STAT_BYTES))
		except OSError:
			continue
		if(parent is not None):
			children.setdefault(parent, []).append(int(name))
	tree = {int(pid)}
	todo = [int(pid)]
	while(todo):
		for child in children.get(todo.pop(), ()):
			if(child not in tree):
				tree.add(child)
				todo.append(child)
	return tree


def listener_state(port, pid, proc_root="/proc", platform=sys.platform):
	"""NO_LISTENER, OURS, NOT_OURS, UNAVAILABLE on a system that isn't Linux
	(decided before /proc is touched), or UNREADABLE on Linux when
	/proc/net/tcp is missing or can't be read. OURS means there is
	at least one listener that could receive a connection to 127.0.0.1:<port>
	and the process <pid> or its descendants hold all of them (ZAP's launcher
	may start Java as a child)."""
	if(not platform.startswith("linux")):
		return UNAVAILABLE
	try:
		os.stat(os.path.join(proc_root, "net", "tcp"))
	except OSError:
		return UNREADABLE   # on Linux it must be there: don't guess
	listeners = set()
	for name, addresses in (("tcp", _TCP4_ADDRESSES), ("tcp6", _TCP6_ADDRESSES)):
		try:
			listeners |= _listener_inodes(os.path.join(proc_root, "net", name), addresses, int(port))
		except FileNotFoundError:
			if(name == "tcp"):
				return UNREADABLE
			# no IPv6 on this host: no tcp6 listeners either
		except OSError:
			return UNREADABLE   # can't tell who listens: don't guess
	if(not listeners):
		return NO_LISTENER
	ours = set()
	for member in _process_tree(pid, proc_root):
		ours |= _socket_inodes_of(member, proc_root)
	if(listeners <= ours):
		return OURS
	return NOT_OURS
