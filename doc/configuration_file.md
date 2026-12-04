The configuration file: adapt.config
Recommended values are values that are configurable, but not encouraged to be unchanges unless for specific circumstances. 

Confidence/risk values:
	paranoid : All results will be valid no matter how seemingly unimportant. 
	low : Only low and higher confidences/risks will be reported. 
	medium : Only medium and higher confidences/risks will be reported. 
	high : Only high confidences/risks will be reported. 

Sections:

	GENERAL_OPTIONS
		General options regarding ADAPT runtime and handling

	OUTPUT_OPTIONS
		Options about ADAPT's output formatting 

	SSH_OPTIONS
		Options about collecting server log information via ssh

	OWASP_ZAP_OPTIONS
		Options that are tooled to zap specifically

	AUTH_OPTIONS
		Options webservice authentication 

	OWASP_OPTIONS
		Options regarding the general owasp test suite thats implemented

	DEBUG_OPTIONS
		Various debug options

ADAPT:
	target : The webservice target. If attacking a specific port, it must be specified in the target name e.g. 'http://localhost:8000'
			 Please take care to note distinctions between https and http in your target name. They are treated differently and 
			 conflating the two as equivalent is unsupported. 

	context : The overall webpage name. This is to give a hard limit to what will be searched. 
	
	confidence : Determines how sensitive ADAPT should be in decerning results. (recommended: paranoid) 

	risk : Determines how sensitive ADAPT is to discovered risks. (recommended: paranoid) 

	detail : How much detail should be expressed when done? (recommended: full)
		low : almost pass/fail 
		medium : more specific errors are reported. 
		high : more collected information (like paths) are reported. 
		full : all collected information is returned. 

	nmap_script_ports : Which ports should the nmap script target? The target URL's own
	port (e.g. 8080) is scanned too, except with 'all'. nmap is run with -Pn (no ping check),
	since many hosts drop ping and ZAP has already reached the target.
		all : nmap's default port list (its 1000 most common ports)
		default (or empty) : port 80
		skip : will not run nmap 
		[space separated list of integers] : runs against those ports 

OUTPUT:
	filetype : output will be either json or xml (recommended: json)
	specific_filename : This will save output to this file (none, or empty, means a timestamped file in ./output). The file extension (.json or .xml) selects the output format and supercedes filetype.
	append : similar to specific filename but it appends to data file instead of overwrite. Appending only works with a .json file; append = on with an .xml file is rejected.

SSH:
	ssh_get_logs : This turns ssh log capture on/off
	
	hostname : the hostname to connect to 

	username : the username to use. Use //stdin to enter user via stdin. 
	password : the password to use. Use //stdin to enter password via stdin. 

	known_hosts : ADAPT only connects to a server whose host key is already known, so it never
		sends the SSH password to an unverified server. Keys are read from ~/.ssh/known_hosts,
		plus this file if it is not 'default'. To add a key, check its fingerprint with the
		server's admin, then run e.g. `ssh-keyscan -p 22 myserver >> ~/.ssh/known_hosts`.
		The host name must match the `hostname` setting exactly. paramiko ignores
		`@revoked` and `@cert-authority` lines, so remove a revoked key's own entry too.

	accept_unknown_host_key : 'on' accepts a server whose key is not known, for this run only
		(the key is not saved, and its fingerprint is printed). Not recommended. A key that
		differs from a known one is always refused. Default: off.

	ADAPT checks the SSH connection (host key and login) before it starts scanning, and
	stops if that fails. A wrong password is not retried. If the logs can't be collected at
	the end of the scan, ADAPT says why and still writes the report, without the server logs.

	keywords : Capture lines with these space separated keywords. If set to 'none', will default to [ERROR, error, WARNING, warning]

	log_paths : The space separated list of complete file paths to the log files. Each is downloaded under a unique local name, so
	logs with the same base name or no extension work. Findings report the remote path and the 1-based line number (as editors show it).

	read_amount : Limit the number of lines looked at. 

	read_direction : Choose a direction to read from. 
		full : read entire file (Supercedes read_amount)
		top : start reading from the top of the file 
		bottom : start reading from the bottom of the file 

ZAP:
	passive_scan : Turns passive scanning on/off (recommended: on)

	pscan_stall_minutes : Stop waiting for the passive scan when the number of records left hasn't
		gone down for this many minutes. A whole number; 0 turns the check off. Default 10.
		ADAPT logs a warning and carries on with the next step.

	pscan_max_minutes : Stop waiting for the passive scan after this many minutes in total.
		A whole number; 0 means no limit. Default 60. ADAPT logs a warning and carries on.
		(ADAPT also stops waiting if ZAP can't report the number of records left 3 times in a row.
		These warnings are printed even without --verbose.)

	spider_scan : Turns spidering on/off (recommended: on)

	active_scan : Turns active scanning on/off (recommended: on)

	api_key : The specified api_key for zap. Default is none. (recommended: none)
		ADAPT starts ZAP with -host 127.0.0.1 on a free port it picks, and connects to that address.
		It drops these from zap_general.opts, with a warning: a '-host', a '-config' that sets
		network.localServers.mainProxy.address or proxy.ip, and a '-config' with no value (it would
		take ADAPT's own '-configfile' as its value). Option names are matched case-insensitively,
		as ZAP does; the config keys exactly. Other ZAP options that add listeners (a '-configfile', extra network.localServers.servers entries)
		are the operator's responsibility; ADAPT doesn't stop them.
		On Linux, ADAPT checks that the process listening on that port is the ZAP it started before
		it sends the API key, and refuses to start if another local process holds the port.
		The ZAP process may be a child of the one ADAPT launched; that is accepted. On Linux ADAPT always
		checks: if /proc/net/tcp is missing or can't be read, ADAPT stops rather than send the key unchecked.
		On Linux, zap_general.path must keep ZAP in the foreground (zap.sh does: it execs Java, or runs
		it as a child). ADAPT stops with an error, and sends no key, if the launch command exits before
		ZAP is listening (ZAP does that when its port is taken), or if something accepts connections on
		the port that ADAPT's check can't see (for example where /proc/net/tcp doesn't list sockets).
		So don't hand ZAP to the background, a container or a port forwarder.
		Only on other systems (macOS) can ADAPT not check; there it prints a warning and carries on, and
		also accepts a launch command that starts ZAP in the background and exits.
		Under WSL2 mirrored networking, a Windows program that happens to use ZAP's port is reachable from
		Linux but not visible in /proc, so ADAPT stops with the "can't see who is listening" error. Close
		that program or run ADAPT again (it picks a new port each run).

	exclude : Space separated list of all paths that are to be excluded from testing/directory traversal/injection.
		Each is appended to 'context' and must match the whole URL (it is a regex).
		URLs under 'context' are always excluded if their path (not host) contains a
		logout word: logout, log-out, log_out, logoff, signout, sign-out, signoff,
		sign-off in any case, on their own (/logout, /LOGOUT.do,
		/j_spring_security_logout) or as part of a camelCase name (/doLogout, /signOut),
		but not inside other words (/blogoffers, /log_output.jsp). So are URLs with a
		query parameter whose name or value is exactly such a word (?action=logout,
		?do=logout, ?logout=1). If ZAP's spider
		follows a logout link, the logged-in session ends and everything spidered or
		tested after it only sees the login page. 

AUTH:
	auth_module : the name of the custom python login script goes here. 

	valid_username : A valid username to login to the service. Use //stdin to enter via stdin. 

	valid_password : A valid password to login to the service. Use //stdin to enter via stdin

OWASP:
	Only on/off options for each OWASP test. 

DEBUG:
	ADAPT_verbose : Turns terminal verbose on/off (recommended: on). --verbose or --no-verbose on the command line overrides it for one run.

	zap_close : Closes zap after done testing on/off (recommended: on)

	zap_hidden : Zap gui on/off. (recommended: on) If turned on, zap will automatically close despite zap_close.
