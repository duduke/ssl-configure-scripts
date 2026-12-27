"""
ns_tools_common.py - shared definitions for the Netskope dev-tools SSL helper.

Each tool entry describes:
  detect   : how to find the tool (executable name(s) and/or filesystem paths)
  method   : how to configure it
               env      -> set an environment variable to the bundle path
               cmd      -> run a command that takes the bundle path
               node_sysca -> sets NODE_USE_SYSTEM_CA=1, only if the installed Node supports it
               yarn     -> version-aware (Yarn Classic: cafile, Yarn Berry: httpsCaFilePath)
               hgrc     -> writes [web] cacerts into the user's Mercurial config
               manual   -> cannot be automated, show instructions
               os_store -> relies on the OS certificate store (no action here)
               depends  -> covered by another tool's configuration
  platforms: which OSes the entry applies to (win / mac / linux)
  scope    : "machine" for steps that change the whole machine; everything else belongs to one user's account
  windows_env: further variables an "env" entry needs on Windows
  get, unset : commands that read and remove the setting that "cmd" writes (used by --uninstall)
  system_env : variables set machine-wide instead, when Windows runs the script as SYSTEM

Based on the "SSL Inspection - Development Tools / CLI Tools" Confluence article.
"""
import functools, json, os, platform, re, shutil, ssl, subprocess, sys, tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(sys.argv[0] if sys.argv and sys.argv[0] else __file__))
CONFIG_FILE = os.path.join(SCRIPT_DIR, "ns_tools_config.json")
LOG_FILE = os.path.join(SCRIPT_DIR, "ns_tools.log")
BUNDLE_NAME = "netskope-cert-bundle.pem"
BUNDLE_LOCAL = os.path.join(SCRIPT_DIR, BUNDLE_NAME)


def current_os():
    s = platform.system().lower()
    if s.startswith("win"):
        return "win"
    if s == "darwin":
        return "mac"
    return "linux"


OS = current_os()


def default_bundle_dir():
    """Where the bundle is installed on this machine (same paths as the article).
    Set NS_BUNDLE_DIR to override (useful for testing or custom layouts)."""
    if os.environ.get("NS_BUNDLE_DIR"):
        return os.environ["NS_BUNDLE_DIR"]
    if OS == "win":
        return r"C:\ProgramData\Netskope\STAgent\download"
    if OS == "mac":
        return "/Library/Application Support/Netskope/STAgent/data"
    return "/opt/netskope"


ALL = ("win", "mac", "linux")

# name, detect(exes, paths), method, extra, platforms
TOOLS = [
    # ---- environment-variable based tools ----
    dict(name="OpenSSL / Ruby / Go / GLab / svn / Fastlane", exes=["openssl", "ruby", "go", "glab", "svn", "fastlane"],
         method="env", var="SSL_CERT_FILE", platforms=ALL,
         note="On Windows and macOS, Go programs (including GLab) ignore SSL_CERT_FILE and read only the OS store"),
    dict(name="cURL / Yum / pip (libcurl)", exes=["curl"], method="env", var="SSL_CERT_FILE", platforms=("mac", "linux"),
         note="Shares SSL_CERT_FILE with OpenSSL"),
    dict(name="cURL (Windows)", exes=["curl"], method="curlrc", platforms=("win",)),
    dict(name="Git", exes=["git"], method="env", var="GIT_SSL_CAINFO", platforms=ALL,
         note="Git for Windows set to the schannel backend ignores this and reads the Windows store, where the Netskope client installs its certificate"),
    dict(name="Python Requests / Azure CLI / pip / oci-cli / OpenAI(py)", exes=["python", "python3", "pip", "pip3", "az", "oci"],
         method="env", var="REQUESTS_CA_BUNDLE", platforms=ALL,
         note="Python 3.13+ enables strict X.509 checks; an older tenant CA without Authority Key Identifier fails with 'Missing Authority Key Identifier' even with the bundle set"),
    dict(name="AWS CLI / Boto3", exes=["aws"], method="env", var="AWS_CA_BUNDLE", platforms=ALL),
    dict(name="NodeJS / Amplify / Heroku / SFDX / Shopify / OpenAI(node)", exes=["node", "amplify", "heroku", "sfdx", "sf", "shopify"],
         method="env", var="NODE_EXTRA_CA_CERTS", platforms=ALL,
         note="Works on every Node version. See the next entry for the optional OS-store setting"),
    dict(name="NodeJS - use OS certificate store (optional, newer Node only)", exes=["node"], method="node_sysca", platforms=ALL,
         note="Sets NODE_USE_SYSTEM_CA=1 on Node 22.19+ / 24.6+ (in addition to NODE_EXTRA_CA_CERTS). Needs the Netskope cert in the OS store; older Node ignores it"),
    # ---- tools configured through their own CLI ----
    dict(name="gcloud CLI", exes=["gcloud"], method="cmd",
         cmd=["gcloud", "config", "set", "core/custom_ca_certs_file", "{bundle}"], platforms=ALL,
         get=["gcloud", "config", "get-value", "core/custom_ca_certs_file"],
         unset=["gcloud", "config", "unset", "core/custom_ca_certs_file"],
         system_env=["CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"]),
    dict(name="npm / pnpm / Shopify", exes=["npm", "pnpm"], method="cmd",
         cmd=["npm", "config", "set", "cafile", "{bundle}"], platforms=ALL,
         get=["npm", "config", "get", "cafile"], unset=["npm", "config", "delete", "cafile"],
         system_env=["npm_config_cafile"]),
    dict(name="Yarn (Classic 1.x: cafile / Berry 2+: httpsCaFilePath)", exes=["yarn"], method="yarn", platforms=ALL,
         system_env=["npm_config_cafile", "YARN_HTTPS_CA_FILE_PATH"],
         note="Version-dependent. Berry stores the setting in .yarnrc.yml; NODE_EXTRA_CA_CERTS (NodeJS entry) is also needed there"),
    dict(name="Composer", exes=["composer"], method="cmd",
         cmd=["composer", "config", "--global", "cafile", "{bundle}"], platforms=ALL,
         get=["composer", "config", "--global", "cafile"], unset=["composer", "config", "--global", "--unset", "cafile"],
         system_env=["SSL_CERT_FILE"],
         note="Alternative: openssl.cafile in php.ini"),
    dict(name="Conda", exes=["conda"], method="cmd",
         cmd=["conda", "config", "--set", "ssl_verify", "{bundle}"], platforms=ALL,
         get=["conda", "config", "--get", "ssl_verify"], unset=["conda", "config", "--remove-key", "ssl_verify"],
         system_env=["CONDA_SSL_VERIFY"],
         note="Points ssl_verify at the bundle (must contain root + intermediate). Alternative: 'ssl_verify truststore' needs Conda >= 23.9 and Python >= 3.10"),
    dict(name="Ubuntu Livepatch", exes=["canonical-livepatch"], method="cmd",
         cmd=["canonical-livepatch", "config", "ca-certs={bundle}"], platforms=("linux",), needs_root=True, scope="machine"),
    # ---- Java keystore based ----
    dict(name="Java (keystore import)", exes=["keytool"], method="keytool", platforms=ALL, needs_root=True, scope="machine",
         note="Imports the bundle into $JAVA_HOME cacerts. Covers Gradle and Maven."),
    dict(name="Maven (OS trust store alternative)", exes=["mvn"], method="manual", platforms=ALL,
         note="Use -Djavax.net.ssl.trustStoreType (Windows-ROOT / KeychainStore) in MAVEN_OPTS - NOT keyStoreType. Windows-ROOT only sees the current user store; JDK 19+ adds Windows-ROOT-LOCALMACHINE"),
    # ---- OS certificate store ----
    dict(name="Linux OS store (Zypper, VMs)", exes=["update-ca-certificates", "update-ca-trust"], method="linux_store",
         platforms=("linux",), needs_root=True, scope="machine"),
    # ---- tools that rely on the OS store (informational) ----
    dict(name="Volta", exes=["volta"], method="depends", platforms=ALL,
         note="OS-store support is unreliable (open Volta issue: not all system certs are used). Covered by NODE_EXTRA_CA_CERTS from the NodeJS entry"),
    dict(name="NuGet (Windows)", exes=["nuget", "dotnet"], method="os_store", platforms=("win",),
         note="Netskope client installs the cert in the Windows store"),
    dict(name="NuGet (Linux/Mac)", exes=["nuget", "dotnet"], method="linux_store_hint", platforms=("mac", "linux"),
         note="Unconfirmed: NuGet has no SSL_CERT_FILE support (open request); installing the cert into the OS store is the practical fix (see Linux OS store entry)"),
    dict(name="Visual Studio Code", exes=["code"], method="os_store", platforms=ALL,
         note="Embedded Chromium uses the OS store; embedded git uses the Git setting"),
    dict(name="Mercurial", exes=["hg"], method="hgrc", platforms=ALL,
         note="Mercurial does NOT use the OS store on any platform; sets [web] cacerts in the user hgrc"),
    # ---- special cases ----
    dict(name="WinGet", exes=["winget"], method="winget", platforms=("win",), needs_root=True, scope="machine"),
    dict(name="Cargo (Rust)", exes=["cargo"], method="env", var="CARGO_HTTP_CAINFO", platforms=ALL,
         windows_env={"CARGO_HTTP_CHECK_REVOKE": "false"},
         note="Uses CARGO_HTTP_CAINFO; also needs the Git setting. On Windows the revocation check is turned off, because it fails on inspection certificates that carry no revocation address"),
    dict(name="SwiftPM", exes=["swift", "xcodebuild"], method="manual", platforms=("mac",),
         note="Run: xcodebuild -resolvePackageDependencies -scmProvider system (Xcode < 12.5)"),
    # ---- manual / GUI ----
    dict(name="JetBrains IDEs", exes=[], method="manual", platforms=ALL,
         note="Settings > Tools > Server Certificates: import the Netskope Root and Intermediate files (not the old nscacert/nstenantcert names). Only covers the IDE's own connections; Gradle/Maven need the JDK keystore too. On Windows also enable Advanced Settings > Use Windows certificate store for Git"),
    dict(name="Azure Storage Explorer", exes=[], method="manual", platforms=ALL,
         note="Edit > SSL Certificates > Import Certificates: import ALL chain certs (root + intermediate). Known bug: ignored when proxy source is 'System proxy'"),
    dict(name="Android Studio", exes=[], method="manual", platforms=("win", "mac"),
         note="keytool -import the Netskope Root and Intermediate as SEPARATE files with different aliases into the bundled JBR cacerts (default password: changeit). Not verified"),
    dict(name="Kubernetes (kubectl)", exes=["kubectl"], method="manual", platforms=ALL,
         note="No clean fix. Use --insecure-skip-tls-verify or a Certificate Pinned App + steering exception"),
    dict(name="Docker", exes=["docker"], method="manual", platforms=ALL,
         note="Install the certs in the OS store of the Docker host (see Stefano Artioli's guide)"),
    dict(name="Cursor", exes=["cursor"], method="manual", platforms=ALL,
         note="Cursor docs: set NODE_EXTRA_CA_CERTS (done via NodeJS entry). If streaming still fails, set Settings > Network > HTTP Compatibility Mode = HTTP/1.1 (cursor.general.disableHttp2)"),
    dict(name="GitHub Copilot", exes=[], method="manual", platforms=ALL,
         note="Per current GitHub docs Copilot reads the OS trust store (win-ca / mac-ca / OpenSSL paths on Linux) and NODE_EXTRA_CA_CERTS. Verify against the Business/Individual statement in the article"),
    dict(name="Arduino IDE", exes=[], method="manual", platforms=("win",),
         note="Arduino IDE 1.x ONLY: add trustStore options to arduino.l4j.ini. No documented method exists for IDE 2.x"),
    dict(name="Snowflake ODBC", exes=[], method="manual", platforms=("win",),
         note=r"Windows: copy the bundle over the PEM in C:\Program Files\Snowflake ODBC Driver\etc. Linux 3.x: CABundleFile in simba.snowflake.ini. 4.x driver uses sf.odbc.ini"),
]


# ---------------------------------------------------------------- logging
def log(msg, quiet=False):
    line = msg
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    if not quiet:
        print(line)


def read_text(path):
    """Contents of a text file, or "" when it does not exist."""
    if not os.path.exists(path):
        return ""
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        return f.read()


def write_text(path, text):
    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(text)


# ----------------------------------------------------------- finding tools
def find_exe(name):
    """Full path of an executable, or None. On Windows many tools (npm, yarn, gcloud, conda, composer) are .cmd or .bat
    files, which subprocess can only start by their full name."""
    if OS == "win" and not os.path.splitext(name)[1]:
        for ext in (".exe", ".cmd", ".bat", ".com"):
            path = shutil.which(name + ext)
            if path:
                return path
    return shutil.which(name)


TERMINAL_CODES = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def run(cmd, timeout=120, **options):
    """Run a command whose first item is a tool name. Raises OSError when the tool is missing."""
    exe = find_exe(cmd[0])
    if not exe:
        raise FileNotFoundError("%s not found" % cmd[0])
    r = subprocess.run([exe] + list(cmd[1:]), capture_output=True, text=True, errors="replace",
                       stdin=subprocess.DEVNULL, timeout=timeout, **options)
    # some tools send colors and cursor movements even when their output is captured, for example under CI
    r.stdout, r.stderr = TERMINAL_CODES.sub("", r.stdout), TERMINAL_CODES.sub("", r.stderr)
    return r


# ------------------------------------------------------------ bundle utils
def count_certs(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().count("BEGIN CERTIFICATE")
    except OSError:
        return 0


def install_bundle(src):
    """Copy the bundle to the standard Netskope location (falls back to next to the script)."""
    dest_dir = default_bundle_dir()
    try:
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, BUNDLE_NAME)
        if os.path.abspath(src) != os.path.abspath(dest):
            shutil.copyfile(src, dest)
            if OS != "win":
                os.chmod(dest, 0o644)      # every user's tools must be able to read it
        return dest
    except OSError as e:
        log("WARNING: could not install the bundle in %s (%s). The tools will use %s, so do not move or delete it."
            % (dest_dir, e, os.path.abspath(src)))
        return os.path.abspath(src)


# ------------------------------------------------- whose account to configure
_windows_target = None       # profile folder to configure when running as SYSTEM


@functools.lru_cache(maxsize=None)
def is_windows_system():
    """True when running as the Windows SYSTEM account, as MDM agents do."""
    return OS == "win" and "S-1-5-18" in run(["whoami", "/user", "/fo", "csv", "/nh"]).stdout


def is_root():
    return OS != "win" and os.geteuid() == 0


def has_user_profile():
    """False for SYSTEM while nobody is logged in and no --user was given: there are no per-user files to work on."""
    return not is_windows_system() or bool(_windows_target)


def user_profile_dir():
    """The Windows profile folder that per-user files belong in."""
    if is_windows_system():
        if not _windows_target:
            raise OSError("no logged-in user to configure; pass --user NAME")
        return _windows_target
    return os.environ.get("USERPROFILE", os.path.expanduser("~"))


def windows_session_users():
    """DOMAIN\\name of everyone with a Windows session, also over Remote Desktop; sessions in use come first."""
    import ctypes
    from ctypes import wintypes

    class Session(ctypes.Structure):
        _fields_ = [("id", wintypes.DWORD), ("station", wintypes.LPWSTR), ("state", ctypes.c_int)]

    api = ctypes.WinDLL("wtsapi32")
    api.WTSEnumerateSessionsW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                          ctypes.POINTER(ctypes.POINTER(Session)), ctypes.POINTER(wintypes.DWORD)]
    api.WTSQuerySessionInformationW.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
                                                ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD)]
    api.WTSFreeMemory.argtypes, api.WTSFreeMemory.restype = [ctypes.c_void_p], None

    def query(session, what):
        text, size = wintypes.LPWSTR(), wintypes.DWORD()
        if not api.WTSQuerySessionInformationW(None, session, what, ctypes.byref(text), ctypes.byref(size)):
            return ""
        try:
            return text.value or ""
        finally:
            api.WTSFreeMemory(text)

    sessions, count = ctypes.POINTER(Session)(), wintypes.DWORD()
    if not api.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(sessions), ctypes.byref(count)):
        return []
    try:
        states = [(sessions[i].id, sessions[i].state) for i in range(count.value)]
    finally:
        api.WTSFreeMemory(sessions)
    user_name, domain_name, active, disconnected = 5, 7, 0, 4         # WTS_INFO_CLASS and WTS_CONNECTSTATE_CLASS
    return ["%s\\%s" % (query(session, domain_name), query(session, user_name))
            for wanted in (active, disconnected) for session, state in states
            if state == wanted and query(session, user_name)]


def set_windows_target(user=None):
    """Find the profile folder of `user`, or of the logged-in user. Returns it, or None."""
    global _windows_target
    if not user:
        user = next(iter(windows_session_users()), None)
    if not user:
        _windows_target = None
        return None
    script = ("$n = $env:NS_TARGET_USER; if ($n) { $s = (New-Object Security.Principal.NTAccount($n)).Translate("
              "[Security.Principal.SecurityIdentifier]).Value; "
              "(Get-ItemProperty \"HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\$s\")"
              ".ProfileImagePath }")
    env = dict(os.environ, NS_TARGET_USER=user)
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, errors="replace", env=env, timeout=60)
    path = r.stdout.strip()
    _windows_target = path if path and os.path.isdir(path) else None
    return _windows_target


def logged_in_user():
    """macOS/Linux: the person using this machine when the script runs as root, or None."""
    candidates = [os.environ.get("SUDO_USER")]
    try:
        if OS == "mac":
            candidates.append(run(["stat", "-f", "%Su", "/dev/console"]).stdout.strip())
        else:
            candidates += [line.split()[0] for line in run(["who"]).stdout.splitlines() if line.split()]
            if shutil.which("loginctl"):
                rows = [line.split() for line in run(["loginctl", "list-sessions", "--no-legend"]).stdout.splitlines()]
                candidates += [row[2] for row in rows if len(row) > 2 and int(row[1]) >= 1000]
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    import pwd
    for name in candidates:
        try:
            name = pwd.getpwnam(name or "").pw_name
        except KeyError:
            try:
                name = pwd.getpwuid(int(name or "")).pw_name     # `who` of Ubuntu 26.04 prints the user ID
            except (KeyError, ValueError, OverflowError):
                continue
        if name not in ("root", "loginwindow", "_mbsetupuser"):
            return name
    return None


def shell_env(shell, names, flags):
    """Values of some environment variables as the user's own shell sets them. Unset ones are left out."""
    script = "; ".join('printf "\\nNS_ENV %s=%%s\\n" "$%s"' % (name, name) for name in names)
    try:
        r = subprocess.run([shell, flags, script], capture_output=True, text=True, errors="replace",
                           stdin=subprocess.DEVNULL, timeout=20, start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        return {}
    found = [line[len("NS_ENV "):].split("=", 1) for line in r.stdout.splitlines() if line.startswith("NS_ENV ")]
    return {name: value for name, value in found if value}


def run_as_user(user, action):
    """macOS/Linux, running as root: run `action` in a child process that has become `user`, so that settings land in
    that user's home folder and the files belong to them. `action` returns or yields (name, status, detail) rows."""
    import pwd
    account = pwd.getpwnam(user)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(read_fd)
            os.initgroups(user, account.pw_gid)
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
            os.umask(0o022)
            shell = account.pw_shell or "/bin/sh"
            for var in list(os.environ):
                if var.startswith(("SUDO_", "XDG_")):
                    del os.environ[var]
            os.environ.update(HOME=account.pw_dir, USER=user, LOGNAME=user, SHELL=shell)
            os.chdir(account.pw_dir)
            # root's PATH misses Homebrew, nvm, conda and similar, and its JAVA_HOME is not the user's
            os.environ.pop("JAVA_HOME", None)
            # a Linux terminal reads .bashrc on top of what logging in has set; a login shell alone can skip that file
            for flags in ("-lic",) if OS == "mac" else ("-lic", "-ic"):
                own = shell_env(shell, ["PATH", "JAVA_HOME"], flags)
                if own.get("PATH"):
                    os.environ["PATH"] = own["PATH"] + os.pathsep + os.environ.get("PATH", "")
                if own.get("JAVA_HOME"):
                    os.environ["JAVA_HOME"] = own["JAVA_HOME"]
            with os.fdopen(write_fd, "w", encoding="utf-8") as out:
                for row in action():
                    out.write(json.dumps(row) + "\n")
                    out.flush()
            code = 0
        finally:
            os._exit(code)
    os.close(write_fd)
    with os.fdopen(read_fd, "r", encoding="utf-8") as f:
        results = [tuple(json.loads(line)) for line in f]
    if os.waitpid(pid, 0)[1] != 0:
        results.append(("Settings of user %s" % user, "fail", "stopped before the end; the steps above were done"))
    return results


# ------------------------------------------------------- remembering old values
def state_file():
    """Where the values that were there before are kept, for --uninstall: in the account they belong to, or next to the
    bundle for the machine-wide settings that Windows' SYSTEM account makes."""
    if is_windows_system():
        return os.path.join(default_bundle_dir(), "ns_tools_state.json")
    return os.path.join(user_profile_dir() if OS == "win" else os.path.expanduser("~"), ".netskope-dev-tools.json")


def load_state():
    try:
        with open(state_file(), encoding="utf-8") as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    path = state_file()
    if not state:
        if os.path.exists(path):
            os.unlink(path)
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def is_ours(value, record):
    """Whether a setting still holds what this script recorded writing. A file name alone proves nothing: people also
    point tools at a netskope-cert-bundle.pem of their own."""
    return bool(record) and same_value(value, record.get("applied"))


def same_value(a, b):
    """Whether two settings are equal, or are two spellings of one path."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return a == b or os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


def remember(key, current, applied, **extra):
    """Call before changing a setting. Keeps the value from before the script's first change, however often it runs."""
    state = load_state()
    record = state.get(key)
    if is_ours(current, record):
        state[key] = dict(record, applied=applied)
    else:
        state[key] = dict(previous=current, applied=applied, **extra)
    try:
        save_state(state)
    except OSError as e:
        log("WARNING: could not save the previous value of %s (%s); --uninstall will not restore it" % (key, e))


def tool_setting(tool):
    """(get, set, unset) commands of a tool configured through its own CLI, with {value} for the value."""
    if tool["method"] == "yarn":
        major = yarn_major()
        if major is None:
            raise ValueError("could not determine yarn version")
        if major < 2:
            return (["yarn", "config", "get", "cafile"], ["yarn", "config", "set", "cafile", "{value}"],
                    ["yarn", "config", "delete", "cafile"])
        # without --home, Berry writes to the project in the current directory instead of the user's own config
        return (["yarn", "config", "get", "httpsCaFilePath"],
                ["yarn", "config", "set", "--home", "httpsCaFilePath", "{value}"],
                ["yarn", "config", "unset", "--home", "httpsCaFilePath"])
    return tool.get("get"), [arg.replace("{bundle}", "{value}") for arg in tool["cmd"]], tool.get("unset")


def setting_key(tool, get):
    return "tool:%s:%s" % (tool["name"], get[-1])


def read_setting(tool, get):
    """The tool's own stored value, or None. Environment variables that would hide it are left out."""
    hidden = {name.lower() for name in tool.get("system_env", [])}
    env = {k: v for k, v in os.environ.items() if k.lower() not in hidden}
    r = run(get, env=env, cwd=os.path.expanduser("~"))
    lines = r.stdout.strip().splitlines()
    value = lines[-1].strip() if r.returncode == 0 and lines else ""
    if value.startswith("--set "):                       # conda answers "--set ssl_verify VALUE"
        value = value.split(None, 2)[2]
    return None if value in ("", "null", "undefined", "(unset)") else value


def windows_env(name, machine):
    """(value, type) of a stored Windows environment variable, or None."""
    import winreg
    hive, key = _windows_env_key(machine)
    with winreg.OpenKey(hive, key) as k:
        try:
            return winreg.QueryValueEx(k, name)
        except OSError:
            return None


def _windows_env_key(machine):
    import winreg
    if machine:
        return winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
    return winreg.HKEY_CURRENT_USER, "Environment"


# ----------------------------------------------------------------- setters
PROFILE_MARKERS = "# >>> netskope-dev-tools >>>", "# <<< netskope-dev-tools <<<"


def shell_profiles():
    names = ["~/.zshrc"] if OS == "mac" else ["~/.bashrc", "~/.zshrc"]
    return [os.path.expanduser(name) for name in names]


def env_names():
    """Every environment variable that the script may set."""
    names = {"NODE_USE_SYSTEM_CA"}
    for t in TOOLS:
        names.update([t["var"]] if t.get("var") else [], t.get("windows_env", {}), t.get("system_env", []))
    return sorted(names)


def set_env(var, value):
    """Persistently set an environment variable for the current user, or for the whole machine when Windows runs
    the script as SYSTEM (SYSTEM's own user variables are never seen by the people who use the machine)."""
    if OS == "win":
        old = windows_env(var, is_windows_system())
        remember("env:" + var, old[0] if old else None, value, type=old[1] if old else None)
    os.environ[var] = value
    if OS == "win":
        r = run(["setx", var, value] + (["/M"] if is_windows_system() else []))
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    # mac / linux: append to a managed block in the shell profile
    marker_start, marker_end = PROFILE_MARKERS
    profiles = shell_profiles()
    ok = False
    for prof in profiles:
        if OS == "linux" and prof.endswith(".zshrc") and not os.path.exists(prof):
            continue
        try:
            text = read_text(prof)
            block = ""
            if marker_start in text:
                pre, rest = text.split(marker_start, 1)
                body, post = rest.split(marker_end, 1) if marker_end in rest else (rest, "")
                lines = [l for l in body.strip().splitlines() if not l.startswith("export %s=" % var)]
                lines.append('export %s="%s"' % (var, value))
                block = marker_start + "\n" + "\n".join(lines) + "\n" + marker_end
                text = pre + block + post
            else:
                block = "\n" + marker_start + "\n" + 'export %s="%s"' % (var, value) + "\n" + marker_end + "\n"
                text += block
            write_text(prof, text)
            ok = True
        except OSError as e:
            return False, str(e)
    return ok, "profile updated"


def run_cmd(tool, bundle):
    if not find_exe(tool["cmd"][0]):
        return False, "%s not found" % tool["cmd"][0]
    get, set_, _ = tool_setting(tool)
    if get:
        remember(setting_key(tool, get), read_setting(tool, get), bundle)
    r = run([arg.replace("{value}", bundle) for arg in set_])
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def write_curlrc():
    path = os.path.join(user_profile_dir(), ".curlrc")
    try:
        existing = read_text(path)
        created = not os.path.exists(path)
        add = ""
        for line in ("--ca-native", "--ssl-revoke-best-effort"):
            if line not in existing:
                add += line + "\n"
        if add:
            state = load_state()
            before = state.get("curlrc:" + path, {})
            state["curlrc:" + path] = dict(lines=before.get("lines", []) + add.split(), created=before.get("created", created))
            save_state(state)
            with open(path, "a") as f:
                f.write(("\n" if existing and not existing.endswith("\n") else "") + add)
        return True, path
    except OSError as e:
        return False, str(e)


def split_pem(path, limit=None):
    """Return a list of individual PEM certificate blocks from a bundle."""
    text = read_text(path)
    blocks, cur, inside = [], [], False
    for line in text.splitlines():
        if "BEGIN CERTIFICATE" in line:
            inside, cur = True, [line]
        elif inside:
            cur.append(line)
            if "END CERTIFICATE" in line:
                blocks.append("\n".join(cur) + "\n")
                inside = False
                if limit and len(blocks) >= limit:
                    break
    return blocks


def netskope_certs(bundle):
    """The Netskope Intermediate and Root: by convention the first two certificates of the bundle."""
    certs = split_pem(bundle, limit=2)
    if len(certs) < 2:
        raise ValueError("bundle has fewer than 2 certificates")
    return list(zip(("netskope-intermediate", "netskope-root"), certs))


def same_cert(pem_a, pem_b):
    try:
        return ssl.PEM_cert_to_DER_cert(pem_a.strip()) == ssl.PEM_cert_to_DER_cert(pem_b.strip())
    except ValueError:
        return False


NO_KEYTOOL = "keytool not found"


def java_keytool():
    """A function that runs keytool on the right keystore, or None when Java is not installed."""
    java_home = os.environ.get("JAVA_HOME")
    keytool = find_exe("keytool") or (os.path.join(java_home, "bin", "keytool") if java_home else None)
    if not keytool:
        return None
    # -cacerts (Java 9+) targets the default keystore; prefer the JAVA_HOME one when it is there
    store = ["-storepass", "changeit"]
    if java_home and os.path.exists(os.path.join(java_home, "lib", "security", "cacerts")):
        store += ["-keystore", os.path.join(java_home, "lib", "security", "cacerts")]
    else:
        store += ["-cacerts"]
    return lambda *args: subprocess.run([keytool] + list(args) + store, capture_output=True, text=True, errors="replace")


def java_installations():
    """(keystore, function that runs its keytool on it) of $JAVA_HOME and of the java on PATH. Asks java itself where it
    lives, because the command can be a wrapper, as with jenv, asdf or mise."""
    found = {}
    java_home = os.environ.get("JAVA_HOME")
    for java in (os.path.join(java_home, "bin", "java") if java_home else None, find_exe("java")):
        if not java or not os.path.exists(java):
            continue
        try:
            r = subprocess.run([java, "-XshowSettings:properties", "-version"], capture_output=True, text=True,
                               errors="replace", stdin=subprocess.DEVNULL, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        home = re.search(r"^\s*java\.home = (.+?)\s*$", r.stdout + r.stderr, re.M)
        if not home:
            continue
        store = os.path.realpath(os.path.join(home.group(1), "lib", "security", "cacerts"))
        keytool = os.path.join(home.group(1), "bin", "keytool")
        if os.path.exists(store) and os.path.exists(keytool):
            found.setdefault(store, keytool)
    return [(store, lambda *args, keytool=keytool, store=store: subprocess.run(
        [keytool] + list(args) + ["-storepass", "changeit", "-keystore", store],
        capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL)) for store, keytool in found.items()]


USER_JAVA = "Java (the user's own)"


def java_import_for_user(bundle):
    """Running as the user after root's own import: yield a row for each Java of theirs that root's import did not reach,
    for example one from SDKMAN. Never run this as root, because the user can replace these programs."""
    for store, call in java_installations():
        if os.access(store, os.W_OK):
            ok, detail = java_import(bundle, call)
            yield USER_JAVA, "ok" if ok else "fail", "%s: %s" % (store, detail)
        elif not all(same_cert(java_stored(call, alias) or "", pem) for alias, pem in netskope_certs(bundle)):
            yield USER_JAVA, "manual", "%s belongs to another account; import the certificates there by hand" % store


def java_stored(call, alias):
    """PEM text of the certificate stored under an alias, or None."""
    r = call("-exportcert", "-rfc", "-alias", alias)
    return r.stdout[r.stdout.index("-----BEGIN"):] if r.returncode == 0 and "-----BEGIN" in r.stdout else None


def java_import(bundle, call=None):
    """keytool imports a single certificate per call, so import only the Netskope Intermediate and Root.
    A certificate already stored under the same alias is replaced when it differs (tenant CA rotation)."""
    call = call or java_keytool()
    if not call:
        return False, NO_KEYTOOL

    def import_cert(alias, pem):
        fd, tmp = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(pem)
            return call("-importcert", "-noprompt", "-trustcacerts", "-alias", alias, "-file", tmp)
        finally:
            os.unlink(tmp)

    msgs, ok_all = [], True
    for alias, pem in netskope_certs(bundle):
        old_pem = java_stored(call, alias)
        if old_pem and same_cert(old_pem, pem):
            msgs.append("%s: already present" % alias)
            continue
        if old_pem:
            r = call("-delete", "-alias", alias)
            if r.returncode != 0:
                ok_all = False
                msgs.append("%s: could not replace the old certificate: %s" % (alias, (r.stdout + r.stderr).strip()[-120:]))
                continue
        r = import_cert(alias, pem)
        if r.returncode == 0:
            msgs.append("%s: %s" % (alias, "replaced" if old_pem else "ok"))
        else:
            ok_all = False
            msgs.append("%s: %s" % (alias, (r.stdout + r.stderr).strip()[-120:]))
            if old_pem:
                import_cert(alias, old_pem)
    return ok_all, "; ".join(msgs)


def fresh(update):
    """The update command for when certificates were removed or replaced. Without --fresh, Debian's tool only looks at which
    names are new, so it keeps links to deleted certificates and leaves the old ones in its copy for Java."""
    return ["update-ca-certificates", "--fresh"] if update[0] == "update-ca-certificates" else update


def linux_store_links():
    """Links that Debian's update tool makes to the Netskope certificates and can leave behind."""
    return [path for path in ("/etc/ssl/certs/netskope-intermediate.pem", "/etc/ssl/certs/netskope-root.pem")
            if os.path.islink(path)]


def linux_store():
    """(folder, file extension, update command) of the OS certificate store."""
    if shutil.which("update-ca-certificates"):
        return "/usr/local/share/ca-certificates", ".crt", ["update-ca-certificates"]
    if shutil.which("update-ca-trust"):
        return "/etc/pki/ca-trust/source/anchors", ".pem", ["update-ca-trust"]
    return None, None, None


def linux_store_install(bundle):
    """Add the Netskope Intermediate and Root as one file each: the update tools expect a single certificate per file,
    and the public CAs of the bundle are already in the OS store."""
    dest_dir, ext, cmd = linux_store()
    if not dest_dir:
        return False, "no update-ca tool found"
    try:
        for name, pem in netskope_certs(bundle):
            dest = os.path.join(dest_dir, name + ext)
            if (os.path.exists(dest) or linux_store_links()) and not same_cert(read_text(dest), pem):
                cmd = fresh(cmd)
            with open(dest, "w", encoding="ascii") as f:
                f.write(pem)
            os.chmod(dest, 0o644)
        old = os.path.join(dest_dir, "netskope-cert-bundle" + ext)     # written by earlier versions
        if os.path.exists(old):
            os.unlink(old)
    except OSError as e:
        return False, "need root: %s" % e
    r = run(cmd)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


WINGET_SETTING = "BypassCertificatePinningForMicrosoftStore"
WINGET_POLICY_KEY = r"HKLM\Software\Policies\Microsoft\Windows\AppInstaller"


def winget_setting():
    """Whether winget's admin setting is on, or None when winget cannot say."""
    try:
        return bool(json.loads(run(["winget", "settings", "export"]).stdout)["adminSettings"].get(WINGET_SETTING))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return None


def winget_policy():
    """The group-policy value ("0x1"), or None when it is not set."""
    try:
        r = run(["reg", "query", WINGET_POLICY_KEY, "/v", "Enable" + WINGET_SETTING])
        return r.stdout.split()[-1] if r.returncode == 0 and r.stdout.split() else None
    except (OSError, subprocess.SubprocessError):
        return None


def winget_bypass():
    """Preferred: the supported winget admin setting. Fallback: the group-policy registry value."""
    state = load_state()
    if "winget" not in state:
        state["winget"] = dict(enabled=winget_setting(), policy=winget_policy())
        save_state(state)
    if find_exe("winget"):
        r = run(["winget", "settings", "--enable", WINGET_SETTING])
        if r.returncode == 0:
            return True, "winget admin setting enabled"
    r = run(["reg", "add", WINGET_POLICY_KEY, "/v", "Enable" + WINGET_SETTING, "/t", "REG_DWORD", "/d", "1", "/f"])
    return r.returncode == 0, (r.stdout + r.stderr).strip()



def yarn_major():
    """Return the major version of the installed yarn, or None."""
    try:
        r = run(["yarn", "--version"], timeout=30)
        return int(r.stdout.strip().split(".")[0])
    except Exception:
        return None


def yarn_configure(tool, bundle):
    """Yarn Classic (1.x) uses 'cafile'; Yarn Berry (2+) uses 'httpsCaFilePath'."""
    major = yarn_major()
    if major is None:
        return False, "could not determine yarn version"
    get, set_, _ = tool_setting(tool)
    key, current = setting_key(tool, get), read_setting(tool, get)
    state = load_state()
    if major < 2 and key not in state and any(k.endswith(":cafile") and is_ours(current, r) for k, r in state.items()):
        current = None                # Yarn 1 only repeats npm's setting, which this script has just made
    remember(key, current, bundle)
    r = run([arg.replace("{value}", bundle) for arg in set_], timeout=60)
    detail = "yarn %d: set %s" % (major, get[-1])
    if major >= 2:
        detail += " (also relies on NODE_EXTRA_CA_CERTS)"
    return r.returncode == 0, detail + (" - " + (r.stdout + r.stderr).strip() if r.returncode else "")


def hgrc_path():
    return os.path.join(user_profile_dir(), "mercurial.ini") if OS == "win" else os.path.expanduser("~/.hgrc")


def hgrc_value(text):
    """The cacerts value of the [web] section, or None."""
    in_web = False
    for line in text.splitlines():
        if line.strip().startswith("["):
            in_web = line.strip().lower() == "[web]"
        elif in_web and line.strip().lower().startswith("cacerts") and "=" in line:
            return line.split("=", 1)[1].strip()
    return None


def hgrc_configure(bundle):
    """Mercurial reads web.cacerts from hgrc on every OS (it ignores the OS store)."""
    path = hgrc_path()
    try:
        remember("hgrc:" + path, hgrc_value(read_text(path)), bundle)
        text = read_text(path)
        lines = text.splitlines()
        out, in_web, done = [], False, False
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("["):
                if in_web and not done:
                    out.append("cacerts = %s" % bundle)
                    done = True
                in_web = stripped.lower() == "[web]"
            elif in_web and stripped.lower().startswith("cacerts"):
                line = "cacerts = %s" % bundle
                done = True
            out.append(line)
        if in_web and not done:
            out.append("cacerts = %s" % bundle)
            done = True
        if not done:
            out += ["", "[web]", "cacerts = %s" % bundle]
        write_text(path, "\n".join(out) + "\n")
        return True, "web.cacerts set in %s" % path
    except OSError as e:
        return False, str(e)


def node_version():
    """Return (major, minor) of the installed Node.js, or None."""
    try:
        r = run(["node", "--version"], timeout=30)
        parts = r.stdout.strip().lstrip("v").split(".")
        return int(parts[0]), int(parts[1])
    except Exception:
        return None


def node_supports_system_ca_env(ver):
    """NODE_USE_SYSTEM_CA documented from 22.19 (22.x line) and 24.6 (24.x line); any newer major also has it."""
    if ver is None:
        return False
    major, minor = ver
    if major == 22:
        return minor >= 19
    if major == 24:
        return minor >= 6
    return major > 24


def node_sysca_configure(bundle):
    ver = node_version()
    if ver is None:
        return False, "could not determine Node.js version"
    label = "%d.%d" % ver
    if not node_supports_system_ca_env(ver):
        return True, "skipped: Node %s does not support NODE_USE_SYSTEM_CA (needs 22.19+ or 24.6+); NODE_EXTRA_CA_CERTS still applies" % label
    ok, d = set_env("NODE_USE_SYSTEM_CA", "1")
    return ok, "Node %s: NODE_USE_SYSTEM_CA=1 (%s)" % (label, d)

# ------------------------------------------------------------- dispatcher
def apply_tool(tool, bundle):
    """Apply one tool entry. Returns (status, detail). status: ok / fail / manual / info"""
    try:
        return _apply_tool(tool, bundle)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        return "fail", str(e)


def _apply_tool(tool, bundle):
    m = tool["method"]
    if is_windows_system() and tool.get("system_env"):
        # The tool's own CLI would write to SYSTEM's profile. Its environment variables work for every user.
        results = [set_env(var, bundle) for var in tool["system_env"]]
        return ("ok" if all(ok for ok, _ in results) else "fail"), "machine-wide " + ", ".join(tool["system_env"])
    if m == "env":
        ok, d = set_env(tool["var"], bundle)
        for var, value in (tool.get("windows_env", {}) if OS == "win" else {}).items():
            extra_ok, extra = set_env(var, value)
            ok, d = ok and extra_ok, "%s; %s=%s %s" % (d, var, value, extra)
    elif m == "cmd":
        ok, d = run_cmd(tool, bundle)
    elif m == "curlrc":
        ok, d = write_curlrc()
    elif m == "keytool":
        ok, d = java_import(bundle)
    elif m == "linux_store":
        ok, d = linux_store_install(bundle)
    elif m == "winget":
        ok, d = winget_bypass()
    elif m == "node_sysca":
        ok, d = node_sysca_configure(bundle)
    elif m == "yarn":
        ok, d = yarn_configure(tool, bundle)
    elif m == "hgrc":
        ok, d = hgrc_configure(bundle)
    elif m in ("depends", "linux_store_hint"):
        return "info", tool.get("note", "")
    elif m == "manual":
        return "manual", tool.get("note", "")
    elif m == "os_store":
        return "info", tool.get("note", "Uses the OS certificate store")
    else:
        return "fail", "unknown method %s" % m
    return ("ok" if ok else "fail"), d


def apply_tools(tools, bundle, user=None):
    """Apply several tools and return a list of (name, status, detail). With `user` (macOS/Linux, running as root),
    only the machine-wide steps run as root and the others run as that user."""
    if not user:
        return [(t["name"],) + apply_tool(t, bundle) for t in tools]
    machine, per_user = by_scope(tools)
    results = [(t["name"],) + apply_tool(t, bundle) for t in machine]
    java = [t["name"] for t in machine if t["method"] == "keytool"]

    def personal():
        for t in per_user:
            yield (t["name"],) + apply_tool(t, bundle)
        if java:
            for row in java_import_for_user(bundle):
                yield row
    if per_user or java:
        rows = run_as_user(user, personal)
        if any(row[0] == USER_JAVA for row in rows):       # then it does not matter that root has no Java
            results = [row for row in results if row[0] not in java or row[2] != NO_KEYTOOL]
        results += rows
    return results


def by_scope(tools):
    """(tools that change the machine, tools that change one user's account)"""
    return ([t for t in tools if t.get("scope") == "machine"], [t for t in tools if t.get("scope") != "machine"])


def tools_for_this_os():
    return [t for t in TOOLS if OS in t["platforms"]]


def detect(tool):
    """True if any of the tool's executables is on PATH."""
    return any(find_exe(e) for e in tool.get("exes", []))
