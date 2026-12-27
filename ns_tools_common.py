"""
ns_tools_common.py - shared definitions for the Netskope dev-tools SSL helper.

Each tool entry describes:
  exes, find : how to find the tool: names of executables, or the name of a function here that lists where it is
  old_names : what the entry was called in saved configurations of earlier versions
  method   : how to configure it
               env      -> set an environment variable to the bundle path
               cmd      -> run a command that takes the bundle path
               node_sysca -> sets NODE_USE_SYSTEM_CA=1, only if the installed Node supports it
               yarn     -> version-aware (Yarn Classic: cafile, Yarn Berry: httpsCaFilePath)
               hgrc     -> writes [web] cacerts into the user's Mercurial config
               manual   -> cannot be automated, show instructions
               os_store -> relies on the OS certificate store (no action here)
               depends  -> covered by another tool's configuration
               jetbrains, gradle_user, storage_explorer, arduino, snowflake
                        -> the files or registry values of a desktop application; see "desktop applications" below
  platforms: which OSes the entry applies to (win / mac / linux)
  scope    : "machine" for steps that change the whole machine; everything else belongs to one user's account
  windows_env: further variables an "env" entry needs on Windows
  get, unset : commands that read and remove the setting that "cmd" writes (used by --uninstall)
  system_env : variables set machine-wide instead, when Windows runs the script as SYSTEM

Based on the "SSL Inspection - Development Tools / CLI Tools" Confluence article.
"""
import functools, glob, hashlib, json, os, platform, re, shutil, ssl, struct, subprocess, sys, tempfile, time

SCRIPT_DIR = os.path.dirname(os.path.abspath(sys.argv[0] if sys.argv and sys.argv[0] else __file__))
CONFIG_FILE = os.path.join(SCRIPT_DIR, "ns_tools_config.json")
LOG_FILE = os.path.join(SCRIPT_DIR, "ns_tools.log")
BUNDLE_NAME = "netskope-cert-bundle.pem"
BUNDLE_LOCAL = os.path.join(SCRIPT_DIR, BUNDLE_NAME)
OTHER_BUNDLE_NAME = "netskope-cert-bundle-tools.pem"      # used when somebody else's file already has the usual name
BUNDLE_RECORD = "ns_tools_bundle.json"                    # next to the bundle: the checksum of what this script wrote


def current_os():
    s = platform.system().lower()
    if s.startswith("win"):
        return "win"
    if s == "darwin":
        return "mac"
    return "linux"


OS = current_os()


# The machine's shared folder for the bundle. Not one of the Netskope Client's own folders: recent versions protect them.
MACHINE_BUNDLE_DIR = r"C:\Netskope" if OS == "win" else "/opt/netskope"
# where earlier versions of this script put it
EARLIER_BUNDLE_DIR = {"win": r"C:\ProgramData\Netskope\STAgent\download",
                      "mac": "/Library/Application Support/Netskope/STAgent/data"}.get(OS)


def default_bundle_dir():
    """Where this run installs the bundle: with administrator or root rights in the machine's shared folder, else in the
    user's home folder, because whoever can change the bundle decides which certificates everybody's tools trust.
    Set NS_BUNDLE_DIR to override (useful for testing or custom layouts)."""
    return os.environ.get("NS_BUNDLE_DIR") or (MACHINE_BUNDLE_DIR if is_admin() else own_bundle_dir())


def own_bundle_dir():
    return os.path.join(os.environ.get("USERPROFILE") or os.path.expanduser("~") if OS == "win" else os.path.expanduser("~"),
                        ".netskope-dev-tools")


def bundle_paths():
    """Every place where this script may have installed the bundle, also in an earlier version."""
    folders = [os.environ["NS_BUNDLE_DIR"]] if os.environ.get("NS_BUNDLE_DIR") else [
        folder for folder in (MACHINE_BUNDLE_DIR, own_bundle_dir(), EARLIER_BUNDLE_DIR) if folder]
    return [os.path.join(folder, name) for folder in folders for name in (BUNDLE_NAME, OTHER_BUNDLE_NAME)]


def installed_bundle():
    """The bundle that was installed last, or the one next to the script when there is none that can be read."""
    found = [path for path in bundle_paths() if count_certs(path)]
    return max(found, key=os.path.getmtime) if found else BUNDLE_LOCAL


ALL = ("win", "mac", "linux")

# name, detect(exes, paths), method, extra, platforms
TOOLS = [
    # ---- environment-variable based tools ----
    dict(name="OpenSSL / Ruby / Go / GLab / svn / Fastlane", exes=["openssl", "ruby", "go", "glab", "svn", "fastlane"],
         method="env", var="SSL_CERT_FILE", platforms=ALL,
         note="On Windows and macOS, programs built with Go 1.26 or older (GLab may be one) ignore SSL_CERT_FILE and read only the OS store"),
    dict(name="cURL", old_names=["cURL / Yum / pip (libcurl)"], exes=["curl"], method="env", var="SSL_CERT_FILE", platforms=("mac", "linux"),
         note="Shares SSL_CERT_FILE with OpenSSL"),
    dict(name="cURL (Windows)", exes=["curl"], method="curlrc", platforms=("win",)),
    dict(name="Git", exes=["git"], method="env", var="GIT_SSL_CAINFO", platforms=ALL,
         note="Git for Windows set to the schannel backend ignores this and reads the Windows store, where the Netskope client installs its certificate"),
    dict(name="Python Requests / Azure CLI / pip / oci-cli", old_names=["Python Requests / Azure CLI / pip / oci-cli / OpenAI(py)"],
         exes=["python", "python3", "pip", "pip3", "az", "oci"],
         method="env", var="REQUESTS_CA_BUNDLE", platforms=ALL,
         note="Python 3.13+ enables strict X.509 checks; an older tenant CA without Authority Key Identifier fails with 'Missing Authority Key Identifier' even with the bundle set"),
    dict(name="OpenAI for Python", exes=["python", "python3"], method="env", var="SSL_CERT_FILE", platforms=ALL,
         note="The OpenAI library reads SSL_CERT_FILE and ignores REQUESTS_CA_BUNDLE. Recent versions also trust the OS store"),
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
    dict(name="Linux OS store (Zypper, Yum, DNF, Docker, VMs)", old_names=["Linux OS store (Zypper, VMs)"], exes=["update-ca-certificates", "update-ca-trust"], method="linux_store",
         platforms=("linux",), needs_root=True, scope="machine"),
    # ---- tools that rely on the OS store (informational) ----
    dict(name="Volta", exes=["volta"], method="depends", platforms=ALL,
         note="OS-store support is unreliable (open Volta issue: not all system certs are used). Covered by NODE_EXTRA_CA_CERTS from the NodeJS entry"),
    dict(name="NuGet (Windows)", exes=["nuget", "dotnet"], method="os_store", platforms=("win",),
         note="Netskope client installs the cert in the Windows store"),
    dict(name="NuGet (Linux)", old_names=["NuGet (Linux/Mac)"], exes=["dotnet", "nuget"], method="env", var="SSL_CERT_FILE",
         platforms=("linux",), note=".NET on Linux finds its trusted certificates the way OpenSSL does. If a build still fails, run: dotnet build-server shutdown"),
    dict(name="NuGet (Mac)", old_names=["NuGet (Linux/Mac)"], exes=["dotnet", "nuget"], method="os_store", platforms=("mac",),
         note=".NET on macOS uses the keychain, where the Netskope client installs its certificate"),
    dict(name="Visual Studio Code", exes=["code"], method="os_store", platforms=ALL,
         note="Embedded Chromium uses the OS store; embedded git uses the Git setting"),
    dict(name="Mercurial", exes=["hg"], method="hgrc", platforms=ALL,
         note="Mercurial does NOT use the OS store on any platform; sets [web] cacerts in the user hgrc"),
    # ---- special cases ----
    dict(name="WinGet", exes=["winget"], method="winget", platforms=("win",), needs_root=True, scope="machine"),
    dict(name="Cargo (Rust)", exes=["cargo"], method="env", var="CARGO_HTTP_CAINFO", platforms=ALL,
         windows_env={"CARGO_HTTP_CHECK_REVOKE": "false"},
         note="Uses CARGO_HTTP_CAINFO; also needs the Git setting. On Windows the revocation check is turned off, because it fails on inspection certificates that carry no revocation address"),
    dict(name="SwiftPM", exes=["swift", "xcodebuild"], method="depends", platforms=("mac",),
         note="Fetches packages with Git, so the Git entry covers it. Xcode older than 12.5 also needs: xcodebuild -resolvePackageDependencies -scmProvider system"),
    dict(name="Sourcetree", exes=[], find="sourcetree_apps", method="cmd", platforms=("mac",),
         cmd=["git", "config", "--global", "http.sslCAInfo", "{bundle}"], get=["git", "config", "--global", "http.sslCAInfo"],
         unset=["git", "config", "--global", "--unset", "http.sslCAInfo"],
         note="Applications started from the Dock do not see the shell's variables, so Git's own configuration is used"),
    # ---- desktop applications ----
    dict(name="JetBrains IDEs", exes=[], find="jetbrains_configs", method="jetbrains", platforms=ALL,
         note="Adds the certificates to the IDE's own list (Settings > Tools > Server Certificates), also for Android Studio. Restart the IDE. On Windows also enable Advanced Settings > Use Windows certificate store for Git"),
    dict(name="Android Studio (Gradle)", old_names=["Android Studio"], exes=[], find="android_studios", method="gradle_user", platforms=ALL,
         note="Points Gradle at a trust store made from the bundle, in gradle.properties of the user's Gradle folder"),
    dict(name="Azure Storage Explorer", exes=[], find="storage_explorer_configs", method="storage_explorer", platforms=ALL,
         note="Known bug: imported certificates can be ignored when the proxy source is 'System proxy', and the application switches to that by itself after a certificate error. If it was started behind Netskope before, check Edit > Configure Proxy. Restart the application"),
    dict(name="Arduino IDE 1.x", old_names=["Arduino IDE"], exes=[], find="arduino_folders", method="arduino", platforms=("win",),
         needs_root=True, scope="machine", note="Makes the IDE use the Windows store. No documented method exists for IDE 2.x"),
    dict(name="Snowflake ODBC", exes=[], find="snowflake_settings", method="snowflake", platforms=("win", "linux"), needs_root=True,
         scope="machine", note="Driver 3.x. Version 4 reads the OS store"),
    # ---- manual / GUI ----
    dict(name="Kubernetes (kubectl)", exes=["kubectl"], method="manual", platforms=ALL,
         note="No clean fix. Use --insecure-skip-tls-verify or a Certificate Pinned App + steering exception"),
    dict(name="Docker (Linux)", old_names=["Docker"], exes=["docker"], method="depends", platforms=("linux",),
         note="Covered by the Linux OS store entry, once Docker has been restarted. Images need the certificates inside them, see Docker's documentation"),
    dict(name="Docker (Windows/Mac)", old_names=["Docker"], exes=["docker"], method="os_store", platforms=("win", "mac"),
         note="Docker Desktop uses the OS store, where the Netskope client installs its certificate. Images need the certificates inside them, see Docker's documentation"),
    dict(name="Cursor", exes=["cursor"], method="manual", platforms=ALL,
         note="Cursor asks to leave its domains out of SSL inspection, because it pins some certificates: add a steering exception for *.cursor.sh and *.cursor.com. NODE_EXTRA_CA_CERTS (NodeJS entry) covers the extensions that use Node"),
    dict(name="GitHub Copilot", exes=[], method="manual", platforms=ALL,
         note="Reads the OS store, where the Netskope client installs its certificate. On Linux, use the Linux OS store entry"),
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


def line_ending(path):
    """The line ending that a file uses, or the system's own when it has none yet."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return os.linesep
    windows = data.count(b"\r\n")
    return os.linesep if b"\n" not in data else "\r\n" if windows * 2 > data.count(b"\n") else "\n"


def write_text(path, text):
    """Write a text file, keeping the line ending it already has: read_text() turns every kind into \\n."""
    ending = line_ending(path)
    with open(path, "w", encoding="utf-8", errors="surrogateescape", newline=ending) as f:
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


def _admin_only(path):
    """Let only administrators change a file or folder, and everybody read it. Raises OSError when that fails."""
    folder = os.path.isdir(path)
    if OS != "win":
        os.chown(path, 0, 0)
        os.chmod(path, 0o755 if folder else 0o644)
        return
    administrators, system, users = "*S-1-5-32-544", "*S-1-5-18", "*S-1-5-32-545"         # the names are translated
    steps = [["/setowner", administrators], ["/reset"]]        # /reset drops what was granted to anyone by name
    if folder:
        steps.append(["/inheritance:r", "/grant:r"] + [who + ":(OI)(CI)" + right for who, right in (
            (administrators, "F"), (system, "F"), (users, "RX"))])
    for step in steps:
        r = run(["icacls", path] + step)
        if r.returncode:
            raise OSError("icacls: " + (r.stdout + r.stderr).strip()[-200:])


def _protect_machine_folder(folder):
    """Ordinary users may create folders on C:, so the folder can be there already and belong to one of them."""
    # following a link could change the rights of, or write to, any folder that the maker of the link chose
    linked = os.path.normcase(os.path.realpath(folder)) != os.path.normcase(folder) if OS == "win" else os.path.islink(folder)
    if linked:
        raise OSError("%s is a link to another folder" % folder)
    _admin_only(folder)


def _write_new(path, data):
    """Write a file under a temporary name and move it into place, so that it never keeps the owner, the rights or the
    link of a file that was there before, and no tool reads half of it."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        if OS != "win":
            os.chmod(tmp, 0o644)           # every user's tools must be able to read it
        os.replace(tmp, path)
    except OSError:
        os.unlink(tmp)
        raise


def _checksum(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _bundle_target(folder):
    """The path to write the bundle to. People also keep a netskope-cert-bundle.pem of their own, for example in
    C:\\Netskope, and point tools at it; that one is left alone."""
    usual, other = os.path.join(folder, BUNDLE_NAME), os.path.join(folder, OTHER_BUNDLE_NAME)
    if os.path.exists(other):
        return other
    if not os.path.lexists(usual):
        return usual
    try:
        with open(os.path.join(folder, BUNDLE_RECORD), encoding="utf-8") as f:
            if json.load(f).get("sha256") == _checksum(usual):
                return usual
    except (OSError, ValueError, AttributeError):
        pass
    if OS == "linux" and folder == MACHINE_BUNDLE_DIR and not os.path.exists(usual + ".old"):
        # Earlier versions used this folder too and kept no record. Other users' tools may point at the file, so it has to
        # stay up to date; in case it was not this script's, a copy is kept.
        shutil.copyfile(usual, usual + ".old")
        log("%s was replaced; the earlier file is kept as %s.old" % (usual, usual))
        return usual
    log("%s was not made by this script and is left alone; using %s" % (usual, other))
    return other


def install_bundle(src):
    """Copy the bundle to default_bundle_dir(). If that is impossible, the tools use the file where it is."""
    dest_dir = default_bundle_dir()
    try:
        os.makedirs(dest_dir, exist_ok=True)
        shared = dest_dir == MACHINE_BUNDLE_DIR and is_admin()
        if shared:
            _protect_machine_folder(dest_dir)
        if same_value(os.path.abspath(src), os.path.abspath(os.path.join(dest_dir, os.path.basename(src)))):
            if shared:
                _admin_only(src)
            return os.path.abspath(src)
        with open(src, "rb") as f:
            data = f.read()
        dest = _bundle_target(dest_dir)
        _write_new(dest, data)
        if shared:
            _admin_only(dest)              # on Windows a new file can belong to the person instead of to Administrators
        if os.path.basename(dest) == BUNDLE_NAME:
            _write_new(os.path.join(dest_dir, BUNDLE_RECORD), json.dumps(dict(sha256=_checksum(dest))).encode())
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


def is_admin():
    """Whether this process may change the whole machine. On Windows, an administrator's ordinary terminal may not."""
    if OS != "win":
        return is_root()
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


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
    """Where the values that were there before are kept, for --uninstall: in the account they belong to, or for the
    machine-wide settings that Windows' SYSTEM account makes, in Program Files. SYSTEM acts on what this file says, and
    ordinary users can put files in a C:\\Netskope that was not protected yet, but never in Program Files."""
    if is_windows_system():
        folder = os.environ.get("NS_BUNDLE_DIR") or os.path.join(
            os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files", "ssl-configure-scripts")
        return os.path.join(folder, "ns_tools_state.json")
    return os.path.join(user_profile_dir() if OS == "win" else os.path.expanduser("~"), ".netskope-dev-tools.json")


def earlier_state_file():
    """Where earlier versions kept SYSTEM's values, or None when there is no such file."""
    if not is_windows_system() or os.environ.get("NS_BUNDLE_DIR"):
        return None
    path = os.path.join(EARLIER_BUNDLE_DIR, "ns_tools_state.json")
    return path if os.path.exists(path) else None


def load_state():
    path = state_file()
    if not os.path.exists(path):
        path = earlier_state_file() or path
    try:
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    path = state_file()
    if not state and earlier_state_file():
        try:
            os.unlink(earlier_state_file())
        except OSError:
            state = None              # the file is protected: an empty new one stops load_state() from reading it again
    if state == {}:
        if os.path.exists(path):
            os.unlink(path)
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state or {}, f, indent=2)


def is_ours(value, record):
    """Whether a setting still holds what this script recorded writing. A file name alone proves nothing: people also
    point tools at a netskope-cert-bundle.pem of their own."""
    return bool(record) and same_value(value, record.get("applied"))


def same_value(a, b):
    """Whether two settings are equal, or are two spellings of one path."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return a == b or os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


def in_earlier_folder(value):
    return bool(EARLIER_BUNDLE_DIR) and same_value(value, os.path.join(EARLIER_BUNDLE_DIR, BUNDLE_NAME))


def remember(key, current, applied, **extra):
    """Call before changing a setting. Keeps the value from before the script's first change, however often it runs."""
    state = load_state()
    record = state.get(key)
    if is_ours(current, record):
        state[key] = dict(record, applied=applied)
    else:
        if in_earlier_folder(current) and not count_certs(current):
            current = None            # that folder is now closed to the tools, so there is no use in going back to it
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


def marked_block(lines):
    """Lines that this script adds to a file, in the form that --uninstall removes again."""
    return "\n%s\n%s\n%s\n" % (PROFILE_MARKERS[0], "\n".join(lines), PROFILE_MARKERS[1])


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
            if marker_start in text:
                pre, rest = text.split(marker_start, 1)
                body, post = rest.split(marker_end, 1) if marker_end in rest else (rest, "")
                lines = [l for l in body.strip().splitlines() if not l.startswith("export %s=" % var)]
                lines.append('export %s="%s"' % (var, value))
                block = marker_start + "\n" + "\n".join(lines) + "\n" + marker_end
                text = pre + block + post
            else:
                text += marked_block(['export %s="%s"' % (var, value)])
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
            write_text(path, existing + ("\n" if existing and not existing.endswith("\n") else "") + add)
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
    if shutil.which("update-ca-certificates") and os.path.isdir("/etc/pki/trust/anchors"):          # openSUSE, SLES
        return "/etc/pki/trust/anchors", ".pem", ["update-ca-certificates"]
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
    note = "; restart Docker, it reads the certificates only when it starts" if find_exe("dockerd") else ""
    return r.returncode == 0, (r.stdout + r.stderr).strip() + note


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

# ----------------------------------------------------- desktop applications
def _profile_folder(windows_variable, windows, mac, linux_variable, linux):
    if OS == "win":
        own = None if is_windows_system() else os.environ.get(windows_variable)       # SYSTEM's own is not the user's
        return own or os.path.join(user_profile_dir(), "AppData", windows)
    home = os.path.expanduser("~")
    if OS == "mac":
        return os.path.join(home, "Library", mac)
    return os.environ.get(linux_variable) or os.path.join(home, linux)


def app_config_dir():
    """The folder in which desktop applications keep a user's settings."""
    return _profile_folder("APPDATA", "Roaming", "Application Support", "XDG_CONFIG_HOME", ".config")


def app_cache_dir():
    return _profile_folder("LOCALAPPDATA", "Local", "Caches", "XDG_CACHE_HOME", ".cache")


def program_files():
    return [os.environ[name] for name in ("ProgramFiles", "ProgramFiles(x86)") if os.environ.get(name)]


def _folders(*patterns):
    return sorted(path for pattern in patterns for path in glob.glob(pattern) if os.path.isdir(path))


NOT_HERE = "info", "not found on this machine, or not started by this user yet"


def sourcetree_apps():
    return _folders("/Applications/Sourcetree.app", os.path.expanduser("~/Applications/Sourcetree.app"))


def jetbrains_configs():
    """Settings folders of the JetBrains IDEs and Android Studio that this user has started, one per version."""
    if not has_user_profile():
        return []
    found = _folders(os.path.join(glob.escape(app_config_dir()), "JetBrains", "*"),
                     os.path.join(glob.escape(app_config_dir()), "Google", "AndroidStudio*"))
    return [path for path in found if re.search(r"\d{4}\.\d", os.path.basename(path))]


def jetbrains_store(config):
    return os.path.join(config, "ssl", "cacerts")


def jetbrains_keytool(config):
    """keytool from the installed Java, or else from the IDE's own Java, whose place the IDE notes in its cache folder."""
    home = os.environ.get("JAVA_HOME")
    keytool = find_exe("keytool") or (shutil.which(os.path.join(home, "bin", "keytool")) if home else None)
    if keytool:
        return keytool
    vendor, version = os.path.split(config)
    ide = read_text(os.path.join(app_cache_dir(), os.path.basename(vendor), version, ".home")).strip()
    for java in ("jbr", os.path.join("jbr", "Contents", "Home")) if ide else ():
        keytool = shutil.which(os.path.join(ide, java, "bin", "keytool"))
        # SYSTEM must not run a program that the user could have replaced
        if keytool and (not is_windows_system() or any(
                os.path.normcase(os.path.realpath(keytool)).startswith(os.path.normcase(folder) + os.sep) for folder in program_files())):
            return keytool
    return None


def jetbrains_call(config):
    """A function that runs keytool on the IDE's list of accepted certificates, or None."""
    keytool = jetbrains_keytool(config)
    # the fixed password is CertificateManager.DEFAULT_PASSWORD in the IDE's source
    return keytool and (lambda *args: subprocess.run(
        [keytool] + list(args) + ["-storepass", "changeit", "-keystore", jetbrains_store(config)],
        capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL))


def jetbrains_configure(bundle):
    rows = []
    for config in jetbrains_configs():
        call = jetbrains_call(config)
        if call:
            os.makedirs(os.path.dirname(jetbrains_store(config)), exist_ok=True)
        ok, detail = java_import(bundle, call) if call else (False, NO_KEYTOOL)
        rows.append((ok, "%s: %s" % (os.path.basename(config), detail)))
    return _summary(rows, "restart the IDE")


def _summary(rows, afterwards):
    if not rows:
        return NOT_HERE
    ok = all(row[0] for row in rows)
    return "ok" if ok else "fail", "; ".join([row[1] for row in rows] + ([afterwards] if ok else []))


def android_studios():
    """Where Android Studio is installed, or has left its settings."""
    installed = ["/Applications/Android Studio*.app", os.path.expanduser("~/Applications/Android Studio*.app")] if OS == "mac" else [
        os.path.join(glob.escape(folder), "Android", "Android Studio*") for folder in program_files()] if OS == "win" else [
        "/opt/android-studio*", "/usr/local/android-studio*", os.path.expanduser("~/android-studio*"), "/snap/android-studio"]
    return [path for path in jetbrains_configs() if os.path.basename(path).startswith("AndroidStudio")] + _folders(*installed)


def gradle_properties():
    if OS == "win" and is_windows_system():
        return os.path.join(user_profile_dir(), ".gradle", "gradle.properties")
    home = user_profile_dir() if OS == "win" else os.path.expanduser("~")
    return os.path.join(os.environ.get("GRADLE_USER_HOME") or os.path.join(home, ".gradle"), "gradle.properties")


def gradle_store(properties):
    return os.path.join(os.path.dirname(properties), "netskope-truststore.jks")


def write_java_store(path, certificates):
    """Write (alias, PEM) pairs as a Java trust store with the password "changeit". The format is simple, and the
    alternative is to start keytool once for each of the bundle's 150 certificates, on a machine that may have none."""
    def text(value):
        return struct.pack(">H", len(value)) + value.encode("ascii")
    now = int(time.time() * 1000)
    data = struct.pack(">III", 0xFEEDFEED, 2, len(certificates))
    for alias, pem in certificates:
        der = ssl.PEM_cert_to_DER_cert(pem.strip())
        data += struct.pack(">I", 2) + text(alias) + struct.pack(">Q", now) + text("X.509") + struct.pack(">I", len(der)) + der
    data += hashlib.sha1("changeit".encode("utf-16-be") + b"Mighty Aphrodite" + data).digest()
    with open(path, "wb") as f:
        f.write(data)


def without_block(text):
    """`text` without what marked_block() added, or None when the end of the block is missing."""
    start, end = PROFILE_MARKERS
    if start not in text:
        return text
    before, rest = text.split(start, 1)
    if end not in rest:
        return None
    after = rest.split(end, 1)[1]
    return (before[:-1] if before.endswith("\n") else before) + (after[1:] if after.startswith("\n") else after)


def gradle_configure(bundle):
    """Gradle started by Android Studio runs on the Java inside the application. Changing that Java would break the
    application's signature on macOS and be lost with every update, so Gradle is told to use a trust store of its own."""
    if not android_studios():
        return NOT_HERE
    path = gradle_properties()
    own = without_block(read_text(path))
    if own is None:
        return "fail", "the netskope-dev-tools block in %s has no end marker" % path
    if re.search(r"^(?!\s*[#!]).*javax\.net\.ssl\.trustStore", own, re.M):
        return "manual", "%s already sets a trust store; import the Netskope Root and Intermediate there" % path
    store = gradle_store(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    public = split_pem(bundle)[2:]
    write_java_store(store, netskope_certs(bundle) + [("public-%d" % i, pem) for i, pem in enumerate(public)])
    remember("gradle:" + path, None, store)
    # Java reads this file as Latin-1 with \uXXXX for everything else, and treats a backslash as an escape
    value = "".join(ch if ord(ch) < 128 else "\\u%04x" % ord(ch) for ch in store.replace("\\", "/"))
    write_text(path, own + marked_block(["systemProp.javax.net.ssl.trustStore=" + value,
                                         "systemProp.javax.net.ssl.trustStorePassword=changeit",
                                         "systemProp.javax.net.ssl.trustStoreType=JKS"]))
    return "ok", "trust store set in %s; it applies to all Gradle builds of this user" % path


def storage_explorer_configs():
    if not has_user_profile():
        return []
    return _folders(os.path.join(glob.escape(app_config_dir()), "StorageExplorer"),
                    *([os.path.expanduser("~/snap/storage-explorer/current/.config/StorageExplorer")] if OS == "linux" else []))


def storage_explorer_files(config):
    return [os.path.join(config, "certs", name + ".pem") for name in ("netskope-intermediate", "netskope-root")]


def storage_explorer_configure(bundle):
    """What its menu does (Edit > SSL Certificates > Import Certificates): copy the files into its certs folder."""
    rows = []
    for config in storage_explorer_configs():
        os.makedirs(os.path.join(config, "certs"), exist_ok=True)
        for path, (_, pem) in zip(storage_explorer_files(config), netskope_certs(bundle)):
            write_text(path, pem)
        remember("storage_explorer:" + config, None, "certs")
        rows.append((True, "certificates copied to %s" % os.path.join(config, "certs")))
    return _summary(rows, "restart Storage Explorer")


ARDUINO_OPTIONS = ["-Djavax.net.ssl.trustStore=NUL", "-Djavax.net.ssl.trustStoreType=Windows-ROOT"]


def arduino_folders():
    return [folder for folder in _folders(*(os.path.join(glob.escape(p), "Arduino*") for p in program_files()))
            if os.path.exists(os.path.join(folder, "arduino.l4j.ini"))]


def arduino_files():
    """The Java options of arduino.exe and of arduino_debug.exe, its command-line twin."""
    return [path for folder in arduino_folders() for path in sorted(glob.glob(os.path.join(glob.escape(folder), "arduino*.l4j.ini")))]


def arduino_configure(bundle):
    rows = []
    for path in arduino_files():
        text = read_text(path)
        if "javax.net.ssl.trustStore" not in text:
            write_text(path, text + ("" if text.endswith("\n") or not text else "\n") + "\n".join(ARDUINO_OPTIONS) + "\n")
            remember("arduino:" + path, None, "options")
        rows.append((True, path))
    return _summary(rows, "the IDE now uses the Windows store; restart it")


SNOWFLAKE_KEYS = [r"HKLM\SOFTWARE\Snowflake\Driver", r"HKLM\SOFTWARE\WOW6432Node\Snowflake\Driver"]
SNOWFLAKE_FILES = ["/usr/lib/snowflake/odbc/lib/simba.snowflake.ini", "/usr/lib64/snowflake/odbc/lib/simba.snowflake.ini"]
SNOWFLAKE_EARLIER = "# before netskope-dev-tools: "


def snowflake_registry(key):
    """The driver's CABundleFile value in one registry key, or None."""
    r = run(["reg", "query", key, "/v", "CABundleFile"])
    found = re.search(r"CABundleFile\s+REG_\w+\s+(.+)", r.stdout) if r.returncode == 0 else None
    return found.group(1).strip() if found else None


def snowflake_settings():
    """The registry keys or files with the settings of Snowflake's ODBC driver 3.x. Version 4 reads the OS store."""
    if OS == "win":
        return [key for key in SNOWFLAKE_KEYS if snowflake_registry(key)]
    return [path for path in SNOWFLAKE_FILES if os.path.exists(path)]


def snowflake_restore(text):
    """The driver's settings file as it was before snowflake_configure()."""
    if SNOWFLAKE_EARLIER not in text:
        return text
    lines = [l for l in text.splitlines(True) if not l.startswith("CABundleFile=")]
    return "".join(l[len(SNOWFLAKE_EARLIER):] if l.startswith(SNOWFLAKE_EARLIER) else l for l in lines)


def snowflake_configure(bundle):
    rows = []
    for place in snowflake_settings():
        if OS == "win":
            remember("snowflake:" + place, snowflake_registry(place), bundle)
            r = run(["reg", "add", place, "/v", "CABundleFile", "/t", "REG_SZ", "/d", bundle, "/f"])
            rows.append((r.returncode == 0, place + ("" if r.returncode == 0 else ": " + (r.stdout + r.stderr).strip())))
        else:
            # the earlier line stays in the file as a comment, because this runs as root, which keeps no record of its own
            text = snowflake_restore(read_text(place))
            text, found = re.subn(r"^(CABundleFile=.*)$", lambda m: SNOWFLAKE_EARLIER + m.group(1) + "\nCABundleFile=" + bundle,
                                  text, count=1, flags=re.M)
            if found:
                write_text(place, text)
            rows.append((bool(found), place + ("" if found else ": has no CABundleFile line")))
    return _summary(rows, "restart programs that use the driver") if rows else (
        "info", "driver 3.x not found on this machine")


DESKTOP = dict(jetbrains=jetbrains_configure, gradle_user=gradle_configure, storage_explorer=storage_explorer_configure,
               arduino=arduino_configure, snowflake=snowflake_configure)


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
    elif m in DESKTOP:
        return DESKTOP[m](bundle)
    elif m == "depends":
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


def named_in(tool, names):
    """Whether a saved selection contains this entry, also under a name from an earlier version."""
    return any(name in names for name in [tool["name"]] + tool.get("old_names", []))


def detect(tool):
    """True if any of the tool's executables is on PATH, or its `find` function finds it."""
    return any(find_exe(e) for e in tool.get("exes", [])) or bool(tool.get("find") and globals()[tool["find"]]())
