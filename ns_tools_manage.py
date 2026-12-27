"""
ns_tools_manage.py - the --uninstall and --verify commands of ns_configure_tools.py and ns_deploy_tools.py.

--uninstall puts back the values that ns_tools_common.remember() saved, and removes what had no earlier value.
            A setting that someone changed after the script ran is left alone.
--verify    runs a harmless, read-only command of each tool, as a new terminal would, and reports whether the tool
            trusts the certificate it is shown.

Both return rows of (name, status, detail). Standard library only.
"""
import os, re, shutil, ssl, subprocess, tempfile
from urllib.parse import urlsplit

import ns_tools_common as c


# -------------------------------------------------------------- uninstall
class Step:
    """One change that --uninstall would make: `name`, what happens (`detail`), and the function that does it."""

    def __init__(self, name, detail, action):
        self.name, self.detail, self.action = name, detail, action

    def run(self):
        if not self.action:
            return self.name, "kept", self.detail
        try:
            problem = self.action()
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            problem = str(e) or type(e).__name__
        return (self.name, "fail", "%s: %s" % (self.detail, problem)) if problem else (self.name, "undone", self.detail)


def _unrecorded(name, what, value):
    """A row for a setting that points at the installed bundle although this script has no record of making it."""
    if c.same_value(value, os.path.join(c.default_bundle_dir(), c.BUNDLE_NAME)):
        yield Step(name, "%s points at the bundle, but this script has no record of setting it; remove it by hand if you "
                         "no longer want it" % what, None)


def _checked(cmd, **options):
    """Run a command; return its output when it fails, else None."""
    r = c.run(cmd, **options)
    return ((r.stdout + r.stderr).strip()[-300:] or "exit code %d" % r.returncode) if r.returncode else None


def _forget(key):
    state = c.load_state()
    if state.pop(key, None) is not None:
        c.save_state(state)


def _describe(what, previous):
    return "%s: %s" % (what, "restored to %s" % previous if previous is not None else "removed")


def _undo_profiles():
    for path in c.shell_profiles():
        if c.PROFILE_MARKERS[0] in c.read_text(path):
            yield Step("Environment variables", "block removed from %s" % path, lambda path=path: _remove_block(path))


def _remove_block(path):
    text = c.without_block(c.read_text(path))
    if text is None:
        return "the end marker is missing; remove the netskope-dev-tools block by hand"
    if text or os.path.islink(path):
        c.write_text(path, text)
    else:
        os.unlink(path)


def _undo_windows_env():
    import winreg
    machine = c.is_windows_system()
    state = c.load_state()
    for name in c.env_names():
        key, stored = "env:" + name, c.windows_env(name, machine)
        record = state.get(key)
        if not stored or not c.is_ours(stored[0], record):
            for step in _unrecorded("Environment variables", name, stored[0]) if stored and not record else []:
                yield step
            continue
        previous = record.get("previous")

        def restore(name=name, key=key, previous=previous, kind=record.get("type")):
            hive, path = c._windows_env_key(machine)
            with winreg.OpenKey(hive, path, 0, winreg.KEY_SET_VALUE) as k:
                if previous is None:
                    winreg.DeleteValue(k, name)
                else:
                    winreg.SetValueEx(k, name, 0, kind or winreg.REG_SZ, previous)
            _announce_env_change()
            _forget(key)
        yield Step("Environment variables", _describe(name, previous), restore)


def _announce_env_change():
    """Tell Explorer, so that new terminals see the change without signing out (setx does the same)."""
    import ctypes
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 0x0002, 5000, None)


def _undo_setting(tool):
    if not c.find_exe(tool["cmd"][0] if tool.get("cmd") else tool["exes"][0]):
        return
    get, set_, unset = c.tool_setting(tool)
    if not get:
        return
    key, current = c.setting_key(tool, get), c.read_setting(tool, get)
    record = c.load_state().get(key)
    if not c.is_ours(current, record):
        for step in _unrecorded(tool["name"], get[-1], current) if not record else []:
            yield step
        return
    previous = record.get("previous")

    def restore():
        cmd = unset if previous is None else [arg.replace("{value}", previous) for arg in set_]
        problem = _checked(cmd, cwd=os.path.expanduser("~"))
        if not problem:
            _forget(key)
        return problem
    yield Step(tool["name"], _describe(get[-1], previous), restore)


def _undo_curlrc():
    for key, record in c.load_state().items():
        if not key.startswith("curlrc:"):
            continue
        path = key[len("curlrc:"):]

        def restore(path=path, key=key, record=record):
            if os.path.exists(path):
                lines = [l for l in c.read_text(path).splitlines(True) if l.strip() not in record["lines"]]
                if lines or not record.get("created"):
                    c.write_text(path, "".join(lines))
                else:
                    os.unlink(path)
            _forget(key)
        yield Step("cURL (Windows)", "options removed from %s" % path, restore)


def _undo_hgrc():
    # SYSTEM's record names every file it changed, so those can be undone while nobody is logged in
    paths = {key[len("hgrc:"):] for key in c.load_state() if key.startswith("hgrc:")}
    if c.has_user_profile():
        paths.add(c.hgrc_path())
    for path in sorted(paths):
        for step in _undo_hgrc_file(path):
            yield step


def _undo_hgrc_file(path):
    text = c.read_text(path)
    key = "hgrc:" + path
    record = c.load_state().get(key)
    if not c.is_ours(c.hgrc_value(text), record):
        for step in _unrecorded("Mercurial", "[web] cacerts", c.hgrc_value(text)) if not record else []:
            yield step
        return
    previous = record.get("previous")

    def restore():
        out, in_web = [], False
        for line in text.splitlines():
            if line.strip().startswith("["):
                in_web = line.strip().lower() == "[web]"
            elif in_web and line.strip().lower().startswith("cacerts"):
                if previous is None:
                    continue
                line = "cacerts = %s" % previous
            out.append(line)
        # drop a [web] section left with nothing in it
        kept = [line for i, line in enumerate(out)
                if line.strip().lower() != "[web]" or any(l.strip() for l in _section(out, i))]
        while kept and not kept[-1].strip():
            kept.pop()
        if kept:
            c.write_text(path, "\n".join(kept) + "\n")
        else:
            os.unlink(path)
        _forget(key)
    yield Step("Mercurial", _describe("[web] cacerts", previous), restore)


def _section(lines, start):
    """The lines of the section whose header is at `start`."""
    for line in lines[start + 1:]:
        if line.strip().startswith("["):
            return
        yield line


def _recorded(prefix):
    """The files or places that this script has changed for one tool, whether or not the tool is still there."""
    return sorted(key[len(prefix) + 1:] for key in c.load_state() if key.startswith(prefix + ":"))


def _undo_gradle():
    for path in _recorded("gradle"):
        def restore(path=path):
            if c.PROFILE_MARKERS[0] in c.read_text(path):
                problem = _remove_block(path)
                if problem:
                    return problem
            if os.path.exists(c.gradle_store(path)):
                os.unlink(c.gradle_store(path))
            _forget("gradle:" + path)
        yield Step("Android Studio (Gradle)", "trust store removed from %s" % path, restore)


def _undo_jetbrains():
    for config in c.jetbrains_configs():
        if os.path.exists(c.jetbrains_store(config)):
            call = c.jetbrains_call(config)
            for step in _undo_java_store(call, "JetBrains IDEs", " from " + os.path.basename(config)) if call else []:
                yield step


def _undo_storage_explorer():
    for config in _recorded("storage_explorer"):
        def restore(config=config):
            for path in c.storage_explorer_files(config):
                if os.path.exists(path):
                    os.unlink(path)
            _forget("storage_explorer:" + config)
        yield Step("Azure Storage Explorer", "certificates removed from %s" % os.path.join(config, "certs"), restore)


def _undo_arduino():
    for path in _recorded("arduino"):
        def restore(path=path):
            if os.path.exists(path):
                lines = c.read_text(path).splitlines(True)
                c.write_text(path, "".join(l for l in lines if l.strip() not in c.ARDUINO_OPTIONS))
            _forget("arduino:" + path)
        yield Step("Arduino IDE 1.x", "options removed from %s" % path, restore)


def _undo_snowflake():
    if c.OS != "win":
        for path in c.snowflake_settings():
            text = c.read_text(path)
            if c.snowflake_restore(text) != text:
                yield Step("Snowflake ODBC", "CABundleFile restored in %s" % path,
                           lambda path=path, text=text: c.write_text(path, c.snowflake_restore(text)))
        return
    for place in _recorded("snowflake"):
        record, current = c.load_state()["snowflake:" + place], c.snowflake_registry(place)
        if not c.is_ours(current, record):                 # changed since, or the driver is gone
            continue

        def restore(place=place, previous=record["previous"]):
            problem = _checked(["reg", "add", place, "/v", "CABundleFile", "/t", "REG_SZ", "/d", previous, "/f"])
            if not problem:
                _forget("snowflake:" + place)
            return problem
        yield Step("Snowflake ODBC", _describe("CABundleFile", record["previous"]), restore)


def _undo_java():
    call = c.java_keytool()
    return _undo_java_store(call, "Java (keystore)") if call else []


def _undo_user_java():
    """Running as the user: what root's _undo_java does not reach."""
    for store, call in c.java_installations():
        if os.access(store, os.W_OK):
            for step in _undo_java_store(call, c.USER_JAVA, " from " + store):
                yield step


def _undo_java_store(call, name, where=""):
    for alias in ("netskope-intermediate", "netskope-root"):
        if c.java_stored(call, alias):
            def delete(alias=alias):
                r = call("-delete", "-alias", alias)
                return (r.stdout + r.stderr).strip()[-300:] if r.returncode else None
            yield Step(name, "%s removed%s" % (alias, where), delete)


def _undo_linux_store():
    folder, ext, update = c.linux_store()
    files = [os.path.join(folder, name + ext) for name in ("netskope-intermediate", "netskope-root", "netskope-cert-bundle")
             ] if folder else []
    files = [f for f in files if os.path.exists(f)]
    if files or c.linux_store_links():
        def remove():
            if not c.is_root():
                return "needs root; run --uninstall again with sudo"
            for f in files:
                os.unlink(f)
            return _checked(c.fresh(update))
        yield Step("Linux OS store", "Netskope certificates removed", remove)


def _undo_winget():
    record = c.load_state().get("winget")
    if not record:
        return

    def restore():
        if not record.get("enabled") and c.winget_setting():
            problem = _checked(["winget", "settings", "--disable", c.WINGET_SETTING])
            if problem:
                return problem
        if record.get("policy") is None and c.winget_policy() is not None:
            problem = _checked(["reg", "delete", c.WINGET_POLICY_KEY, "/v", "Enable" + c.WINGET_SETTING, "/f"])
            if problem:
                return problem
        _forget("winget")
    yield Step("WinGet", "certificate pinning setting put back", restore)


def undo_steps(machine=True, personal=True):
    """The changes to undo: those to the machine, those to this account, or both."""
    methods = {t["method"]: t for t in c.tools_for_this_os()}
    if personal:
        for step in (_undo_windows_env() if c.OS == "win" else _undo_profiles()):
            yield step
        for tool in c.tools_for_this_os():
            if tool["method"] in ("cmd", "yarn") and tool.get("scope") != "machine" and not c.is_windows_system():
                try:
                    for step in _undo_setting(tool):
                        yield step
                except (OSError, ValueError, subprocess.SubprocessError) as e:
                    yield Step(tool["name"], "could not read its setting", lambda e=e: str(e))
        for step in _undo_hgrc():
            yield step
        for undo_files in (_undo_curlrc, _undo_gradle, _undo_storage_explorer, _undo_jetbrains):
            for step in undo_files():
                yield step
        if not machine and "keytool" in methods:
            for step in _undo_user_java():
                yield step
    if machine:
        undo = dict(keytool=_undo_java, linux_store=_undo_linux_store, winget=_undo_winget, arduino=_undo_arduino,
                    snowflake=_undo_snowflake)
        for method in undo:
            if method in methods:
                for step in undo[method]():
                    yield step


def uninstall(user=None, dry_run=False):
    """Undo everything, or only list it. With `user` (running as root), personal settings are undone as that user."""
    def rows(**scope):
        for step in list(undo_steps(**scope)):
            yield (step.name, "would undo", step.detail) if dry_run and step.action else step.run()
    if not user:
        return list(rows())
    return c.run_as_user(user, lambda: rows(machine=False)) + list(rows(personal=False))


# ----------------------------------------------------------------- verify
CERT_ERROR = re.compile(
    r"certificate[ _]verify[ _]failed|unable to get (local )?issuer|self[- _]signed certificate|SELF_SIGNED_CERT"
    r"|UNABLE_TO_(GET_ISSUER|VERIFY_LEAF)|\bx509:|PKIX path|UNTRUSTED_ROOT|issuer is not trusted|unknown authority"
    r"|SSL certificate problem|SSL peer certificate|certificate error|certificate verification failed|SSL validation failed"
    r"|SSLCertVerificationError|revocation|CERT_TRUST|certificate chain|unknown issuer|invalid peer certificate|certificate is not trusted", re.I)
NETWORK_ERROR = re.compile(
    r"could ?n[o']t resolve|cannot resolve|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|ECONNREFUSED|ECONNRESET|no such host"
    r"|name or service not known|temporary failure in name|getaddrinfo|connection refused|connection reset|unreachable"
    r"|timed out|connection timeout|failed to connect|connecterror|proxyerror|tunnel", re.I)
GENERIC_URL = "https://example.com/"

PYTHON_FETCH = "import requests, sys; requests.get(sys.argv[1], timeout=30)"
OPENAI_FETCH = """import openai, sys
try:
    openai.OpenAI(api_key="none", base_url=sys.argv[1], max_retries=0, timeout=30).models.list()
except openai.APIStatusError:
    pass          # an answer, such as "invalid key"
"""
NUGET_PROJECT = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>netstandard2.0</TargetFramework>
    <DisableImplicitFrameworkReferences>true</DisableImplicitFrameworkReferences></PropertyGroup>
  <ItemGroup><PackageReference Include="NuGet.Frameworks" Version="6.0.0" /></ItemGroup>
</Project>
"""
NODE_FETCH = ("require('https').get(process.argv[1], r => r.resume())"
              ".on('error', e => { console.error(e.message); process.exit(1) })")
JAVA_FETCH = """public class Fetch { public static void main(String[] a) throws Exception {
  ((java.net.HttpURLConnection) new java.net.URL(a[0]).openConnection()).getResponseCode(); } }
"""


def _git_control(cmd, public_only, folder):
    """Git's command and environment for trusting only the public certificates."""
    if c.OS == "win":                  # the Windows backend also reads the OS store, where Netskope may be
        cmd = cmd[:1] + ["-c", "http.sslBackend=openssl"] + cmd[1:]
    return cmd, dict(GIT_SSL_CAINFO=public_only, GIT_SSL_CAPATH=folder)


# label, entry : the TOOLS entry it belongs to (start of its name)
# cmd          : "{url}" is replaced by `url`, "{host}" by its host:port and "{dir}" by a temporary folder
# env          : extra environment variables, with the same replacements
# more_urls    : tried in turn when Netskope does not inspect `url`
# control      : makes the command trust only public certificates; if it still connects, the site is not inspected
# user_file    : the setting is a file in the user's profile, which SYSTEM would look for in its own
# as_root      : on Linux, when the script runs as root for a user, this check stays with root
# skip         : (pattern, reason) pairs; output that means the check could not be made at all
# reached      : output that proves an answer arrived although the command failed (no account, no such project, ...)
CHECKS = [
    dict(label="OpenSSL", entry="OpenSSL", cmd=["openssl", "s_client", "-brief", "-verify_return_error", "-connect", "{host}"]),
    dict(label="Ruby", entry="OpenSSL", cmd=["ruby", "-rnet/http", "-e", "Net::HTTP.get(URI(ARGV[0]))", "{url}"]),
    dict(label="Go", entry="OpenSSL", cmd=["go", "list", "-m", "-versions", "golang.org/x/text"],
         env=dict(GOFLAGS="-mod=mod", GOTOOLCHAIN="local"), reached=r"40[1-4]|410"),
    dict(label="Subversion", entry="OpenSSL", cmd=["svn", "info", "--non-interactive", "{url}"],
         url="https://svn.apache.org/repos/asf/subversion", reached=r"E170013.*Unexpected HTTP|E17000[01]|E160013|E175\d\d\d"),
    dict(label="cURL", entry="cURL", cmd=["curl", "-sS", "-o", os.devnull, "{url}"], user_file=True),
    dict(label="Git", entry="Git", cmd=["git", "ls-remote", "{url}", "HEAD"], url="https://github.com/git/git.git",
         more_urls=["https://gitlab.com/gitlab-org/gitlab-test.git"], control=_git_control, env=dict(GIT_TERMINAL_PROMPT="0"), reached=r"not found|returned error: \d+|could not read Username"),
    dict(label="Python Requests", entry="Python Requests", cmd=["python3", "-c", PYTHON_FETCH, "{url}"], python="requests"),
    dict(label="OpenAI for Python", entry="OpenAI for Python", cmd=["python3", "-c", OPENAI_FETCH, "{url}"], python="openai",
         optional=True, url="https://api.openai.com/v1"),
    dict(label="pip", entry="Python Requests", cmd=["pip", "download", "--no-deps", "--no-cache-dir", "--retries", "1",
                                                    "--disable-pip-version-check", "-d", "{dir}", "six"],
         reached=r"HTTP error 40\d|40\d Client Error|No matching distribution"),
    dict(label="Azure CLI", entry="Python Requests", cmd=["az", "rest", "--skip-authorization-header", "--url", "{url}"],
         url="https://management.azure.com/metadata/endpoints?api-version=2020-01-01",
         reached=r"Not Found|Unauthorized|Forbidden|Bad Request"),
    dict(label="AWS CLI", entry="AWS CLI", cmd=["aws", "sts", "get-caller-identity", "--no-sign-request", "--region",
                                                "us-east-1", "--endpoint-url", "{url}"],
         url="https://sts.us-east-1.amazonaws.com", env=dict(AWS_MAX_ATTEMPTS="1"),
         reached=r"An error occurred \(|Unable to parse response"),
    dict(label="Node.js", entry="NodeJS / ", cmd=["node", "-e", NODE_FETCH, "{url}"]),
    dict(label="gcloud", entry="gcloud", cmd=["gcloud", "projects", "describe", "netskope-verify"],
         env=dict(CLOUDSDK_AUTH_DISABLE_CREDENTIALS="1", CLOUDSDK_CORE_DISABLE_PROMPTS="1"),
         reached=r"PERMISSION_DENIED|UNAUTHENTICATED|NOT_FOUND|does not have permission|HttpError|HTTPError|not found|40[134]"),
    # with a used cache, npm hides a refused certificate and answers from the cache, even with --prefer-online
    dict(label="npm", entry="npm", cmd=["npm", "view", "npm", "version", "--fetch-retries=0"], env=dict(npm_config_cache="{dir}/cache"),
         reached=r"\bE4\d\d\b"),
    # older versions of pnpm pass this command on to npm
    dict(label="pnpm", entry="npm", cmd=["pnpm", "view", "pnpm", "version"],
         env=dict(npm_config_cache="{dir}/cache", npm_config_fetch_retries="0"),
         reached=r"\b40\d\b"),
    # "yarn info" hides the reason when a certificate is refused, so add a small package to the temporary folder
    dict(label="Yarn", entry="Yarn", cmd=["yarn", "add", "--ignore-scripts", "--non-interactive", "--no-lockfile",
                                          "--cache-folder", "{dir}/cache", "is-number"], yarn=1,
         reached=r"\b40\d\b|Couldn't find package"),
    dict(label="Yarn", entry="Yarn", cmd=["yarn", "npm", "info", "typescript", "--fields", "name"], yarn=2,
         env=dict(YARN_ENABLE_TELEMETRY="0"), reached=r"\b40\d\b|Package not found"),
    dict(label="Composer", entry="Composer", cmd=["composer", "show", "--no-interaction", "-a", "composer/ca-bundle"],
         reached=r"\b40\d\b"),
    dict(label="Conda", entry="Conda", cmd=["conda", "search", "--override-channels", "-c", "{url}", "netskope-verify"],
         url="https://conda.anaconda.org/netskope-verify", env=dict(CONDA_REMOTE_MAX_RETRIES="0"),
         reached=r"HTTP (404|403|401)|PackagesNotFound|UnavailableInvalidChannel"),
    # restores into the temporary folder, so that nothing is left behind and no earlier download hides the answer;
    # without its background process, which .NET 11 keeps running with the certificates it had when it started
    dict(label="NuGet", entry="NuGet", cmd=["dotnet", "restore", "{dir}/nuget.csproj"], needs="dotnet",
         env=dict(NUGET_PACKAGES="{dir}/packages", NUGET_HTTP_CACHE_PATH="{dir}/cache", DOTNET_CLI_TELEMETRY_OPTOUT="1",
                  DOTNET_NOLOGO="1", MSBUILDDISABLENODEREUSE="1", DOTNET_CLI_USE_MSBUILD_SERVER="0",
                  NUGET_ENHANCED_MAX_NETWORK_TRY_COUNT="1"), reached=r"NU110[1-3]|\b40[134]\b"),
    # the search goes through Docker's background service, which is what pulls images
    dict(label="Docker", entry="Docker", cmd=["docker", "search", "--limit", "1", "hello-world"], reached=r"status code:? \d+|toomanyrequests",
         as_root=True, skip=[(r"permission denied", "this user may not use Docker; run --verify with sudo to check it"),
                             (r"docker daemon running|docker daemon is not running|connect to the docker (API|daemon)|error during connect",
                              "Docker is not running")]),
    dict(label="Mercurial", entry="Mercurial", cmd=["hg", "identify", "{url}"], url="https://foss.heptapod.net/mercurial/mercurial-devel",
         user_file=True,
         reached=r"HTTP Error \d+|does not appear to be an hg repo"),
    dict(label="Cargo", entry="Cargo", cmd=["cargo", "search", "--limit", "1", "serde", "--index", "sparse+{url}"],
         url="https://index.crates.io/", env=dict(CARGO_NET_RETRY="0"), reached=r"config.json not found|HTTP 40\d|got 40\d|status code 40\d|response code: 40\d"),
    dict(label="Java", entry="Java", cmd=["java", "{dir}/Fetch.java", "{url}"], needs="java11"),
]


def new_terminal_env():
    """The environment a newly opened terminal would have: this process may have started before the settings existed."""
    env, names = dict(os.environ), c.env_names()
    if c.OS != "win":
        shell = os.environ.get("SHELL") or "/bin/sh"
        env.update(c.shell_env(shell, names, "-lic" if c.OS == "mac" else "-ic"))
        return env
    for name in names:
        stored = c.windows_env(name, False) or c.windows_env(name, True)
        for old in [k for k in env if k.lower() == name.lower()]:
            del env[old]
        if stored:
            env[name] = os.path.expandvars(stored[0])
    return env


def _telling_line(output, pattern=None):
    """The one line of a tool's output that best says what went wrong."""
    lines = [l.strip() for l in output.splitlines() if l.strip()]
    for wanted in (pattern, re.compile(r"error|exception|fail|abort", re.I)):
        for line in lines:
            if wanted and wanted.search(line):
                return line[:200]
    return lines[-1][:200] if lines else "no output"


def judge(returncode, output, reached=None):
    """What a tool's output says: ok, fail (certificate refused) or unknown (no answer, for another reason)."""
    # the JVM repeats its options, whose text must not be taken for an error
    output = "\n".join(l for l in output.splitlines() if not l.startswith("Picked up "))
    if CERT_ERROR.search(output):
        return "fail", "does not trust the certificate: " + _telling_line(output, CERT_ERROR)
    if NETWORK_ERROR.search(output):
        return "unknown", "could not connect: " + _telling_line(output, NETWORK_ERROR)
    if returncode == 0:
        return "ok", "connected"
    if reached and re.search(reached, output):
        return "ok", "connected (the server answered)"
    return "unknown", "could not tell (exit code %d): %s" % (returncode, _telling_line(output))


def _usable(check, env):
    if check.get("yarn"):
        major = c.yarn_major()
        return major is not None and (major >= 2) == (check["yarn"] == 2)
    if check.get("needs") == "dotnet":           # the runtime alone has no restore command
        return bool(c.run(["dotnet", "--list-sdks"], env=env).stdout.strip())
    if check.get("needs") == "java11":           # older versions cannot run a source file, and a JRE has no compiler
        r = c.run(["java", "--list-modules"], env=env)
        return r.returncode == 0 and "jdk.compiler" in r.stdout
    return True


def find_python(env, package):
    """(name, has_package) of the Python to check: the first that has the package, else the first that runs at all.
    Finding the file is not enough: Windows ships python.exe and python3.exe placeholders that only open the Store."""
    working = None
    for name in ("python", "python3", "py") if c.OS == "win" else ("python3", "python"):
        try:
            if c.run([name, "-c", "import " + package], env=env, timeout=60).returncode == 0:
                return name, True
            if not working and c.run([name, "-c", "print('runs')"], env=env, timeout=60).stdout.strip() == "runs":
                working = name
        except (OSError, subprocess.SubprocessError):
            continue
    return working, False


def run_check(check, env, bundle=None):
    """Run one check. Returns (label, status, detail), or None when the tool is not installed.
    With `bundle`, a tool that connects only counts as ok if the site it reached is not known to be left uninspected."""
    cmd = list(check["cmd"])
    if check.get("python"):
        cmd[0], has_package = find_python(env, check["python"])
        if cmd[0] and not has_package:
            if check.get("optional"):
                return None
            return check["label"], "skipped", "%s has no %s package%s" % (
                cmd[0], check["python"], " that SYSTEM can see (a user's own packages are hidden from it)" if c.is_windows_system() else "")
    if not cmd[0] or not c.find_exe(cmd[0]):
        return None
    extra = check.get("env", {})                 # npm accepts its variables in any case, so NPM_CONFIG_CACHE must give way
    env = dict({k: v for k, v in env.items() if k.lower() not in [name.lower() for name in extra]}, **extra)
    if check.get("user_file") and c.is_windows_system():
        if not c.has_user_profile():
            return check["label"], "skipped", "its setting is in a user's profile and nobody is logged in; pass --user NAME"
        env.update(USERPROFILE=c.user_profile_dir(), CURL_HOME=c.user_profile_dir())
    skipped = []
    for url in [check.get("url", GENERIC_URL)] + check.get("more_urls", []):
        row = _run_check(dict(check, cmd=cmd, url=url), env, bundle)
        if not row or row[1] != "uninspected":
            return row
        skipped.append(urlsplit(url).hostname)
    return check["label"], "unknown", "connected, but Netskope does not inspect %s here, so this proves nothing" % (
        " or ".join(skipped))


def _run_check(check, env, bundle):
    cmd, url = list(check["cmd"]), check["url"]
    host = urlsplit(url)
    folder = tempfile.mkdtemp(prefix="ns-verify-")
    try:
        if not _usable(check, env):
            return None
        c.write_text(os.path.join(folder, "Fetch.java"), JAVA_FETCH)
        c.write_text(os.path.join(folder, "package.json"), '{"name": "ns-verify", "private": true}')
        c.write_text(os.path.join(folder, "yarn.lock"), "")
        c.write_text(os.path.join(folder, "nuget.csproj"), NUGET_PROJECT)
        for old, new in (("{url}", url), ("{dir}", folder), ("{host}", "%s:%d" % (host.hostname, host.port or 443))):
            cmd = [arg.replace(old, new) for arg in cmd]
            env = {name: value.replace(old, new) if name in check.get("env", {}) else value for name, value in env.items()}
        r = c.run(cmd, env=env, cwd=folder, timeout=90)
        status, detail = judge(r.returncode, r.stdout + "\n" + r.stderr, check.get("reached"))
        for pattern, reason in check.get("skip", []) if status == "unknown" else []:
            if re.search(pattern, r.stdout + r.stderr, re.I):
                return check["label"], "skipped", reason
        if status == "ok" and bundle and not _site_inspected(check, cmd, env, folder, bundle):
            status = "uninspected"
    except subprocess.TimeoutExpired:
        status, detail = "unknown", "no answer within 90 seconds"
    except OSError as e:
        status, detail = "unknown", str(e)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return check["label"], status, detail


def _site_inspected(check, cmd, env, folder, bundle):
    """False when the site that a check just reached is known not to be inspected."""
    if not any("{url}" in arg or "{host}" in arg for arg in check["cmd"]):
        return True                    # the tool chose the site itself, for example the registry it is set to use
    if is_inspected(bundle, check["url"]) is False:
        return False
    if not check.get("control"):
        return True
    # Netskope can leave out one program and still inspect others, so this script's own connection does not settle it
    public_only = os.path.join(folder, "public-only.pem")
    netskope = [pem for _, pem in c.netskope_certs(bundle)]
    c.write_text(public_only, "\n".join(p for p in c.split_pem(bundle) if not any(c.same_cert(p, n) for n in netskope)))
    cmd, extra = check["control"](cmd, public_only, tempfile.mkdtemp(dir=folder))
    try:
        r = c.run(cmd, env=dict(env, **extra), cwd=folder, timeout=90)
    except subprocess.TimeoutExpired:
        return True
    return judge(r.returncode, r.stdout + "\n" + r.stderr, check.get("reached"))[0] != "ok"


def is_inspected(bundle, url=GENERIC_URL):
    """Whether a Netskope certificate from the bundle vouches for `url`: True, False, or None when it cannot be reached.
    Without inspection every tool connects, whatever its settings, so --verify would prove nothing."""
    import socket
    parts = urlsplit(url)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata="".join(pem for _, pem in c.netskope_certs(bundle)))
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=15) as raw:
            with ctx.wrap_socket(raw, server_hostname=parts.hostname):
                return True
    except ssl.SSLCertVerificationError:
        return False
    except (OSError, ValueError):
        return None


def verify(selected=None, bundle=None, as_root=None):
    """Yield (label, status, detail) for the installed tools; `selected`: only those of these TOOLS entries; `bundle`:
    used to tell whether Netskope inspects the sites they connect to; `as_root`: only the checks marked so, or only the others."""
    env = new_terminal_env()
    names = [t["name"] for t in c.tools_for_this_os() if selected is None or c.named_in(t, selected)]
    for check in CHECKS:
        if as_root is not None and as_root != bool(check.get("as_root")):
            continue
        if any(name.startswith(check["entry"]) if check["entry"] != "Git" else name == "Git" for name in names):
            row = run_check(check, env, bundle)
            if row:
                yield row


# ---------------------------------------------------------- shared reporting
def report_uninstall(user=None, dry_run=False, quiet=False):
    """Run --uninstall, log it and return an exit code."""
    rows = uninstall(user, dry_run)
    for name, status, detail in rows:
        c.log("[%s] %s - %s" % (status.upper(), name, detail), quiet=quiet)
    undone, failed = (sum(1 for row in rows if row[1] == status) for status in ("undone", "fail"))
    if all(row[1] == "kept" for row in rows):
        c.log("Nothing to undo.", quiet=quiet)
    elif not dry_run:
        c.log("Uninstall finished: %d undone, %d failed." % (undone, failed), quiet=quiet)
    bundle = os.path.join(c.default_bundle_dir(), c.BUNDLE_NAME)
    if os.path.exists(bundle):
        c.log("The bundle stays at %s, because other accounts may use it. Delete it if none do." % bundle, quiet=quiet)
    if c.find_exe("canonical-livepatch"):
        c.log("Ubuntu Livepatch keeps its ca-certs setting. Change it by hand if you set it.", quiet=quiet)
    return 1 if failed else 0


def report_verify(bundle, selected=None, user=None, quiet=False):
    """Run --verify, log it and return an exit code: 0 all trusted, 1 a tool refuses the certificate, 3 some unclear."""
    bundle = bundle if bundle and c.count_certs(bundle) >= 2 else None
    inspected = is_inspected(bundle) if bundle else None
    if inspected is False:
        c.log("WARNING: %s is not inspected from this machine, so tools that connect prove little." % GENERIC_URL, quiet=quiet)
    elif inspected is None:
        c.log("WARNING: could not tell whether this connection is inspected.", quiet=quiet)
    rows = []
    if user and c.OS == "linux":          # Docker's service belongs to root there, and most users may not talk to it
        source = c.run_as_user(user, lambda: verify(selected, bundle, False)) + list(verify(selected, bundle, True))
    elif user:
        source = c.run_as_user(user, lambda: verify(selected, bundle))
    else:
        source = verify(selected, bundle)
    for row in source:
        rows.append(row)
        c.log("[%s] %s - %s" % (row[1].upper(), row[0], row[2]), quiet=quiet)
    count = {status: sum(1 for row in rows if row[1] == status) for status in ("ok", "fail", "unknown")}
    c.log("Verify finished: %(ok)d ok, %(fail)d refuse the certificate, %(unknown)d unclear." % count, quiet=quiet)
    return 1 if count["fail"] else 3 if count["unknown"] or not rows else 0
