"""Real tools against an inspected HTTPS connection.

For every tool installed on this machine:
  1. unconfigured, it must connect and refuse the server's certificate;
  2. the script configures it, in a throwaway home folder;
  3. in a new shell, the same command must get through.

Missing tools are skipped. List tools in NS_TEST_REQUIRE (comma-separated, or "all") to fail instead, as CI does.
"""
import json, os, re, shutil, subprocess, sys, unittest
from unittest import mock

from tests.support import InspectedServer, MACOS, Pki, REPO, SYSTEM_TESTS, WINDOWS, clean_env, read, temp_dir, write
import ns_tools_common as c
import ns_tools_manage as m

REQUIRED = {t.strip() for t in os.environ.get("NS_TEST_REQUIRE", "").split(",") if t.strip()}
TIMEOUT = 150

APPLY = ("import json, sys; sys.path.insert(0, sys.argv[1]); import ns_tools_common as c; "
         "tools = {t['name']: t for t in c.tools_for_this_os()}; "
         "print('RESULT=' + json.dumps([c.apply_tool(tools[n], sys.argv[2]) for n in sys.argv[3:]]))")

# Both run in their own process, like the scripts, so that only what was really stored counts.
VERIFY = ("import json, sys; sys.path.insert(0, sys.argv[1]); import ns_tools_manage as m; "
          "label, url, extra = sys.argv[2], sys.argv[3], json.loads(sys.argv[4]); env = m.new_terminal_env(); "
          "rows = [m.run_check(dict(k, url=url, env=dict(k.get('env', {}), **extra), cmd=k['cmd'] + sys.argv[5:]), env) "
          "for k in m.CHECKS if k['label'] == label]; print('RESULT=' + json.dumps([r for r in rows if r]))")
# Uninstalls only from the test's own folders: the machine's real certificate stores are out of bounds.
UNDO = ("import json, os, sys; sys.path.insert(0, sys.argv[1]); import ns_tools_manage as m; "
        "m._undo_linux_store = m._undo_winget = m._undo_arduino = m._undo_snowflake = lambda: []; "
        "m._undo_java = m._undo_java if 'nstest-' in os.environ.get('JAVA_HOME', '') else lambda: []; "
        "print('RESULT=' + json.dumps(m.uninstall()))")

NODE_FETCH = ("require('https').get(process.argv[1], r => r.resume())"
              ".on('error', e => { console.error(e.message); process.exit(1) })")
JAVA_FETCH = """public class Fetch { public static void main(String[] a) throws Exception {
  java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(a[0]).openConnection();
  System.out.println(c.getResponseCode()); } }
"""


def entry(prefix):
    """The one TOOLS entry whose name starts with `prefix`."""
    names = [t["name"] for t in c.tools_for_this_os() if t["name"].startswith(prefix)]
    assert len(names) == 1, "%r matches %r" % (prefix, names)
    return names[0]


class RealTools(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.holder = unittest.TestCase()
        folder = temp_dir(cls.holder)
        cls.pki = Pki(os.path.join(folder, "pki"))
        cls.server = InspectedServer(cls.pki)

    @classmethod
    def tearDownClass(cls):
        cls.server.close()
        cls.holder.doCleanups()

    def setUp(self):
        if WINDOWS and not SYSTEM_TESTS:
            self.skipTest("writes to the Windows registry; set NS_TEST_SYSTEM=1 to allow it")
        self.home = temp_dir(self)
        self.work = temp_dir(self)
        self.server.reset()

    # ---- helpers
    def need(self, name, exe=None):
        path = c.find_exe(exe or name)
        if not path:
            if name in REQUIRED or "all" in REQUIRED:
                self.fail("%s is required in this run but is not installed" % name)
            self.skipTest("%s is not installed" % name)
        return path

    def run_tool(self, cmd, env, stdin=None):
        cmd = [c.find_exe(cmd[0]) or cmd[0]] + cmd[1:]
        profile = os.path.join(self.home, ".zshrc" if MACOS else ".bashrc")
        if not WINDOWS and os.path.exists(profile):       # what a new terminal would load
            cmd = ["zsh" if MACOS else "bash", "-c", '. "$0"; exec "$@"', profile] + cmd
        try:
            r = subprocess.run(cmd, env=env, cwd=self.work, input=stdin or "", stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, errors="replace", timeout=TIMEOUT)
            return r.stdout
        except subprocess.TimeoutExpired as e:
            return "TIMEOUT %r" % (e.stdout,)

    def registry_env(self):
        import winreg
        found = {}
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            for tool in c.TOOLS:
                for var in [tool["var"]] + list(tool.get("windows_env", {})) if tool.get("var") else []:
                    try:
                        found[var] = winreg.QueryValueEx(key, var)[0]
                    except OSError:
                        pass
        return found

    def clear_registry(self):
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            for name in self.registry_env():
                winreg.DeleteValue(key, name)

    def script(self, code, env, *args):
        env = dict(env, SHELL=shutil.which("zsh" if MACOS else "bash") or "")
        r = subprocess.run([sys.executable, "-c", code, REPO] + list(args), env=env, cwd=self.work, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True, errors="replace")
        line = [x for x in r.stdout.splitlines() if x.startswith("RESULT=")]
        self.assertTrue(line, r.stdout + r.stderr)
        return json.loads(line[0][len("RESULT="):])

    def verify(self, expected, env, label, url=None, extra=None, args=()):
        self.server.reset()
        rows = self.script(VERIFY, env, label, url or self.server.url + "/verify", json.dumps(extra or {}), *args)
        self.assertEqual([row[1] for row in rows], [expected], rows)

    def undo(self, env):
        rows = self.script(UNDO, env)
        self.assertTrue(rows, "nothing was undone")
        self.assertEqual({row[1] for row in rows}, {"undone"}, rows)
        self.assertEqual(self.script(UNDO, env), [], "a second uninstall must find nothing")
        self.assertFalse(os.path.exists(os.path.join(self.home, ".netskope-dev-tools.json")))

    def configure(self, env, *entries):
        for name, (status, detail) in zip(entries, self.script(APPLY, env, self.pki.bundle, *entries)):
            self.assertEqual(status, "ok", "%s: %s" % (name, detail))
        if WINDOWS:
            new = self.registry_env()
            self.addCleanup(self.clear_registry)
            return dict(env, **new)
        return env

    def check(self, cmd, *entries, env=None, stdin=None, verify=None):
        """`verify`: the label of the tool's --verify check, or arguments for self.verify()."""
        verify = dict(label=verify) if isinstance(verify, str) else verify
        clean = env = clean_env(self.home, **(env or {}))
        out = self.run_tool(cmd, env, stdin)
        self.assertGreater(self.server.attempts, 0, "the tool never connected, so this test proves nothing:\n" + out)
        self.assertEqual(self.server.requests, [], "the tool accepted an untrusted certificate:\n" + out)
        if verify:
            self.verify("fail", clean, **verify)
        env = self.configure(env, *entries)
        self.server.reset()
        out = self.run_tool(cmd, env, stdin)
        self.assertTrue(self.server.requests, "still refused after configuration (%d connections):\n%s"
                        % (self.server.attempts, out))
        if verify:
            self.verify("ok", clean, **verify)
        self.undo(clean)
        self.server.reset()
        out = self.run_tool(cmd, clean, stdin)
        self.assertGreater(self.server.attempts, 0, out)
        self.assertEqual(self.server.requests, [], "still trusted after --uninstall:\n" + out)

    # ---- SSL_CERT_FILE
    def test_openssl(self):
        self.need("openssl")
        self.check(["openssl", "s_client", "-quiet", "-verify_return_error", "-connect", self.server.url[8:]],
                   entry("OpenSSL"), stdin="GET /openssl HTTP/1.0\n\n",
                   verify="OpenSSL")

    def test_ruby(self):
        self.need("ruby")
        self.check(["ruby", "-rnet/http", "-e", "Net::HTTP.get(URI(ARGV[0]))", self.server.url + "/ruby"], entry("OpenSSL"),
                   verify="Ruby")

    def test_go(self):
        if WINDOWS or MACOS:
            self.skipTest("Go reads only the OS store on this system; see test_system.py")
        self.need("go")
        self.check(["go", "list", "-m", "-versions", "example.com/x"], entry("OpenSSL"),
                   env=dict(GOPROXY=self.server.url, GONOSUMDB="*", GOFLAGS="-mod=mod", GOTOOLCHAIN="local"),
                   verify="Go")

    def test_svn(self):
        self.need("svn")
        self.check(["svn", "--non-interactive", "ls", self.server.localhost + "/svn"], entry("OpenSSL"),
                   verify=dict(label="Subversion", url=self.server.localhost + "/svn"))

    def test_glab(self):
        self.need("glab")
        self.check(["glab", "api", "projects"], entry("OpenSSL"),
                   env=dict(GITLAB_HOST=self.server.url, GITLAB_TOKEN="x"))

    def test_curl(self):
        self.need("curl")
        if WINDOWS:
            self.skipTest("curl on Windows uses the OS store; see test_system.py")
        self.check(["curl", "-sS", self.server.url + "/curl"], entry("cURL"),
                   verify="cURL")

    # ---- other environment variables
    def test_git(self):
        self.need("git")
        self.check(["git", "ls-remote", self.server.url + "/repo.git"], "Git",
                   # Git for Windows may default to schannel, which reads the Windows store; see test_system.py
                   env=dict(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.sslBackend", GIT_CONFIG_VALUE_0="openssl")
                   if WINDOWS else None, verify=dict(label="Git", url=self.server.url + "/repo.git"))

    def test_python_requests(self):
        python = os.environ.get("NS_TEST_PYTHON", sys.executable)
        if subprocess.run([python, "-c", "import requests"], stderr=subprocess.DEVNULL).returncode:
            self.need("requests")
        self.check([python, "-c", "import requests, sys; requests.get(sys.argv[1])", self.server.url + "/requests"],
                   entry("Python Requests"),
                   verify="Python Requests")

    def test_openai_for_python(self):
        python = os.environ.get("NS_TEST_PYTHON", sys.executable)
        if subprocess.run([python, "-c", "import openai"], stderr=subprocess.DEVNULL).returncode:
            self.need("openai", "no-such-tool")
        self.check([python, "-c", "import openai, sys; openai.OpenAI(api_key='x', base_url=sys.argv[1], max_retries=0).models.list()",
                    self.server.url + "/v1"], entry("OpenAI for Python"), verify=dict(label="OpenAI for Python", url=self.server.url + "/v1"))

    def test_nuget(self):
        if WINDOWS or MACOS:
            self.skipTest(".NET uses the OS store on this system")
        self.need("dotnet")
        write(os.path.join(self.home, ".nuget", "NuGet", "NuGet.Config"),
              '<configuration><packageSources><clear/><add key="x" value="%s/v3/index.json"/></packageSources></configuration>'
              % self.server.url)
        project = write(os.path.join(self.work, "x.csproj"), m.NUGET_PROJECT)
        self.check(["dotnet", "restore", project], entry("NuGet"),
                   env=dict(DOTNET_CLI_TELEMETRY_OPTOUT="1", MSBUILDDISABLENODEREUSE="1", DOTNET_CLI_USE_MSBUILD_SERVER="0"),
                   verify="NuGet")

    def test_swift_package_manager(self):
        self.need("swift")
        write(os.path.join(self.work, "Package.swift"), '// swift-tools-version:5.5\nimport PackageDescription\n'
              'let package = Package(name: "x", dependencies: [.package(url: "%s/repo.git", from: "1.0.0")])\n' % self.server.url)
        self.check(["swift", "package", "--disable-sandbox", "resolve"], "Git")

    @unittest.skipUnless(MACOS, "macOS only")
    def test_sourcetree(self):
        """Sourcetree runs Git without the shell's variables, so Git's own configuration must be enough."""
        self.need("git")
        self.check(["git", "ls-remote", self.server.url + "/repo.git"], entry("Sourcetree"))

    def test_jetbrains_ide(self):
        """NS_TEST_JETBRAINS is the folder of an unpacked IDE. Its plugin installer runs without a window."""
        folder = os.environ.get("NS_TEST_JETBRAINS")
        if WINDOWS or MACOS or not folder:
            self.need("jetbrains", "no-such-tool")
        self.check([os.path.join(folder, json.loads(read(os.path.join(folder, "product-info.json")))["launch"][0]["launcherPath"]), "installPlugins", "org.example.none", self.server.url + "/plugins"],
                   entry("JetBrains IDEs"), env=dict(XDG_CONFIG_HOME=os.path.join(self.home, ".config"),
                                                     XDG_CACHE_HOME=os.path.join(self.home, ".cache")))

    def test_android_studio_gradle(self):
        """Android Studio's Gradle differs from the command-line one only in the Java it runs on."""
        self.need("gradle")
        extra = dict(GRADLE_USER_HOME=os.path.join(self.home, ".gradle"))       # Java does not look at HOME
        env = clean_env(self.home, **extra)
        with mock.patch.dict(os.environ, env, clear=True):
            os.makedirs(os.path.join(c.app_config_dir(), "Google", "AndroidStudio2026.2"))
        write(os.path.join(self.work, "settings.gradle"), "")
        write(os.path.join(self.work, "build.gradle"), "repositories { maven { url = '%s/m2' } }\n"
              "configurations { x }\ndependencies { x 'a:b:1' }\ntasks.register('fetch') { doLast { configurations.x.files } }\n"
              % self.server.url)
        # a background process would keep the output open, and on Windows the test would wait for it for hours
        self.check(["gradle", "--no-daemon", "-q", "fetch"], entry("Android Studio"), env=extra)

    def test_pip(self):
        self.need("pip")          # pip 25.1 on Python 3.14 crashes on an IP address
        self.check(["pip", "download", "--retries", "0", "--index-url", self.server.localhost + "/simple", "ns-test"],
                   entry("Python Requests"),
                   verify=dict(label="pip", extra=dict(PIP_INDEX_URL=self.server.localhost + "/simple")))

    def test_azure_cli(self):
        self.need("az")
        self.check(["az", "rest", "--skip-authorization-header", "--url", self.server.url + "/az"], entry("Python Requests"),
                   verify="Azure CLI")

    def test_oci_cli(self):
        self.need("oci")
        key = os.path.join(self.work, "oci.key")
        subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, stderr=subprocess.DEVNULL)
        config = write(os.path.join(self.work, "oci.cfg"),
                       "[DEFAULT]\nuser=ocid1.user.oc1..a\ntenancy=ocid1.tenancy.oc1..a\nregion=us-ashburn-1\n"
                       "fingerprint=%s\nkey_file=%s\n" % (":".join(["00"] * 16), key))
        self.check(["oci", "--no-retry", "--config-file", config, "raw-request", "--http-method", "GET", "--target-uri",
                    self.server.url + "/oci"], entry("Python Requests"),
                   env=dict(OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING="True"))

    def test_aws(self):
        self.need("aws")
        self.check(["aws", "--endpoint-url", self.server.url, "--no-sign-request", "--region", "us-east-1", "s3", "ls"],
                   entry("AWS CLI"), env=dict(AWS_MAX_ATTEMPTS="1"),
                   verify="AWS CLI")

    def test_node(self):
        self.need("node")
        self.check(["node", "-e", NODE_FETCH, self.server.url + "/node"], entry("NodeJS / "),
                   verify="Node.js")

    def test_heroku(self):
        self.need("heroku")
        self.check(["heroku", "apps"], entry("NodeJS / "), env=dict(HEROKU_HOST=self.server.url, HEROKU_API_KEY="x"))

    def test_cargo(self):
        self.need("cargo")
        self.check(["cargo", "search", "zz", "--index", "sparse+%s/index/" % self.server.url], entry("Cargo"),
                   env=dict(CARGO_NET_RETRY="0", CARGO_HOME=os.path.join(self.home, ".cargo")),
                   verify=dict(label="Cargo", url=self.server.url + "/index/"))

    # ---- the tool's own configuration
    def test_npm(self):
        self.need("npm")
        self.check(["npm", "view", "zz", "--registry", self.server.url + "/", "--fetch-retries", "0"], entry("npm"),
                   verify=dict(label="npm", extra=dict(npm_config_registry=self.server.url + "/")))

    def test_pnpm(self):
        self.need("pnpm")
        self.check(["pnpm", "view", "zz", "--registry", self.server.url + "/"], entry("npm"),
                   env=dict(npm_config_fetch_retries="0"),
                   verify=dict(label="pnpm", args=["--registry", self.server.url + "/"]))

    def test_yarn_classic(self):
        self._yarn("yarn1", lambda major: major == 1, ["yarn", "info", "zz", "--registry", self.server.url + "/"])

    def test_yarn_berry(self):
        self._yarn("yarn-berry", lambda major: major >= 2, ["yarn", "npm", "info", "zz"],
                   env=dict(YARN_NPM_REGISTRY_SERVER=self.server.url, YARN_HTTP_RETRY="0", YARN_ENABLE_TELEMETRY="0"))

    SHARED_YARN = "root's Yarn 1 ignores HOME and writes to /usr/local/share; set NS_TEST_SYSTEM=1 to allow it"

    @staticmethod
    def yarn_is_shared(major):
        return major == 1 and not WINDOWS and os.geteuid() == 0 and not SYSTEM_TESTS

    def _yarn(self, label, wanted, cmd, env=None):
        """CI keeps each Yarn in its own folder: NS_TEST_YARN1 / NS_TEST_YARN_BERRY put that folder first on PATH."""
        folder = os.environ.get("NS_TEST_" + label.upper().replace("-", "_"))
        path = (folder + os.pathsep if folder else "") + os.environ["PATH"]
        exe = shutil.which("yarn.cmd" if WINDOWS else "yarn", path=path)
        version = subprocess.run([exe, "--version"], stdout=subprocess.PIPE, text=True, cwd=self.work,
                                 env=clean_env(self.home)).stdout if exe else ""
        if not re.match(r"\d+\.", version) or not wanted(int(version.split(".")[0])):
            self.need(label, "no-such-tool")
        if self.yarn_is_shared(int(version.split(".")[0])):
            self.skipTest(self.SHARED_YARN)
        write(os.path.join(self.work, "package.json"), '{"name": "ns-test", "private": true}')
        write(os.path.join(self.work, "yarn.lock"), "")
        self.check([exe] + cmd[1:], entry("Yarn"), env=dict(env or {}, PATH=path),
                   verify=dict(label="Yarn", extra=env, args=cmd[3:]) if env is None else dict(label="Yarn", extra=env))

    def test_composer(self):
        self.need("composer")
        folder = os.path.join(self.home, "composer")
        write(os.path.join(folder, "config.json"), json.dumps(
            {"repositories": [{"type": "composer", "url": self.server.url}, {"packagist.org": False}]}))
        self.check(["composer", "show", "--no-interaction", "-a", "ns/test"], entry("Composer"),
                   env=dict(COMPOSER_ALLOW_SUPERUSER="1", COMPOSER_HOME=folder), verify="Composer")

    def test_conda(self):
        self.need("conda")
        self.check(["conda", "search", "--override-channels", "-c", self.server.url + "/channel", "zz"], entry("Conda"),
                   env=dict(CONDA_REMOTE_MAX_RETRIES="0"),
                   verify="Conda")

    def test_gcloud(self):
        self.need("gcloud")
        self.check(["gcloud", "projects", "describe", "ns-test"], entry("gcloud"),
                   env=dict(CLOUDSDK_AUTH_DISABLE_CREDENTIALS="1", CLOUDSDK_CORE_DISABLE_PROMPTS="1",
                            CLOUDSDK_API_ENDPOINT_OVERRIDES_CLOUDRESOURCEMANAGER=self.server.url + "/"),
                   verify="gcloud")

    def test_mercurial(self):
        self.need("hg")
        self.check(["hg", "identify", self.server.localhost + "/hg"], entry("Mercurial"),
                   verify=dict(label="Mercurial", url=self.server.localhost + "/hg"))

    # ---- values that were there before
    def test_uninstall_restores_earlier_values(self):
        """Two runs, then --uninstall: the setting from before the first run must be back."""
        earlier = os.path.join(self.home, "netskope", c.BUNDLE_NAME)      # their own file, under the script's file name
        os.makedirs(os.path.dirname(earlier))
        shutil.copy(self.pki.root, earlier)
        env = clean_env(self.home, COMPOSER_HOME=os.path.join(self.home, "composer"), COMPOSER_ALLOW_SUPERUSER="1")
        with mock.patch.dict(os.environ, env, clear=True):
            for prefix in ("npm", "Yarn", "Composer", "Conda", "gcloud"):
                tool = next(t for t in c.TOOLS if t["name"].startswith(prefix))
                if not c.find_exe(tool["exes"][0]) or (prefix == "Yarn" and self.yarn_is_shared(c.yarn_major())):
                    continue
                with self.subTest(prefix):
                    get, set_, unset = c.tool_setting(tool)
                    c.run([arg.replace("{value}", earlier) for arg in set_], cwd=self.home)
                    # Cleanups run after the patch above has ended, so without env this would clear the real home's setting.
                    self.addCleanup(c.run, unset, cwd=self.home, env=env)
                    self.assertEqual(os.path.normpath(c.read_setting(tool, get)), os.path.normpath(earlier))
                    self.configure(env, tool["name"])
                    self.configure(env, tool["name"])
                    self.assertEqual(os.path.normpath(c.read_setting(tool, get)), os.path.normpath(self.pki.bundle))
                    self.undo(env)
                    self.assertEqual(os.path.normpath(c.read_setting(tool, get)), os.path.normpath(earlier))

    def test_uninstall_leaves_nothing_of_npm_in_yarn(self):
        """Yarn 1 also reads npm's cafile, so with npm configured first it seems to have an earlier value."""
        self.need("npm")
        env = clean_env(self.home)
        with mock.patch.dict(os.environ, env, clear=True):
            if not c.find_exe("yarn") or c.yarn_major() != 1:
                self.skipTest("Yarn 1 is not the default yarn")
            if self.yarn_is_shared(1):
                self.skipTest(self.SHARED_YARN)
            self.configure(env, entry("npm"), entry("Yarn"))
            self.undo(env)
            tool = next(t for t in c.TOOLS if t["name"] == entry("Yarn"))
            self.assertIsNone(c.read_setting(tool, c.tool_setting(tool)[0]))

    def test_cached_answer_is_not_ok(self):
        """Having fetched the package before, npm answers from its cache when it refuses the certificate."""
        self.need("npm")

        def packument(handler):
            name = handler.path.strip("/").split("/")[0].split("?")[0]
            version = dict(name=name, version="1.0.0", dist=dict(tarball=self.server.url + "/x.tgz", shasum="0" * 40))
            return 200, "application/json", json.dumps(
                {"name": name, "dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": version}}).encode()
        self.addCleanup(setattr, self.server, "respond", self.server.respond)
        self.server.respond = packument
        env = clean_env(self.home, npm_config_fetch_retries="0")
        registry = ["--registry", self.server.url + "/"]           # pnpm 12 ignores npm's variable for it
        labels = [("npm", ["npm", "view", "npm", "version"] + registry)]
        if c.find_exe("pnpm"):
            labels.append(("pnpm", ["pnpm", "view", "pnpm", "version"] + registry))
        trusting = self.configure(env, entry("npm"))
        for label, cmd in labels:
            self.assertIn("1.0.0", self.run_tool(cmd, trusting))
        self.undo(env)
        for label, cmd in labels:
            with self.subTest(label):
                self.verify("fail", env, label, args=registry)

    # ---- Java trust store, on a copy so the installed JDK stays as it is
    def _java(self):
        self.need("keytool")
        out = subprocess.run([self.need("java"), "-XshowSettings:properties", "-version"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, env=clean_env(self.home)).stdout
        real = re.search(r"java\.home = (.+)", out).group(1).strip()
        store = os.path.join(self.work, "jdk", "lib", "security", "cacerts")
        os.makedirs(os.path.dirname(store))
        shutil.copyfile(os.path.join(real, "lib", "security", "cacerts"), store)
        # keytool configures the copy through JAVA_HOME; the tools under test run on the real JDK with that store
        return real, store, os.path.join(self.work, "jdk")

    def _check_java(self, cmd, env, home, verify=None):
        env = clean_env(self.home, **env)
        out = self.run_tool(cmd, env)
        self.assertGreater(self.server.attempts, 0, out)
        self.assertEqual(self.server.requests, [], out)
        if verify:
            self.verify("fail", env, "Java", extra=verify)
        self.configure(dict(env, JAVA_HOME=home), entry("Java"))
        self.server.reset()
        out = self.run_tool(cmd, env)
        self.assertTrue(self.server.requests, out)
        if verify:
            self.verify("ok", env, "Java", extra=verify)
        self.undo(dict(env, JAVA_HOME=home))
        self.server.reset()
        self.run_tool(cmd, env)
        self.assertEqual(self.server.requests, [])

    def test_java(self):
        real, store, home = self._java()
        source = write(os.path.join(self.work, "Fetch.java"), JAVA_FETCH)
        self._check_java(["java", "-Djavax.net.ssl.trustStore=" + store, source, self.server.url + "/java"], {}, home,
                         verify=dict(JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=" + store.replace("\\", "/")))

    def test_maven(self):
        self.need("mvn")
        real, store, home = self._java()
        settings = write(os.path.join(self.work, "settings.xml"),
                         "<settings><mirrors><mirror><id>t</id><mirrorOf>*</mirrorOf><url>%s/maven</url></mirror></mirrors>"
                         "</settings>" % self.server.url)
        self._check_java(["mvn", "-B", "-U", "-s", settings, "-Dmaven.repo.local=" + os.path.join(self.work, "m2"),
                          "dependency:get", "-Dartifact=a:b:1"],
                         dict(JAVA_HOME=real, MAVEN_OPTS='-Djavax.net.ssl.trustStore=%s' % store), home)

    def test_gradle(self):
        self.need("gradle")
        real, store, home = self._java()
        write(os.path.join(self.work, "settings.gradle"), "")
        write(os.path.join(self.work, "build.gradle"),
              "repositories { maven { url = '%s/gradle' } }\nconfigurations { x }\ndependencies { x 'a:b:1' }\n" % self.server.url)
        self._check_java(["gradle", "--no-daemon", "--refresh-dependencies", "-Djavax.net.ssl.trustStore=" + store.replace("\\", "/"),
                          "dependencies", "--configuration", "x"],
                         dict(JAVA_HOME=real, GRADLE_USER_HOME=os.path.join(self.home, ".gradle")), home)


if __name__ == "__main__":
    unittest.main()
