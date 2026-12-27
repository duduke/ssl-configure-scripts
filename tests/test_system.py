"""Tests that change the machine itself: other accounts, the OS certificate store, the Windows registry.

They run only with NS_TEST_SYSTEM=1, as root (macOS/Linux) or administrator (Windows). Use a throwaway machine."""
import json, os, re, shutil, subprocess, sys, time, unittest
from unittest import mock

from tests.support import (InspectedServer, MACOS, Pki, SYSTEM_TESTS, WINDOWS, clean_env, copy_scripts, read, temp_dir,
                           write)
from tests.test_tools import NODE_FETCH, entry
import ns_tools_common as c
import ns_tools_manage as m


SNOWFLAKE = "Driver=%s;Server=localhost;Port=%d;Account=x;uid=u;pwd=p;login_timeout=10"


class SystemTest(unittest.TestCase):
    def setUp(self):
        if not SYSTEM_TESTS:
            self.skipTest("set NS_TEST_SYSTEM=1 on a throwaway machine")
        if not WINDOWS and not c.is_root():
            self.skipTest("needs root")
        self.home = temp_dir(self)
        self.pki = Pki(os.path.join(temp_dir(self), "pki"))
        self.server = InspectedServer(self.pki)
        self.addCleanup(self.server.close)

    def reaches_server(self, cmd, **env):
        self.server.reset()
        cmd = [c.find_exe(cmd[0])] + cmd[1:]
        r = subprocess.run(cmd, env=clean_env(self.home, **env), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, errors="replace", timeout=60)
        self.output = r.stdout
        self.assertGreater(self.server.attempts, 0, r.stdout)
        return bool(self.server.requests)

    def deployment(self, *names):
        folder = copy_scripts(temp_dir(self))
        shutil.copy(self.pki.bundle, os.path.join(folder, c.BUNDLE_NAME))
        write(os.path.join(folder, "ns_tools_config.json"), json.dumps(dict(os=c.OS, selected=list(names))))
        return folder


@unittest.skipIf(WINDOWS, "macOS/Linux only")
class DeployAsRoot(SystemTest):
    def test_settings_go_to_the_user(self):
        import pwd
        if MACOS:
            user = os.environ.get("SUDO_USER") or self.skipTest("run with sudo")
        else:
            user = "nstest"
            subprocess.run(["useradd", "-m", "-s", "/bin/bash", user], check=True)
            self.addCleanup(subprocess.run, ["userdel", "-r", user], stderr=subprocess.DEVNULL)
        account = pwd.getpwnam(user)
        if not MACOS and shutil.which("keytool"):
            self.check_user_java(account)
        names = ["Git", entry("Mercurial")] + ([entry("npm")] if c.find_exe("npm") else [])
        folder = self.deployment(*names)
        os.chmod(folder, 0o700)                      # MDM agents keep their files private to root
        profile, hgrc = (os.path.join(account.pw_dir, name) for name in (".zshrc" if MACOS else ".bashrc", ".hgrc"))
        root_files = [os.path.join(self.home, os.path.basename(f)) for f in (profile, hgrc)]
        env = clean_env(self.home, NS_BUNDLE_DIR=os.path.join(account.pw_dir, "store"))
        r = subprocess.run([sys.executable, os.path.join(folder, "ns_deploy_tools.py"), "--user", user], env=env)
        self.assertEqual(r.returncode, 0, read(os.path.join(folder, "ns_tools.log")))
        for path, setting in ((profile, "GIT_SSL_CAINFO"), (hgrc, "cacerts")):
            self.assertIn(setting, read(path))
            self.assertEqual(os.stat(path).st_uid, account.pw_uid)
        for path in root_files:
            self.assertFalse(os.path.exists(path), path)
        r = subprocess.run([sys.executable, os.path.join(folder, "ns_deploy_tools.py"), "--uninstall", "--user", user], env=env)
        self.assertEqual(r.returncode, 0, read(os.path.join(folder, "ns_tools.log")))
        self.assertNotIn("GIT_SSL_CAINFO", c.read_text(profile))
        self.assertNotIn("cacerts", c.read_text(hgrc))
        self.assertFalse(os.path.exists(os.path.join(account.pw_dir, ".netskope-dev-tools.json")))

    def check_user_java(self, account):
        """A Java in the user's home folder, as SDKMAN installs it, is configured as that user."""
        keytool, home = shutil.which("keytool"), os.path.join(account.pw_dir, "jdk")
        store = os.path.join(home, "lib", "security", "cacerts")
        for name, body in (("java", "echo '    java.home = %s' >&2" % home),
                           ("keytool", 'id -un >> "%s/ran-as"\nexec "%s" "$@"' % (home, keytool))):
            os.chmod(write(os.path.join(home, "bin", name), "#!/bin/sh\n%s\n" % body), 0o755)
        os.makedirs(os.path.dirname(store))
        subprocess.run([keytool, "-importcert", "-noprompt", "-alias", "other", "-file", self.pki.root, "-keystore", store,
                        "-storepass", "changeit"], check=True, stderr=subprocess.DEVNULL)
        write(os.path.join(account.pw_dir, ".bash_profile"), "# login shells stop here and do not read .bashrc\n")
        with open(os.path.join(account.pw_dir, ".bashrc"), "a") as f:
            f.write("export JAVA_HOME=%s\n" % home)

        def aliases():
            return subprocess.run([keytool, "-list", "-keystore", store, "-storepass", "changeit"], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True).stdout.count("netskope-")
        bundle = shutil.copy(self.pki.bundle, os.path.join(home, "bundle.pem"))
        subprocess.run(["chown", "-R", account.pw_name, home], check=True)
        rows = c.run_as_user(account.pw_name, lambda: c.java_import_for_user(bundle))
        self.assertIn((c.USER_JAVA, "ok"), [row[:2] for row in rows], rows)
        self.assertEqual(aliases(), 2)
        rows = c.run_as_user(account.pw_name, lambda: (step.run() for step in m._undo_user_java()))
        self.assertEqual([row[1] for row in rows], ["undone"] * 2, rows)
        self.assertEqual(aliases(), 0)
        self.assertEqual(set(read(os.path.join(home, "ran-as")).split()), {account.pw_name})


class MachineFolder(SystemTest):
    """The shared folder for the bundle, when somebody without administrator rights was there first."""

    def test_only_administrators_can_change_it(self):
        folder = c.MACHINE_BUNDLE_DIR
        if os.path.exists(folder):
            self.skipTest("%s already exists" % folder)
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        own = write(os.path.join(folder, "netskope-cert-bundle-tools.pem"), "planted")
        if WINDOWS:
            for path in (folder, own):
                subprocess.run(["icacls", path, "/grant", "*S-1-1-0:F"], check=True, stdout=subprocess.DEVNULL)
        else:
            for path in (folder, own):
                os.chmod(path, 0o777)
                os.chown(path, 12345, 12345)
        with mock.patch.dict(os.environ):
            os.environ.pop("NS_BUNDLE_DIR", None)
            self.assertEqual(c.install_bundle(self.pki.bundle), own)
        self.assertEqual(read(own), read(self.pki.bundle))
        for path in (folder, own):
            if WINDOWS:
                script = ("$a = Get-Acl -LiteralPath $env:NS_PATH; $sid = [Security.Principal.SecurityIdentifier]; "
                          "$a.GetOwner($sid).Value; $a.GetAccessRules($true, $true, $sid) | "
                          "% { $_.IdentityReference.Value + ' ' + $_.FileSystemRights }")
                r = subprocess.run(["powershell", "-NoProfile", "-Command", script], env=dict(os.environ, NS_PATH=path),
                                   stdout=subprocess.PIPE, text=True, check=True)
                owner, *rules = r.stdout.splitlines()
                self.assertIn(owner, ("S-1-5-32-544", "S-1-5-18"), r.stdout)
                self.assertEqual(sorted(rules), ["S-1-5-18 FullControl", "S-1-5-32-544 FullControl",
                                                 "S-1-5-32-545 ReadAndExecute, Synchronize"], r.stdout)
            else:
                info = os.stat(path)
                self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o7777), (0, 0, 0o755 if path == folder else 0o644))


@unittest.skipIf(WINDOWS or MACOS, "Linux only")
class LinuxStore(SystemTest):
    def test_os_store(self):
        fetch = ["curl", "-sS", self.server.url + "/store"]
        self.assertFalse(self.reaches_server(fetch))
        self.addCleanup(self.remove)
        tool = next(t for t in c.TOOLS if t["method"] == "linux_store")
        self.assertEqual(c.apply_tool(tool, self.pki.bundle)[0], "ok")
        self.assertTrue(self.reaches_server(fetch), self.output)
        if os.path.isdir("/etc/ssl/certs") and shutil.which("update-ca-certificates"):
            r = subprocess.run(["openssl", "verify", "-no-CAfile", "-CApath", "/etc/ssl/certs", self.pki.intermediate],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
        if c.node_supports_system_ca_env(c.node_version()):
            node = ["node", "-e", NODE_FETCH, self.server.url + "/node"]
            self.assertFalse(self.reaches_server(node))
            self.assertTrue(self.reaches_server(node, NODE_USE_SYSTEM_CA="1"), self.output)
        self.assertEqual(self.traces(), 4 if self.debian_java() else 2)
        # after a CA rotation, the hash links and Debian's copy for Java must follow
        rotated = Pki(os.path.join(self.home, "rotated"), "New")
        self.assertEqual(c.apply_tool(tool, rotated.bundle)[0], "ok")
        self.assertFalse(self.reaches_server(fetch), self.output)
        self.assertEqual(c.apply_tool(tool, self.pki.bundle)[0], "ok")
        self.assertTrue(self.reaches_server(fetch), self.output)
        self.assertEqual([step.run()[1] for step in m._undo_linux_store()], ["undone"])
        self.assertFalse(self.reaches_server(fetch), self.output)
        self.assertEqual(self.traces(), 0)
        self.assertEqual(list(m._undo_linux_store()), [])

    def other_machine(self, *names, address=None):
        """A server that this machine reaches under other names than localhost."""
        pki = Pki(os.path.join(temp_dir(self), "pki"), names=names)
        server = InspectedServer(pki, address="0.0.0.0")
        self.addCleanup(server.close)
        address = address or subprocess.run(["hostname", "-I"], stdout=subprocess.PIPE, text=True).stdout.split()[0]
        hosts = read("/etc/hosts")
        self.addCleanup(write, "/etc/hosts", hosts)
        write("/etc/hosts", hosts + "\n" + "".join("%s %s\n" % (address, name) for name in names))
        return pki, server

    def test_docker_after_a_restart(self):
        if not shutil.which("dockerd") or subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            self.skipTest("Docker is not running")
        pki, server = self.other_machine("nstest.example")
        pull = ["docker", "pull", "nstest.example:%d/x" % server.port]

        def requests():
            server.reset()
            self.output = subprocess.run(pull, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
            self.assertGreater(server.attempts, 0, self.output)
            return server.requests
        self.assertEqual(requests(), [])
        self.assertEqual(m.judge(1, self.output)[0], "fail", self.output)
        self.addCleanup(self.remove)
        status, detail = c.apply_tool(next(t for t in c.TOOLS if t["method"] == "linux_store"), pki.bundle)
        self.assertEqual(status, "ok")
        self.assertIn("restart Docker", detail)
        subprocess.run(["systemctl", "restart", "docker"], check=True)
        self.assertTrue(requests(), self.output)

    def test_azure_storage_explorer(self):
        """NS_TEST_STORAGE_EXPLORER is the unpacked application. When it starts, it looks for news on these sites."""
        folder = os.environ.get("NS_TEST_STORAGE_EXPLORER") or self.skipTest("Storage Explorer is not installed")
        pki, server = self.other_machine("raw.githubusercontent.com", "aka.ms", "www.microsoft.com", address="127.0.0.2")
        # the application expects port 443, which another program may hold (it did on a GitHub runner)
        redirect = ["OUTPUT", "-p", "tcp", "-d", "127.0.0.2", "--dport", "443", "-j", "REDIRECT", "--to-ports", str(server.port)]
        subprocess.run(["iptables", "-t", "nat", "-I"] + redirect, check=True)
        self.addCleanup(subprocess.run, ["iptables", "-t", "nat", "-D"] + redirect)
        env = clean_env(self.home, XDG_CONFIG_HOME=os.path.join(self.home, ".config"))

        def start():
            server.reset()
            r = subprocess.run(["timeout", "-k", "5", "40", "dbus-run-session", "--", "sh", "-c",      # it needs an unlocked keyring
                                "echo x | gnome-keyring-daemon --unlock --components=secrets; "
                                'exec xvfb-run -a "$0" --no-sandbox', os.path.join(folder, "StorageExplorerExe")],
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            self.assertGreater(server.attempts, 0, r.stdout[-3000:])
            return server.requests
        self.assertEqual(start(), [])
        with mock.patch.dict(os.environ, env, clear=True):
            status, detail = c.storage_explorer_configure(pki.bundle)
            self.assertEqual(status, "ok", detail)
            self.assertTrue(start())
            self.assertEqual([step.run()[1] for step in m._undo_storage_explorer()], ["undone"])
        self.assertEqual(start(), [])

    def test_snowflake_odbc(self):
        if not shutil.which("isql") or not c.snowflake_settings():
            self.skipTest("the Snowflake ODBC driver 3.x is not installed")
        connect = ["isql", "-v", "-k", SNOWFLAKE % ("/usr/lib/snowflake/odbc/lib/libSnowflake.so", self.server.port)]
        before = read(c.snowflake_settings()[0])
        self.assertFalse(self.reaches_server(connect), self.output)
        for _ in range(2):
            self.assertEqual(c.snowflake_configure(self.pki.bundle)[0], "ok")
        self.assertTrue(self.reaches_server(connect), self.output)
        self.assertEqual([step.run()[1] for step in m._undo_snowflake()], ["undone"])
        self.assertEqual(read(c.snowflake_settings()[0]), before)

    @staticmethod
    def debian_java():
        return os.path.exists("/etc/ca-certificates/update.d/jks-keystore") and shutil.which("keytool")

    def traces(self):
        """How many names in the OS store and in Debian's copy for Java still mention Netskope. Dangling links count."""
        folder = "/etc/ssl/certs"
        names = [f for f in os.listdir(folder) if f.startswith("netskope-")] if shutil.which("update-ca-certificates") else []
        dangling = [f for f in os.listdir(folder) if not os.path.exists(os.path.join(folder, f))]
        self.assertEqual(dangling, [])
        java = subprocess.run(["keytool", "-list", "-storepass", "changeit", "-keystore", folder + "/java/cacerts"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout if self.debian_java() else ""
        return len(names) + java.count("debian:netskope-")

    def remove(self):
        for folder in ("/usr/local/share/ca-certificates", "/etc/pki/trust/anchors", "/etc/pki/ca-trust/source/anchors"):
            for name in ("netskope-intermediate", "netskope-root"):
                for ext in (".crt", ".pem"):
                    if os.path.exists(os.path.join(folder, name + ext)):
                        os.unlink(os.path.join(folder, name + ext))
        subprocess.run(["update-ca-certificates", "--fresh"] if shutil.which("update-ca-certificates") else ["update-ca-trust"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


@unittest.skipUnless(WINDOWS, "Windows only")
class WindowsMachine(SystemTest):
    def trust_in_windows(self):
        for store, path, name in (("Root", self.pki.root, "Test Root"), ("CA", self.pki.intermediate, "Test Intermediate")):
            subprocess.run(["certutil", "-addstore", "-f", store, path], check=True, stdout=subprocess.DEVNULL)
            self.addCleanup(subprocess.run, ["certutil", "-delstore", store, name], stdout=subprocess.DEVNULL)

    def test_curl_uses_the_windows_store(self):
        curl = os.path.join(os.environ["SystemRoot"], "System32", "curl.exe")
        fetch = [curl, "-sS", self.server.url + "/curl"]
        self.assertFalse(self.reaches_server(fetch))
        self.trust_in_windows()
        with mock.patch.dict(os.environ, USERPROFILE=self.home):
            self.assertTrue(c.write_curlrc()[0])
        self.assertTrue(self.reaches_server(fetch, CURL_HOME=self.home), self.output)

    def test_go_and_schannel_git_use_the_windows_store(self):
        commands = [(["go", "list", "-m", "-versions", "example.com/x"],
                     dict(GOPROXY=self.server.url, GONOSUMDB="*", GOFLAGS="-mod=mod", GOTOOLCHAIN="local")),
                    (["git", "-c", "http.sslBackend=schannel", "ls-remote", self.server.url + "/repo.git"], {})]
        for cmd, env in commands:
            self.assertFalse(self.reaches_server(cmd, **env), cmd)
        self.trust_in_windows()
        for cmd, env in commands:
            with self.subTest(cmd[0]):
                self.assertTrue(self.reaches_server(cmd, **env), self.output)

    def test_snowflake_odbc(self):
        if not c.snowflake_settings():
            self.skipTest("the Snowflake ODBC driver 3.x is not installed")
        connect = ["powershell", "-NoProfile", "-Command", "$c = New-Object System.Data.Odbc.OdbcConnection '%s'; "
                   "try { $c.Open() } catch { $_.Exception.Message }" % (SNOWFLAKE % ("{SnowflakeDSIIDriver}", self.server.port))]
        before = c.snowflake_registry(c.SNOWFLAKE_KEYS[0])
        with mock.patch.dict(os.environ, USERPROFILE=self.home):
            self.assertFalse(self.reaches_server(connect), self.output)
            for _ in range(2):
                self.assertEqual(c.snowflake_configure(self.pki.bundle)[0], "ok")
            self.assertTrue(self.reaches_server(connect), self.output)
            self.assertEqual({step.run()[1] for step in m._undo_snowflake()}, {"undone"})
        self.assertEqual(c.snowflake_registry(c.SNOWFLAKE_KEYS[0]), before)

    def test_arduino(self):
        if not c.arduino_folders():
            self.skipTest("Arduino IDE 1.x is not installed")
        fetch = [os.path.join(c.arduino_folders()[0], "arduino_debug.exe"), "--pref", "sketchbook.path=" + self.home, "--pref",
                 "boardsmanager.additional.urls=%s/package_x_index.json" % self.server.url, "--install-boards", "x:y"]
        self.trust_in_windows()
        self.assertFalse(self.reaches_server(fetch), self.output)
        before = [read(path) for path in c.arduino_files()]
        with mock.patch.dict(os.environ, USERPROFILE=self.home):
            for _ in range(2):
                self.assertEqual(c.arduino_configure(self.pki.bundle)[0], "ok")
            self.assertTrue(self.reaches_server(fetch), self.output)
            self.assertEqual({step.run()[1] for step in m._undo_arduino()}, {"undone"})
        self.assertEqual([read(path) for path in c.arduino_files()], before)

    def test_winget(self):
        if not c.find_exe("winget"):
            self.skipTest("winget is not installed")
        tool = next(t for t in c.TOOLS if t["method"] == "winget")
        self.assertEqual(c.apply_tool(tool, self.pki.bundle)[0], "ok")
        info = subprocess.run(["winget", "--info"], stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace").stdout
        policy = subprocess.run(["reg", "query", r"HKLM\Software\Policies\Microsoft\Windows\AppInstaller"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
        self.assertTrue(re.search(r"BypassCertificatePinningForMicrosoftStore\s+Enabled", info)
                        or "EnableBypassCertificatePinningForMicrosoftStore" in policy, info + policy)
        before = c.load_state()["winget"]
        rows = [step.run() for step in m._undo_winget()]
        self.assertEqual([row[1] for row in rows], ["undone"], rows)
        self.assertEqual((bool(c.winget_setting()), c.winget_policy()), (bool(before["enabled"]), before["policy"]))

    def test_uninstall_restores_an_earlier_user_variable(self):
        import winreg
        name, earlier = "GIT_SSL_CAINFO", (r"%USERPROFILE%\netskope\netskope-cert-bundle.pem", winreg.REG_EXPAND_SZ)
        self.assertIsNone(c.windows_env(name, False))
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, earlier[1], earlier[0])
        self.addCleanup(subprocess.run, ["reg", "delete", r"HKCU\Environment", "/v", name, "/f"], stdout=subprocess.DEVNULL)
        with mock.patch.dict(os.environ, USERPROFILE=self.home):
            for _ in range(2):
                self.assertTrue(c.set_env(name, self.pki.bundle)[0])
            rows = [step.run() for step in m._undo_windows_env()]
        self.assertEqual([row[1] for row in rows], ["undone"], rows)
        self.assertEqual(c.windows_env(name, False), earlier)

    def test_deploy_as_system(self):
        names = ["Git", entry("npm"), entry("Yarn"), entry("Conda"), entry("gcloud"), entry("Composer"), entry("Mercurial")]
        expected = ["GIT_SSL_CAINFO", "npm_config_cafile", "YARN_HTTPS_CA_FILE_PATH", "CONDA_SSL_VERIFY",
                    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", "SSL_CERT_FILE"]
        folder = self.deployment(*names)
        profile = os.environ["USERPROFILE"]
        hgrc = os.path.join(profile, "mercurial.ini")
        if os.path.exists(hgrc):
            self.skipTest("%s already exists" % hgrc)
        self.addCleanup(lambda: os.path.exists(hgrc) and os.unlink(hgrc))
        key = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
        for var in expected:
            self.addCleanup(subprocess.run, ["reg", "delete", key, "/v", var, "/f"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
        # one of the settings was made by an earlier version, in the folder that it used
        earlier, state = (os.path.join(c.EARLIER_BUNDLE_DIR, name) for name in (c.BUNDLE_NAME, "ns_tools_state.json"))
        self.addCleanup(shutil.rmtree, c.EARLIER_BUNDLE_DIR, ignore_errors=True)
        self.addCleanup(shutil.rmtree, c.MACHINE_BUNDLE_DIR, ignore_errors=True)
        write(state, json.dumps({"env:GIT_SSL_CAINFO": dict(previous=r"C:\mine.pem", applied=earlier, type=1)}))
        subprocess.run(["reg", "add", key, "/v", "GIT_SSL_CAINFO", "/d", earlier, "/f"], check=True, stdout=subprocess.DEVNULL)
        self.assertEqual(self.run_as_system(folder), "0", read(os.path.join(folder, "ns_tools.log")))
        machine = subprocess.run(["reg", "query", key], stdout=subprocess.PIPE, text=True).stdout
        for var in expected:
            self.assertRegex(machine, r"(?i)\b%s\s+REG_\w+\s+C:\\Netskope\\netskope-cert-bundle\.pem" % re.escape(var))
        self.assertIn("cacerts", read(hgrc))
        self.assertEqual(self.run_as_system(folder, "--uninstall", user=None), "0", read(os.path.join(folder, "ns_tools.log")))
        machine = subprocess.run(["reg", "query", key], stdout=subprocess.PIPE, text=True).stdout
        self.assertNotIn("netskope-cert-bundle.pem", machine)
        self.assertRegex(machine, r"GIT_SSL_CAINFO\s+REG_SZ\s+C:\\mine\.pem")
        self.assertFalse(os.path.exists(state))
        self.assertFalse(os.path.exists(hgrc))

    def run_as_system(self, folder, *args, user=os.environ.get("USERNAME")):
        """Run the deploy script as SYSTEM, the way MDM agents do. Returns its exit code as text."""
        args = (["--user", user] if user else []) + list(args)
        done = os.path.join(folder, "exit.txt")
        if os.path.exists(done):
            os.unlink(done)
        job = write(os.path.join(folder, "job.cmd"), '@"%s" "%s" %s\n@>"%s" echo %%errorlevel%%\n' % (
            sys.executable, os.path.join(folder, "ns_deploy_tools.py"), " ".join(args), done))
        subprocess.run(["schtasks", "/create", "/tn", "nstest", "/tr", job, "/sc", "once", "/st", "00:00", "/ru", "SYSTEM", "/f"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(subprocess.run, ["schtasks", "/delete", "/tn", "nstest", "/f"], stdout=subprocess.DEVNULL)
        subprocess.run(["schtasks", "/run", "/tn", "nstest"], check=True, stdout=subprocess.DEVNULL)
        deadline = time.time() + 180
        while not (os.path.exists(done) and read(done).strip()) and time.time() < deadline:
            time.sleep(1)
        self.assertTrue(os.path.exists(done), "the SYSTEM task did not finish")
        return read(done).strip()


if __name__ == "__main__":
    unittest.main()
