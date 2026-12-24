"""Tests that change the machine itself: other accounts, the OS certificate store, the Windows registry.

They run only with NS_TEST_SYSTEM=1, as root (macOS/Linux) or administrator (Windows). Use a throwaway machine."""
import json, os, re, shutil, subprocess, sys, time, unittest
from unittest import mock

from tests.support import (InspectedServer, MACOS, Pki, SYSTEM_TESTS, WINDOWS, clean_env, copy_scripts, read, temp_dir,
                           write)
from tests.test_tools import NODE_FETCH, entry
import ns_tools_common as c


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

    def remove(self):
        for folder in ("/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors"):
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
        job = write(os.path.join(folder, "job.cmd"), '@"%s" "%s" --user %s\n@>"%s" echo %%errorlevel%%\n' % (
            sys.executable, os.path.join(folder, "ns_deploy_tools.py"), os.environ["USERNAME"], os.path.join(folder, "exit.txt")))
        subprocess.run(["schtasks", "/create", "/tn", "nstest", "/tr", job, "/sc", "once", "/st", "00:00", "/ru", "SYSTEM", "/f"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(subprocess.run, ["schtasks", "/delete", "/tn", "nstest", "/f"], stdout=subprocess.DEVNULL)
        subprocess.run(["schtasks", "/run", "/tn", "nstest"], check=True, stdout=subprocess.DEVNULL)
        done, deadline = os.path.join(folder, "exit.txt"), time.time() + 180
        while not (os.path.exists(done) and read(done).strip()) and time.time() < deadline:
            time.sleep(1)
        self.assertTrue(os.path.exists(done), "the SYSTEM task did not finish")
        log = read(os.path.join(folder, "ns_tools.log"))
        self.assertEqual(read(done).strip(), "0", log)
        machine = subprocess.run(["reg", "query", key], stdout=subprocess.PIPE, text=True).stdout
        for var in expected:
            self.assertRegex(machine, r"(?i)\b%s\s+REG_\w+\s+.*netskope-cert-bundle\.pem" % re.escape(var))
        self.assertIn("cacerts", read(hgrc))


if __name__ == "__main__":
    unittest.main()
