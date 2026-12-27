"""Behaviour of the scripts themselves. Needs only Python and openssl, and never touches the real home folder."""
import contextlib, io, json, os, ssl, stat, subprocess, sys, unittest
from unittest import mock

from tests.support import (SCRIPTS, InspectedServer, Pki, WINDOWS, clean_env, copy_scripts, read, temp_dir, write)
import ns_configure_tools as n
import ns_tools_common as c
import ns_tools_manage as m


def open_bytes(path):
    with open(path, "rb") as f:
        return f.read()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.holder = unittest.TestCase()
        cls.shared = temp_dir(cls.holder)
        cls.pki = Pki(os.path.join(cls.shared, "a"), "Old")
        cls.rotated = Pki(os.path.join(cls.shared, "b"), "New")

    @classmethod
    def tearDownClass(cls):
        cls.holder.doCleanups()

    def setUp(self):
        self.home = temp_dir(self)
        env = clean_env(self.home)
        for patcher in (mock.patch.dict(os.environ, env, clear=True),
                        mock.patch.object(c, "LOG_FILE", os.path.join(self.home, "test.log")),
                        mock.patch.object(n, "BUILD_PATH", os.path.join(self.home, "built.pem"))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def quiet(self, func, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = func(*args)
        self.output = out.getvalue()
        return result

    def stub(self, name, body="exit 0"):
        """A fake executable on PATH that records its arguments in calls.txt."""
        folder = os.path.join(self.home, "bin")
        path = write(os.path.join(folder, name), '#!/bin/sh\necho "%s $*" >> "%s/calls.txt"\n%s\n' % (name, self.home, body))
        os.chmod(path, 0o755)
        if folder not in os.environ["PATH"].split(os.pathsep):
            os.environ["PATH"] = folder + os.pathsep + os.environ["PATH"]

    def calls(self):
        return read(os.path.join(self.home, "calls.txt")).splitlines()

    def tool(self, prefix):
        return next(t for t in c.TOOLS if t["name"].startswith(prefix))


class Certificates(Base):
    def test_reads_pem_and_ignores_surrounding_text(self):
        path = write(os.path.join(self.home, "x.pem"), "subject=whatever\n" + read(self.pki.root) + "trailing", newline="\r\n")
        self.assertEqual(n.read_pem(path), read(self.pki.root))

    def test_converts_der(self):
        path = os.path.join(self.home, "x.cer")
        with open(path, "wb") as f:
            f.write(ssl.PEM_cert_to_DER_cert(read(self.pki.root)))
        self.assertTrue(c.same_cert(n.read_pem(path), read(self.pki.root)))

    def test_rejects_files_that_are_not_certificates(self):
        fake = "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
        for text in ("<html>please log in</html>", "", fake):
            with self.subTest(text=text), self.assertRaises(ValueError):
                n.read_pem(write(os.path.join(self.home, "bad.pem"), text))

    def test_public_ca_download_trusts_the_netskope_certificates(self):
        body = (read(self.pki.root) * 60).encode()
        server = InspectedServer(self.pki, lambda handler: (200, "text/plain", body))
        self.addCleanup(server.close)
        with mock.patch.object(n, "CURL_CA_URL", server.url + "/cacert.pem"):
            path = self.quiet(n.build_bundle, self.pki.root, self.pki.intermediate, None)
        self.assertEqual(server.requests, ["GET /cacert.pem"], self.output)
        self.assertEqual(c.count_certs(path), 62)
        self.assertTrue(read(path).startswith(read(self.pki.intermediate) + read(self.pki.root)))

    def test_truncated_public_ca_download_is_not_used(self):
        server = InspectedServer(self.pki, lambda handler: (200, "text/plain", b"<html>blocked</html>"))
        self.addCleanup(server.close)
        with mock.patch.object(n, "CURL_CA_URL", server.url):
            path = self.quiet(n.build_bundle, self.pki.root, self.pki.intermediate, None)
        self.assertEqual(c.count_certs(path), 2)
        self.assertIn("truncated", self.output)

    def test_split_pem(self):
        self.assertEqual(c.split_pem(self.pki.bundle, limit=2), [read(self.pki.intermediate), read(self.pki.root)])
        self.assertEqual(len(c.split_pem(self.pki.bundle)), 3)


class TenantApi(Base):
    TOKEN = "s3cret-token"

    def serve(self, respond):
        server = InspectedServer(self.pki, respond)
        self.addCleanup(server.close)
        os.environ["SSL_CERT_FILE"] = self.pki.bundle          # the tenant's own certificate is a public one
        self.server = server
        return "127.0.0.1:%d" % server.port

    def certificates(self, *pems):
        body = json.dumps({"certificates": [{"certificate": p} for p in pems]}).encode()
        return lambda handler: (200, "application/json", body)

    def test_download_builds_an_intermediate_first_bundle(self):
        host = self.serve(self.certificates(read(self.pki.root), read(self.pki.intermediate)))
        with mock.patch.object(n, "download", return_value=read(self.pki.root) * 60):
            path = self.quiet(n.bundle_from_api, host, self.TOKEN, None)
        self.assertTrue(read(path).startswith(read(self.pki.intermediate) + read(self.pki.root)))
        self.assertNotIn(self.TOKEN, self.output + read(c.LOG_FILE))
        self.assertEqual(self.server.requests, ["GET " + n.CERT_API_PATH])

    def test_order_is_checked_without_openssl(self):
        root, intermediate = read(self.pki.root), read(self.pki.intermediate)
        # one item that holds both certificates is what a real tenant returns
        host = self.serve(lambda handler: (200, "application/json", json.dumps({"certificates": [
            {"certificate": root, "issuer": intermediate, "purpose": "tenant_ca", "state": "active"}]}).encode()))
        with mock.patch.dict(os.environ, PATH=""):
            self.assertEqual(n.order_intermediate_first(n.fetch_tenant_certs(host, self.TOKEN)),
                             ([intermediate, root], "swapped into Intermediate -> Root order"))
            self.assertEqual(n.order_intermediate_first([intermediate, root]), ([intermediate, root], None))
            self.assertIn("do not look like", n.order_intermediate_first([intermediate, read(self.rotated.root)])[1])
            broken = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
            self.assertIn("could not check", n.order_intermediate_first([broken, root])[1])

    def test_falls_back_to_the_classic_token_header(self):
        good = self.certificates(read(self.pki.root))
        host = self.serve(lambda h: good(h) if h.headers.get("Netskope-Api-Token") == self.TOKEN else (401, "text/plain", b""))
        self.assertEqual(n.fetch_tenant_certs(host, self.TOKEN), [read(self.pki.root)])
        self.assertEqual(len(self.server.requests), 2)

    def test_errors_are_explained_without_the_token(self):
        cases = {"rejected": (403, "text/plain", b""), "HTTP 500": (500, "text/plain", b""),
                 "not JSON": (200, "text/html", b"<html>"), "no certificates": (200, "application/json", b'{"certificates": []}'),
                 "no PEM": (200, "application/json", b'{"certificates": [{"certificate": "x"}]}')}
        for message, answer in cases.items():
            with self.subTest(message):
                host = self.serve(lambda handler, answer=answer: answer)
                with self.assertRaisesRegex(n.ApiError, message) as caught:
                    n.fetch_tenant_certs(host, self.TOKEN)
                self.assertNotIn(self.TOKEN, str(caught.exception))

    def test_untrusted_tenant_never_receives_the_token(self):
        host = self.serve(self.certificates(read(self.pki.root)))
        os.environ["SSL_CERT_FILE"] = self.rotated.bundle
        with self.assertRaisesRegex(n.ApiError, "could not connect"):
            n.fetch_tenant_certs(host, self.TOKEN)
        self.assertEqual(self.server.requests, [])

    def test_clean_tenant(self):
        self.assertEqual(n.clean_tenant(" https://me.eu.goskope.com/path "), "me.eu.goskope.com")
        self.assertEqual(n.clean_tenant("me.goskope.com:8443"), "me.goskope.com:8443")
        for bad in (None, "", "a b", "me@evil.example", "x?y"):
            self.assertIsNone(n.clean_tenant(bad))


@unittest.skipIf(WINDOWS, "shell profiles are macOS/Linux only")
class ShellProfile(Base):
    def profile(self):
        return os.path.join(self.home, ".zshrc" if c.OS == "mac" else ".bashrc")

    def test_keeps_existing_content_and_replaces_its_own_values(self):
        write(self.profile(), "alias ll='ls -l'\n")
        for value in ("/old.pem", "/new.pem", "/new.pem"):
            self.assertTrue(c.set_env("GIT_SSL_CAINFO", value)[0])
        c.set_env("AWS_CA_BUNDLE", "/new.pem")
        text = read(self.profile())
        self.assertTrue(text.startswith("alias ll='ls -l'\n"))
        self.assertEqual(text.count("GIT_SSL_CAINFO"), 1)
        self.assertNotIn("/old.pem", text)
        self.assertEqual(text.count(">>> netskope-dev-tools >>>"), 1)

    def test_path_with_spaces_survives_a_new_shell(self):
        value = "/Library/Application Support/Netskope/x.pem"
        c.set_env("SSL_CERT_FILE", value)
        shell = "zsh" if c.OS == "mac" else "bash"
        out = subprocess.run([shell, "-c", '. "$0"; printf %s "$SSL_CERT_FILE"', self.profile()], stdout=subprocess.PIPE, text=True)
        self.assertEqual(out.stdout, value)


class ConfigFiles(Base):
    def hgrc(self):
        return os.path.join(self.home, "mercurial.ini" if WINDOWS else ".hgrc")

    def test_hgrc_variants(self):
        cases = {None: 1, "[ui]\nusername = me\n": 1, "[web]\ncacerts = /old\n[ui]\nusername = me\n": 1,
                 "[web]\nport = 80\n[ui]\nusername = me\n": 1}
        for start, count in cases.items():
            with self.subTest(start):
                if start is None:
                    self.assertFalse(os.path.exists(self.hgrc()))
                else:
                    write(self.hgrc(), start)
                for _ in range(2):
                    self.assertTrue(c.hgrc_configure("/new.pem")[0])
                text = read(self.hgrc())
                self.assertEqual(text.count("cacerts = /new.pem"), count)
                self.assertNotIn("/old", text)
                self.assertEqual(text.count("[web]"), 1)
                if start and "[ui]" in start:
                    self.assertIn("username = me", text)

    def test_curlrc_is_not_duplicated(self):
        path = write(os.path.join(self.home, ".curlrc"), "--silent\n")
        c.write_curlrc()
        c.write_curlrc()
        self.assertEqual(read(path), "--silent\n--ca-native\n--ssl-revoke-best-effort\n")


class Versions(Base):
    def test_node_system_ca_support(self):
        expected = {None: False, (20, 19): False, (22, 18): False, (22, 19): True, (23, 11): False,
                    (24, 5): False, (24, 6): True, (25, 0): True}
        for version, supported in expected.items():
            self.assertEqual(c.node_supports_system_ca_env(version), supported, version)

    @unittest.skipIf(WINDOWS, "uses shell stubs")
    def test_yarn_setting_per_version(self):
        for version, args in (("1.22.22", "config set cafile /b.pem"), ("4.9.0", "config set --home httpsCaFilePath /b.pem")):
            with self.subTest(version):
                self.stub("yarn", 'if [ "$1" = --version ]; then echo %s; fi' % version)
                self.assertTrue(c.yarn_configure(self.tool("Yarn"), "/b.pem")[0])
                self.assertEqual(self.calls()[-1], "yarn " + args)


class Dispatch(Base):
    @unittest.skipIf(WINDOWS, "macOS/Linux")
    def test_logged_in_user_from_who(self):
        import pwd
        account = next(a for a in pwd.getpwall() if a.pw_uid and a.pw_name not in ("loginwindow", "_mbsetupuser"))
        for who, expected in (("root tty1\n%s seat0\n" % account.pw_name, account.pw_name),
                              ("%d  seat0  2026-12-27\n" % account.pw_uid, account.pw_name),    # Ubuntu 26.04
                              ("4000000000 seat0\nno-such-user tty1\n", None), ("", None)):
            with self.subTest(who), mock.patch.object(c, "OS", "linux"), mock.patch.object(c.shutil, "which", return_value=None), \
                    mock.patch.object(c, "run", return_value=mock.Mock(stdout=who)), mock.patch.dict(os.environ):
                os.environ.pop("SUDO_USER", None)
                self.assertEqual(c.logged_in_user(), expected)

    def test_every_entry_uses_a_known_method(self):
        known = {"env", "cmd", "curlrc", "keytool", "linux_store", "winget", "node_sysca", "yarn", "hgrc",
                 "manual", "os_store", "depends"} | set(c.DESKTOP)
        names = set()
        for t in c.TOOLS:
            with self.subTest(t["name"]):
                self.assertIn(t["method"], known)
                self.assertTrue(set(t["platforms"]) <= set(c.ALL))
                self.assertIn("var" if t["method"] == "env" else "cmd" if t["method"] == "cmd" else "name", t)
                self.assertNotIn(t["name"], names)
                names.add(t["name"])
                self.assertTrue(callable(getattr(c, t.get("find", "detect"))))
                if t.get("needs_root"):
                    self.assertEqual(t.get("scope"), "machine")

    @unittest.skipIf(WINDOWS, "uses shell stubs")
    def test_livepatch_command(self):
        self.stub("canonical-livepatch")
        self.assertEqual(c.apply_tool(self.tool("Ubuntu Livepatch"), "/b.pem")[0], "ok")
        self.assertEqual(self.calls(), ["canonical-livepatch config ca-certs=/b.pem"])

    @unittest.skipIf(WINDOWS, "uses shell stubs")
    def test_winget_falls_back_to_the_policy(self):
        self.stub("winget", "exit 1")
        self.stub("reg")
        self.assertEqual(c.apply_tool(self.tool("WinGet"), "/b.pem")[0], "ok")
        self.assertIn("EnableBypassCertificatePinningForMicrosoftStore", self.calls()[-1])

    @unittest.skipIf(WINDOWS, "uses shell stubs")
    def test_failures_are_reported(self):
        self.stub("composer", "echo broken >&2; exit 3")
        self.assertEqual(c.apply_tool(self.tool("Composer"), "/b.pem"), ("fail", "broken"))
        os.environ["PATH"] = self.home
        self.assertEqual(c.apply_tool(self.tool("Conda"), "/b.pem"), ("fail", "conda not found"))

    @unittest.skipUnless(WINDOWS, "Windows only")
    def test_runs_cmd_files(self):
        path = write(os.path.join(self.home, "bin", "composer.cmd"), '@echo %*>"%~dp0calls.txt"\n')
        os.environ["PATH"] = os.path.dirname(path) + os.pathsep + os.environ["PATH"]
        self.assertEqual(c.apply_tool(self.tool("Composer"), r"C:\Pro gram\b.pem")[0], "ok")
        self.assertIn("cafile", read(os.path.join(self.home, "bin", "calls.txt")))

    @unittest.skipIf(WINDOWS, "file modes")
    def test_installed_bundle_is_readable_by_everyone(self):
        os.environ["NS_BUNDLE_DIR"] = os.path.join(self.home, "store")
        os.chmod(self.pki.bundle, 0o600)
        old = os.umask(0o077)
        try:
            dest = c.install_bundle(self.pki.bundle)
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o644)


class BundleFolder(Base):
    """Where the bundle goes when NS_BUNDLE_DIR does not say so."""

    def setUp(self):
        super().setUp()
        del os.environ["NS_BUNDLE_DIR"]
        self.machine, self.earlier = os.path.join(self.home, "machine"), os.path.join(self.home, "earlier")
        self.admin, self.locked = True, []
        for name, value in (("MACHINE_BUNDLE_DIR", self.machine), ("EARLIER_BUNDLE_DIR", self.earlier),
                            ("is_admin", lambda: self.admin), ("_admin_only", self.locked.append)):
            patcher = mock.patch.object(c, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.usual, self.other = (os.path.join(self.machine, name) for name in (c.BUNDLE_NAME, c.OTHER_BUNDLE_NAME))

    def install(self, src):
        return self.quiet(c.install_bundle, src)

    def test_administrators_use_the_shared_folder_and_protect_it(self):
        for pki in (self.pki, self.rotated):
            self.assertEqual(self.install(pki.bundle), self.usual)
            self.assertEqual(read(self.usual), read(pki.bundle))
        self.assertEqual(self.locked, [self.machine, self.usual] * 2)
        self.assertEqual(sorted(os.listdir(self.machine)), sorted([c.BUNDLE_NAME, c.BUNDLE_RECORD]))

    def test_others_use_their_home_folder(self):
        self.admin = False
        dest = self.install(self.pki.bundle)
        self.assertEqual(dest, os.path.join(self.home, ".netskope-dev-tools", c.BUNDLE_NAME))
        self.assertFalse(os.path.exists(self.machine))
        self.assertEqual(self.locked, [])

    def test_a_file_of_somebody_else_is_left_alone(self):
        write(self.usual, "mine")
        with mock.patch.object(c, "OS", "win"):
            for pki in (self.pki, self.rotated):
                self.assertEqual(self.install(pki.bundle), self.other)
                self.assertEqual(read(self.other), read(pki.bundle))
        self.assertEqual(read(self.usual), "mine")

    def test_a_file_changed_after_the_script_is_left_alone(self):
        self.install(self.pki.bundle)
        write(self.usual, "mine")
        write(self.usual + ".old", "from an earlier version")
        self.assertEqual(self.install(self.pki.bundle), self.other)
        self.assertEqual(read(self.usual), "mine")

    def test_linux_replaces_the_file_of_an_earlier_version_and_keeps_a_copy(self):
        write(self.usual, "earlier")
        with mock.patch.object(c, "OS", "linux"):
            self.assertEqual(self.install(self.pki.bundle), self.usual)
            self.assertEqual(self.install(self.rotated.bundle), self.usual)
        self.assertEqual(read(self.usual), read(self.rotated.bundle))
        self.assertEqual(read(self.usual + ".old"), "earlier")

    def test_a_bundle_already_in_the_folder_is_used_as_it_is(self):
        write(self.usual, read(self.pki.bundle))
        self.assertEqual(self.install(self.usual), self.usual)
        self.assertEqual(os.listdir(self.machine), [c.BUNDLE_NAME])
        self.assertEqual(self.locked, [self.machine, self.usual])

    @unittest.skipIf(WINDOWS, "creating links needs extra rights")
    def test_links_are_not_followed(self):
        target = os.path.join(self.home, "target")
        os.mkdir(target)
        os.symlink(target, self.machine)
        self.assertEqual(self.install(self.pki.bundle), self.pki.bundle)
        self.assertIn("is a link", self.output)
        self.assertEqual((os.listdir(target), self.locked), ([], []))
        os.unlink(self.machine)
        os.mkdir(self.machine)
        write(os.path.join(target, "precious"), "x")
        os.symlink(os.path.join(target, "precious"), os.path.join(self.machine, c.BUNDLE_RECORD))
        self.install(self.pki.bundle)
        self.assertEqual(read(os.path.join(target, "precious")), "x")

    def test_settings_move_from_the_earlier_folder_and_can_be_undone(self):
        earlier = write(os.path.join(self.earlier, c.BUNDLE_NAME), read(self.pki.bundle))
        write(c.hgrc_path(), "[web]\ncacerts = /mine.pem\n")
        c.hgrc_configure(earlier)                                       # what the earlier version did
        c.hgrc_configure(self.install(self.pki.bundle))
        self.assertEqual(c.hgrc_value(read(c.hgrc_path())), self.usual)
        self.assertEqual([step.run()[1] for step in m._undo_hgrc()], ["undone"])
        self.assertEqual(read(c.hgrc_path()), "[web]\ncacerts = /mine.pem\n")

    def test_undo_does_not_go_back_to_a_folder_that_is_closed(self):
        earlier = os.path.join(self.earlier, c.BUNDLE_NAME)
        for readable in (True, False):
            with self.subTest(readable=readable):
                write(earlier, read(self.pki.bundle)) if readable else os.unlink(earlier)
                write(c.hgrc_path(), "[web]\ncacerts = %s\n" % earlier)     # and no record of who set it
                self.assertEqual([step.run()[1] for step in m._undo_hgrc()], ["kept"])
                c.hgrc_configure(self.install(self.pki.bundle))
                self.assertEqual([step.run()[1] for step in m._undo_hgrc()], ["undone"])
                self.assertEqual(c.hgrc_value(c.read_text(c.hgrc_path())), earlier if readable else None)

    def test_verify_uses_the_newest_bundle(self):
        self.assertEqual(c.installed_bundle(), c.BUNDLE_LOCAL)
        earlier = write(os.path.join(self.earlier, c.BUNDLE_NAME), read(self.pki.bundle))
        os.utime(earlier, (1, 1))
        self.assertEqual(c.installed_bundle(), earlier)
        self.install(self.pki.bundle)
        self.assertEqual(c.installed_bundle(), self.usual)

    def test_system_finds_the_values_that_an_earlier_version_saved(self):
        old = os.path.join(self.earlier, "ns_tools_state.json")
        programs = os.path.join(self.home, "Program Files")
        with mock.patch.object(c, "is_windows_system", return_value=True), mock.patch.dict(os.environ, ProgramW6432=programs):
            for protected in (False, True):
                with self.subTest(protected=protected):
                    write(old, json.dumps({"env:X": dict(previous="a", applied="b")}))
                    state = c.load_state()
                    self.assertEqual(state["env:X"]["previous"], "a")
                    c.save_state(state)
                    self.assertTrue(c.state_file().startswith(programs))
                    with mock.patch.object(c.os, "unlink", side_effect=PermissionError) if protected else contextlib.nullcontext():
                        c.save_state({})
                    self.assertEqual(c.load_state(), {})
                    self.assertEqual(os.path.exists(old), protected)


class JavaRotation(Base):
    def setUp(self):
        super().setUp()
        self.keytool = c.find_exe("keytool")
        if not self.keytool:
            self.skipTest("keytool is not installed")
        self.store = os.path.join(self.home, "jdk", "lib", "security", "cacerts")
        os.makedirs(os.path.dirname(self.store))
        subprocess.run([self.keytool, "-importcert", "-noprompt", "-alias", "other", "-file", self.rotated.root,
                        "-keystore", self.store, "-storepass", "changeit"], check=True, stderr=subprocess.DEVNULL)
        os.environ["JAVA_HOME"] = os.path.join(self.home, "jdk")

    def stored(self, alias):
        return subprocess.run([self.keytool, "-exportcert", "-rfc", "-alias", alias, "-keystore", self.store,
                               "-storepass", "changeit"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout

    def test_import_repeat_and_rotate(self):
        for pki, word in ((self.pki, "ok"), (self.pki, "already present"), (self.rotated, "replaced")):
            ok, detail = c.java_import(pki.bundle)
            self.assertTrue(ok, detail)
            self.assertEqual(detail, "netskope-intermediate: %s; netskope-root: %s" % (word, word))
            self.assertTrue(c.same_cert(self.stored("netskope-root"), read(pki.root)))
            self.assertTrue(c.same_cert(self.stored("netskope-intermediate"), read(pki.intermediate)))


class Uninstall(Base):
    undo_linux_store = staticmethod(m._undo_linux_store)        # setUp replaces the original

    BUNDLE = "/opt/netskope/" + c.BUNDLE_NAME

    def setUp(self):
        super().setUp()
        for name in ("_undo_linux_store", "_undo_java", "_undo_winget"):      # never touch the machine running the tests
            patcher = mock.patch.object(m, name, return_value=[])
            patcher.start()
            self.addCleanup(patcher.stop)

    def undo(self, **options):
        return m.uninstall(**options)

    @unittest.skipIf(WINDOWS, "shell profiles are macOS/Linux only")
    def test_profile_comes_back_byte_for_byte(self):
        path = os.path.join(self.home, ".zshrc" if c.OS == "mac" else ".bashrc")
        for text in (None, "", "alias ll='ls -l'\n", "no newline at the end", "a\n\n\n"):
            with self.subTest(text):
                if text is not None:
                    write(path, text)
                for var in ("GIT_SSL_CAINFO", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO"):
                    c.set_env(var, self.BUNDLE)
                rows = self.undo(dry_run=True)
                self.assertEqual([r[1] for r in rows], ["would undo"])
                self.assertIn("GIT_SSL_CAINFO", read(path))
                self.assertEqual([r[1] for r in self.undo()], ["undone"])
                if text:
                    self.assertEqual(read(path), text)
                else:
                    self.assertFalse(os.path.exists(path))

    @unittest.skipIf(WINDOWS, "shell profiles are macOS/Linux only")
    def test_damaged_profile_block_is_left_alone(self):
        path = os.path.join(self.home, ".zshrc" if c.OS == "mac" else ".bashrc")
        text = c.PROFILE_MARKERS[0] + "\nexport A=1\nalias mine=x\n"
        write(path, text)
        self.assertEqual([r[1] for r in self.undo()], ["fail"])
        self.assertEqual(read(path), text)

    def test_hgrc(self):
        for text in (None, "[ui]\nusername = me\n", "[web]\ncacerts = /company.pem\n", "[web]\nport = 80\n\n[ui]\nusername = me\n"):
            with self.subTest(text):
                path = c.hgrc_path()
                if text:
                    write(path, text)
                for _ in range(2):
                    c.hgrc_configure(self.BUNDLE)
                self.assertEqual([r[1] for r in self.undo()], ["undone"])
                if text:
                    self.assertEqual(read(path), text)
                    os.unlink(path)
                else:
                    self.assertFalse(os.path.exists(path))

    def test_values_changed_later_are_kept(self):
        c.hgrc_configure(self.BUNDLE)
        write(c.hgrc_path(), "[web]\ncacerts = /chosen/later.pem\n")
        self.assertEqual(self.undo(), [])
        self.assertIn("/chosen/later.pem", read(c.hgrc_path()))

    def test_same_file_name_elsewhere_is_restored(self):
        """People keep their own netskope-cert-bundle.pem, for example in C:\\netskope."""
        theirs = os.path.join(self.home, "netskope", c.BUNDLE_NAME)
        text = "[web]\ncacerts = %s\n" % theirs
        write(c.hgrc_path(), text)
        for _ in range(2):
            c.hgrc_configure(self.BUNDLE)
        self.assertEqual([r[1] for r in self.undo()], ["undone"])
        self.assertEqual(read(c.hgrc_path()), text)

    def test_settings_without_a_record_are_kept(self):
        os.environ["NS_BUNDLE_DIR"] = os.path.join(self.home, "store")
        text = "[web]\ncacerts = %s\n" % os.path.join(self.home, "store", c.BUNDLE_NAME)
        write(c.hgrc_path(), text)
        for options in ({"dry_run": True}, {}):
            self.assertEqual([r[1] for r in self.undo(**options)], ["kept"])
        self.assertEqual(read(c.hgrc_path()), text)
        self.assertEqual(self.quiet(m.report_uninstall), 0)
        self.assertIn("Nothing to undo", self.output)

    def test_os_store_needs_root(self):
        cert = write(os.path.join(self.home, "netskope-root.crt"), "x")
        with mock.patch.object(c, "linux_store", return_value=(self.home, ".crt", ["update-ca-certificates"])), \
                mock.patch.object(c, "is_root", return_value=False):
            (row,) = [step.run() for step in self.undo_linux_store()]
        self.assertEqual(row[1], "fail")
        self.assertIn("needs root", row[2])
        self.assertTrue(os.path.exists(cert))

    def test_system_undoes_user_files_while_nobody_is_logged_in(self):
        os.environ["NS_BUNDLE_DIR"] = os.path.join(self.home, "store")
        with mock.patch.object(c, "is_windows_system", return_value=True), \
                mock.patch.object(c, "_windows_target", self.home):
            path = c.hgrc_path()
            self.assertTrue(c.hgrc_configure(self.BUNDLE)[0])
            c._windows_target = None
            self.assertEqual([step.run()[1] for step in m._undo_hgrc()], ["undone"])
            self.assertFalse(os.path.exists(path))
            self.assertEqual(list(m._undo_hgrc()), [])

    def test_curlrc(self):
        path = os.path.join(self.home, ".curlrc")
        for text in (None, "--silent\n", "--ca-native\n--silent\n"):
            with self.subTest(text):
                if text:
                    write(path, text)
                c.write_curlrc()
                c.write_curlrc()
                self.assertEqual([r[1] for r in self.undo()], ["undone"])
                self.assertEqual(read(path) if text else os.path.exists(path), text or False)


class DesktopApplications(Base):
    """What the real applications in test_tools and test_system do not show."""

    def config(self, *parts):
        path = os.path.join(c.app_config_dir(), *parts)
        os.makedirs(path)
        return path

    def undo(self, steps):
        self.assertEqual({step.run()[1] for step in steps}, {"undone"})

    def test_absent_applications_are_not_failures(self):
        for name in ("JetBrains", "Android Studio", "Azure Storage Explorer"):
            with self.subTest(name), mock.patch.object(c, "android_studios", return_value=[]):
                self.assertEqual(c.apply_tool(self.tool(name), self.pki.bundle)[0], "info")
        self.assertFalse(os.path.exists(os.path.join(self.home, ".gradle")))

    def test_gradle_properties_come_back_byte_for_byte(self):
        self.config("Google", "AndroidStudio2026.2")
        path = write(c.gradle_properties(), "org.gradle.jvmargs=-Xmx2g\n# systemProp.javax.net.ssl.trustStore=old")
        before = read(path)
        for _ in range(2):
            self.assertEqual(c.gradle_configure(self.pki.bundle)[0], "ok")
        self.assertEqual(read(path).count("\nsystemProp.javax.net.ssl.trustStore="), 1)
        self.undo(m._undo_gradle())
        self.assertEqual(read(path), before)
        self.assertFalse(os.path.exists(c.gradle_store(path)))

    def test_line_endings_are_kept(self):
        self.config("Google", "AndroidStudio2026.2")
        for ending in (b"\n", b"\r\n"):
            files = {c.gradle_properties(): b"org.gradle.jvmargs=-Xmx2g" + ending, c.hgrc_path(): b"[ui]" + ending + b"username = me" + ending,
                     os.path.join(c.user_profile_dir() if WINDOWS else self.home, ".curlrc"): b"--silent" + ending}
            for path, data in files.items():
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as f:
                    f.write(data)
            with mock.patch.dict(os.environ, USERPROFILE=self.home):
                for configure in (c.gradle_configure, c.hgrc_configure, lambda bundle: c.write_curlrc()):
                    self.assertIn(configure(self.pki.bundle)[0], ("ok", True))
                configured = {path: open_bytes(path) for path in files}
                self.undo([step for undo in (m._undo_gradle, m._undo_hgrc, m._undo_curlrc) for step in undo()])
            for path, data in files.items():
                with self.subTest(os.path.basename(path), ending=ending):
                    self.assertEqual(configured[path].count(b"\n"), configured[path].count(ending))
                    self.assertEqual(b"\r\n" in configured[path], ending == b"\r\n")
                    self.assertEqual(open_bytes(path), data)

    def test_own_gradle_trust_store_is_left_alone(self):
        self.config("Google", "AndroidStudio2026.2")
        for line in ("systemProp.javax.net.ssl.trustStore=/own", "org.gradle.jvmargs=-Djavax.net.ssl.trustStore=/own"):
            with self.subTest(line):
                path = write(c.gradle_properties(), line + "\n")
                self.assertEqual(c.gradle_configure(self.pki.bundle)[0], "manual")
                self.assertEqual(read(path), line + "\n")

    def test_java_store_is_readable_by_keytool(self):
        if not c.find_exe("keytool"):
            self.skipTest("keytool is not installed")
        path = os.path.join(self.home, "x.jks")
        c.write_java_store(path, c.netskope_certs(self.pki.bundle))
        out = subprocess.run([c.find_exe("keytool"), "-exportcert", "-rfc", "-alias", "netskope-root", "-keystore", path,
                              "-storepass", "changeit"], stdout=subprocess.PIPE, text=True).stdout
        self.assertTrue(c.same_cert(out[out.index("-----BEGIN"):], read(self.pki.root)))

    @unittest.skipIf(WINDOWS, "uses shell stubs")
    def test_jetbrains_uses_the_java_of_the_ide(self):
        config = self.config("JetBrains", "PyCharm2026.3")
        self.config("JetBrains", "consentOptions")
        self.assertEqual(c.jetbrains_configs(), [config])
        keytool = os.path.join(self.home, "ide", "jbr", "bin", "keytool")
        os.chmod(write(keytool, "#!/bin/sh\n"), 0o755)
        write(os.path.join(c.app_cache_dir(), "JetBrains", "PyCharm2026.3", ".home"), os.path.join(self.home, "ide"))
        with mock.patch.object(c, "find_exe", return_value=None), mock.patch.dict(os.environ):
            os.environ.pop("JAVA_HOME", None)
            self.assertEqual(c.jetbrains_keytool(config), keytool)
            with mock.patch.object(c, "is_windows_system", return_value=True), mock.patch.object(c, "app_cache_dir", return_value=c.app_cache_dir()):
                self.assertIsNone(c.jetbrains_keytool(config), "SYSTEM ran a program from the user's folder")

    def test_storage_explorer_keeps_other_certificates(self):
        config = self.config("StorageExplorer")
        other = write(os.path.join(config, "certs", "own.pem"), "x")
        self.assertEqual(c.storage_explorer_configure(self.pki.bundle)[0], "ok")
        self.assertEqual(len(os.listdir(os.path.dirname(other))), 3)
        self.undo(m._undo_storage_explorer())
        self.assertEqual(os.listdir(os.path.dirname(other)), ["own.pem"])

    def test_names_from_earlier_versions_still_count(self):
        old = {"win": "Docker", "mac": "NuGet (Linux/Mac)", "linux": "Linux OS store (Zypper, VMs)"}[c.OS]
        self.assertEqual(sum(c.named_in(t, [old]) for t in c.tools_for_this_os()), 1)

    def test_suse_store(self):
        with mock.patch.object(c.shutil, "which", side_effect=lambda name: name == "update-ca-certificates"), \
                mock.patch.object(c.os.path, "isdir", side_effect=lambda path: path == "/etc/pki/trust/anchors"):
            self.assertEqual(c.linux_store()[:2], ("/etc/pki/trust/anchors", ".pem"))


class Verify(Base):
    def test_judge(self):
        cases = [(0, "all good", "ok"), (0, "error unable to get local issuer certificate", "fail"),
                 (1, "curl: (60) SSL certificate problem: self-signed certificate in certificate chain", "fail"),
                 (1, "tls: failed to verify certificate: x509: certificate signed by unknown authority", "fail"),
                 (1, "httpcore2.ConnectError: ('\u201cX\u201d certificate is not trusted',)", "fail"),
                 (1, "getaddrinfo ENOTFOUND example.com", "unknown"), (1, "ProxyError: Tunnel failed: 403 Forbidden", "unknown"),
                 (1, "HTTP 403 Forbidden", "ok"), (1, "something else", "unknown"), (1, "", "unknown")]
        for code, output, expected in cases:
            with self.subTest(output):
                self.assertEqual(m.judge(code, output, r"HTTP 403")[0], expected)

    def python_stubs(self, **stubs):
        """Put only these on PATH: "placeholder", "bare" (no Requests) or "full" (with Requests)."""
        folder = os.path.join(self.home, "stubs")
        write(os.path.join(folder, "lib", "requests.py"), "def get(url, timeout): pass\n")
        write(os.path.join(folder, "empty", "requests.py"), "raise ImportError\n")
        for name, kind in stubs.items():
            lib = os.path.join(folder, "lib" if kind == "full" else "empty")
            if WINDOWS:
                body = "@echo Python was not found; run without arguments to install from the Microsoft Store& exit /b 9009\n"
                if kind != "placeholder":
                    body = '@set "PYTHONPATH=%s"\n@"%s" %%*\n' % (lib, sys.executable)
                write(os.path.join(folder, name + ".cmd"), body)
            else:
                body = "#!/bin/sh\necho 'Python was not found'; exit 1\n"
                if kind != "placeholder":
                    body = '#!/bin/sh\nPYTHONPATH="%s" exec "%s" "$@"\n' % (lib, sys.executable)
                os.chmod(write(os.path.join(folder, name), body), 0o755)
        os.environ["PATH"] = folder + (os.pathsep + os.path.join(os.environ["SystemRoot"], "System32") if WINDOWS
                                       else os.pathsep + "/bin")

    def test_python_placeholder_is_passed_over(self):
        check = next(k for k in m.CHECKS if k["label"] == "Python Requests")
        cases = [(dict(python3="placeholder", python="full"), "ok"), (dict(python3="full", python="placeholder"), "ok"),
                 (dict(python3="bare", python="full"), "ok"), (dict(python3="placeholder", python="bare"), "skipped")]
        for stubs, expected in cases:
            with self.subTest(stubs):
                self.python_stubs(**stubs)
                row = m.run_check(check, dict(os.environ))
                self.assertEqual(row[1], expected, row)
        self.python_stubs(python3="placeholder", python="placeholder")
        self.assertIsNone(m.run_check(check, dict(os.environ)))

    def test_every_check_belongs_to_an_entry(self):
        for check in m.CHECKS:
            self.assertTrue(any(t["name"].startswith(check["entry"]) for t in c.TOOLS), check["entry"])

    def test_recognises_an_inspected_connection(self):
        server = InspectedServer(self.pki)
        self.addCleanup(server.close)
        self.assertTrue(m.is_inspected(self.pki.bundle, server.url))
        self.assertFalse(m.is_inspected(self.rotated.bundle, server.url))
        server.close()
        self.assertIsNone(m.is_inspected(self.pki.bundle, server.url))

    def git_check(self, urls, connects):
        """Run Git's check against made-up sites. `connects(url, public_only)` says whether git gets through."""
        def run(cmd, env=None, **options):
            ok = connects(cmd[-2], "GIT_SSL_CAINFO" in env)
            return subprocess.CompletedProcess(cmd, 0 if ok else 128, "", "" if ok else "SSL certificate problem")
        check = dict(next(k for k in m.CHECKS if k["label"] == "Git"), url=urls[0], more_urls=urls[1:])
        with mock.patch.object(c, "run", run), mock.patch.object(c, "find_exe", return_value="git"), \
                mock.patch.object(m, "is_inspected", return_value=True):
            return m.run_check(check, {}, self.pki.bundle)

    def test_git_left_out_of_inspection_is_not_ok(self):
        sites = ["https://a.test/x.git", "https://b.test/x.git"]
        self.assertEqual(self.git_check(sites, lambda url, public_only: not public_only)[1], "ok")
        self.assertEqual(self.git_check(sites, lambda url, public_only: "a.test" in url or not public_only)[1], "ok")
        self.assertEqual(self.git_check(sites, lambda url, public_only: "a.test" in url)[1], "fail")
        row = self.git_check(sites, lambda url, public_only: True)
        self.assertEqual(row[1], "unknown")
        self.assertIn("does not inspect a.test or b.test", row[2])

    def test_site_that_is_not_inspected_is_not_ok(self):
        server = InspectedServer(self.pki)
        self.addCleanup(server.close)
        check = dict(label="x", entry="x", cmd=[sys.executable, "-c", "pass", "{url}"], url=server.url)
        with mock.patch.object(c, "find_exe", side_effect=lambda name: name):
            self.assertEqual(m.run_check(check, dict(os.environ), self.pki.bundle)[1], "ok")
            self.assertEqual(m.run_check(check, dict(os.environ), self.rotated.bundle)[1], "unknown")
            own_site = dict(check, cmd=check["cmd"][:-1])
            self.assertEqual(m.run_check(own_site, dict(os.environ), self.rotated.bundle)[1], "ok")

    def test_system_checks_curl_with_the_users_file(self):
        check, seen = next(k for k in m.CHECKS if k["label"] == "cURL"), []

        def run(cmd, env=None, **options):
            seen.append(env)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(c, "is_windows_system", return_value=True), mock.patch.object(c, "run", run), \
                mock.patch.object(c, "find_exe", return_value="curl"), mock.patch.object(c, "_windows_target", self.home):
            self.assertEqual(m.run_check(check, {})[1], "ok")
            self.assertEqual(seen[0]["CURL_HOME"], self.home)
            c._windows_target = None
            self.assertEqual(m.run_check(check, {})[1], "skipped")

    @unittest.skipUnless(WINDOWS, "Windows sessions")
    def test_finds_the_user_with_a_session(self):
        for user in c.windows_session_users():
            self.assertRegex(user, r"^[^\\]*\\.+$")
        me = "%s\\%s" % (os.environ["USERDOMAIN"], os.environ["USERNAME"])
        with mock.patch.object(c, "_windows_target", None):
            with mock.patch.object(c, "windows_session_users", return_value=[me]):
                self.assertTrue(os.path.isdir(c.set_windows_target() or ""))
            with mock.patch.object(c, "windows_session_users", return_value=[]):
                self.assertIsNone(c.set_windows_target())

    @unittest.skipIf(WINDOWS, "uses shell stubs")
    def test_docker_that_cannot_be_asked_is_skipped(self):
        check = next(k for k in m.CHECKS if k["label"] == "Docker")
        for output, status in (("permission denied while trying to connect to the docker API at unix:///var/run/docker.sock", "skipped"),
                               ("failed to connect to the docker API at unix:///x; check if the daemon is running", "skipped"),
                               ("tls: failed to verify certificate: x509: certificate signed by unknown authority", "fail"),
                               ("lookup index.docker.io: no such host", "unknown")):
            with self.subTest(output):
                self.stub("docker", "echo '%s' >&2; exit 1" % output)
                self.assertEqual(m.run_check(check, dict(os.environ))[1], status)

    def test_root_keeps_its_own_checks(self):
        ran = []
        with mock.patch.object(c, "OS", "linux"), mock.patch.object(m, "new_terminal_env", return_value={}), \
                mock.patch.object(c, "run_as_user", side_effect=lambda user, action: [("user", row[1], row[0]) for row in action()]), \
                mock.patch.object(m, "run_check", side_effect=lambda check, env, bundle: ran.append(check["label"]) or (check["label"], "ok", "")):
            self.quiet(m.report_verify, None, None, "someone")
        self.assertEqual(ran[-1], "Docker")
        self.assertEqual(len(ran), len(set(ran)) + 1, "only Yarn has two checks")

    def test_exit_codes(self):
        for statuses, code in ((["ok"], 0), (["ok", "fail", "unknown"], 1), (["ok", "unknown"], 3), ([], 3)):
            with mock.patch.object(m, "verify", return_value=[("x", s, "") for s in statuses]), \
                    mock.patch.object(m, "is_inspected", return_value=True):
                self.assertEqual(self.quiet(m.report_verify, self.pki.bundle), code)


class Scripts(Base):
    """The two scripts, run as a person or an MDM agent would."""

    def setUp(self):
        super().setUp()
        self.folder = copy_scripts(temp_dir(self))
        os.environ["NS_BUNDLE_DIR"] = os.path.join(self.home, "store")

    def script(self, name, *args, answers=""):
        r = subprocess.run([sys.executable, os.path.join(self.folder, name)] + list(args), input=answers,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=self.home, timeout=120)
        return r.returncode, r.stdout

    def log(self):
        return read(os.path.join(self.folder, "ns_tools.log"))

    def config(self, **values):
        write(os.path.join(self.folder, "ns_tools_config.json"), json.dumps(dict(dict(os=c.OS, selected=[]), **values)))

    def test_dry_run_leaves_only_the_log(self):
        answers = "n\n\n%s\n%s\n%s\n" % (self.pki.root, self.pki.intermediate, self.pki.bundle)
        before = sorted(os.listdir(self.home))
        code, out = self.script("ns_configure_tools.py", "--dry-run", "--all", answers=answers)
        self.assertEqual(code, 0, out)
        self.assertIn("Bundle OK: 5 certificates", out)
        self.assertEqual(sorted(set(os.listdir(self.folder)) - {"__pycache__"}),
                         sorted(["ns_tools.log"] + list(SCRIPTS)))
        self.assertEqual(sorted(os.listdir(self.home)), before)

    def test_wrong_certificate_file_stops_with_an_explanation(self):
        bad = write(os.path.join(self.home, "login.pem"), "<html>")
        code, out = self.script("ns_configure_tools.py", answers="n\n\n%s\n%s\n\n" % (bad, self.pki.intermediate))
        self.assertEqual(code, 1)
        self.assertIn("is not a certificate file", out)

    def test_deploy_exit_codes(self):
        run = lambda *args: self.script("ns_deploy_tools.py", *args)[0]
        self.assertEqual(run(), 2)                                             # no bundle
        self.assertEqual(run("--bundle", self.pki.root), 2)                    # too few certificates
        self.assertEqual(run("--bundle", self.pki.bundle), 2)                  # no config
        write(os.path.join(self.folder, "ns_tools_config.json"), "{broken")
        self.assertEqual(run("--bundle", self.pki.bundle), 2)
        self.config(os="other")
        self.assertEqual(run("--bundle", self.pki.bundle), 2)

    @unittest.skipIf(WINDOWS or c.is_root(), "needs an ordinary macOS/Linux account")
    def test_deploy_as_an_ordinary_user(self):
        self.config(selected=["Git", "Mercurial", "Gone in this version"])
        code, out = self.script("ns_deploy_tools.py", "--bundle", self.pki.bundle)
        self.assertEqual(code, 0, out + self.log())
        self.assertIn("[SKIP] Gone in this version", self.log())
        self.assertIn("cacerts = " + os.path.join(self.home, "store"), read(os.path.join(self.home, ".hgrc")))
        self.stub("composer", "exit 1")
        self.config(selected=["Composer"])
        self.assertEqual(self.script("ns_deploy_tools.py", "--bundle", self.pki.bundle)[0], 1)
        self.assertEqual(self.script("ns_deploy_tools.py", "--bundle", self.pki.bundle, "--user", "root")[0], 2)

    @unittest.skipIf(WINDOWS or not c.is_root(), "needs root")
    def test_root_without_a_user_changes_nothing(self):
        self.config(selected=["Git"])
        self.stub("who")
        self.stub("loginctl")
        self.stub("stat", "echo root")
        code, out = self.script("ns_deploy_tools.py", "--bundle", self.pki.bundle)
        self.assertEqual(code, 2, self.log())
        self.assertIn("nobody is logged in", self.log())
        self.assertFalse(os.path.exists(os.path.join(self.home, "store")))
        self.assertEqual(self.script("ns_deploy_tools.py", "--bundle", self.pki.bundle, "--user", "no-such-user")[0], 2)


if __name__ == "__main__":
    unittest.main()
