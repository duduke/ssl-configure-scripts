"""Shared test helpers: a throwaway certificate chain, an "inspected" HTTPS server and an isolated home folder."""
import http.server, os, re, shutil, socket, socketserver, ssl, subprocess, sys, tempfile, threading

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
SCRIPTS = ("ns_tools_common.py", "ns_configure_tools.py", "ns_deploy_tools.py", "ns_tools_manage.py")
WINDOWS = os.name == "nt"
MACOS = sys.platform == "darwin"
# Tests that change the machine itself (OS store, Windows registry, other accounts) run only when this is set.
SYSTEM_TESTS = os.environ.get("NS_TEST_SYSTEM") == "1"

_LEAKY = re.compile(r"cert|ssl|_ca$|_ca_|cafile|cainfo|proxy|^npm_config|^yarn_|^cloudsdk|^java_tool|^maven_|^aws_|^conda_"
                    r"|^node_|^netskope|^ns_|^pip_|^xdg_|^sudo_|^git_config|^composer_home$|^condarc$|^hgrcpath$", re.I)


def clean_env(home, **extra):
    """The current environment without any certificate or proxy settings, and with its own home folder."""
    env = {k: v for k, v in os.environ.items() if not _LEAKY.search(k)}
    real = os.path.expanduser("~")
    env.setdefault("RUSTUP_HOME", os.path.join(real, ".rustup"))
    env.update(HOME=home, USERPROFILE=home, APPDATA=os.path.join(home, "AppData", "Roaming"),
               LOCALAPPDATA=os.path.join(home, "AppData", "Local"), NO_PROXY="*", NS_BUNDLE_DIR=os.path.join(home, "store"), PYTHONDONTWRITEBYTECODE="1")
    os.makedirs(env["APPDATA"], exist_ok=True)
    os.makedirs(env["LOCALAPPDATA"], exist_ok=True)
    env.update(extra)
    return env


def _openssl(*args):
    subprocess.run(["openssl"] + list(args), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


class Pki:
    """Root -> Intermediate -> server certificate for 127.0.0.1, like the chain an inspecting proxy presents."""

    def __init__(self, folder, label="Test", names=()):
        os.makedirs(folder, exist_ok=True)
        self.folder = folder
        path = lambda name: os.path.join(folder, name)
        self.root, self.intermediate = path("root.pem"), path("intermediate.pem")
        self.chain, self.key, self.bundle = path("chain.pem"), path("server.key"), path("bundle.pem")
        with open(path("openssl.cnf"), "w") as f:
            f.write("[req]\ndistinguished_name=dn\n[dn]\n"
                    "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                    "subjectKeyIdentifier=hash\n"
                    "[int]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                    "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
                    "[server]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost%s\n"
                    % "".join(",DNS:" + name for name in names) +
                    "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        cnf = path("openssl.cnf")
        _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "90", "-config", cnf,
                 "-extensions", "ca", "-subj", "/O=NS Test/CN=%s Root" % label,
                 "-keyout", path("root.key"), "-out", self.root)
        self._sign("intermediate", "/O=NS Test/CN=%s Intermediate" % label, "int", "root", cnf)
        self._sign("server", "/CN=127.0.0.1", "server", "intermediate", cnf)
        self._join(self.chain, path("server.pem"), self.intermediate)
        # three certificates are the minimum the deploy script accepts; the third stands in for the public CAs
        _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "90", "-config", cnf,
                 "-extensions", "ca", "-subj", "/O=NS Test/CN=%s Public CA" % label,
                 "-keyout", path("public.key"), "-out", path("public.pem"))
        self._join(self.bundle, self.intermediate, self.root, path("public.pem"))

    def _sign(self, name, subject, extensions, issuer, cnf):
        path = lambda n: os.path.join(self.folder, n)
        _openssl("req", "-newkey", "rsa:2048", "-nodes", "-config", cnf, "-subj", subject,
                 "-keyout", path(name + ".key"), "-out", path(name + ".csr"))
        _openssl("x509", "-req", "-sha256", "-days", "90", "-in", path(name + ".csr"),
                 "-CA", path(issuer + ".pem"), "-CAkey", path(issuer + ".key"), "-CAcreateserial",
                 "-extfile", cnf, "-extensions", extensions, "-out", path(name + ".pem"))

    @staticmethod
    def _join(dest, *sources):
        with open(dest, "w") as out:
            for source in sources:
                with open(source) as f:
                    out.write(f.read())


class InspectedServer:
    """HTTPS server on 127.0.0.1 whose certificate chain only the test CA vouches for.

    `attempts` counts connections and `requests` lists what arrived after a completed TLS handshake, so a test can
    tell "the tool rejected the certificate" from "the tool never connected"."""

    def __init__(self, pki, respond=None, address="127.0.0.1", port=0):
        outer = self
        self.attempts, self.requests = 0, []
        self.respond = respond or (lambda handler: (404, "text/plain", b"not found\n"))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki.chain, pki.key)

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = 20

            def answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                outer.requests.append("%s %s" % (self.command, self.path))
                status, kind, body = outer.respond(self)
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_PUT = do_OPTIONS = do_PROPFIND = answer

            def log_message(self, *args):
                pass

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

            def finish_request(self, request, client_address):
                outer.attempts += 1
                request.settimeout(20)
                with context.wrap_socket(request, server_side=True) as tls:
                    self.RequestHandlerClass(tls, client_address, self)

            def handle_error(self, request, client_address):
                pass          # a refused certificate is an expected outcome

        self.server = Server((address, port), Handler)
        self.port = self.server.server_address[1]
        self.url = "https://127.0.0.1:%d" % self.port
        self.localhost = "https://localhost:%d" % self.port     # for tools that do not match IP addresses
        self.servers = [self.server]
        try:        # some tools try only the first address of "localhost", which may be the IPv6 one
            self.servers.append(type("Server6", (Server,), {"address_family": socket.AF_INET6})(("::1", self.port), Handler))
        except OSError:
            pass
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def reset(self):
        self.attempts, self.requests = 0, []

    def close(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()


def copy_scripts(folder):
    for name in SCRIPTS:
        shutil.copy(os.path.join(REPO, name), folder)
    return folder


def temp_dir(case):
    """A temporary folder removed at the end of the test (real path: macOS puts these behind a symlink)."""
    folder = os.path.realpath(tempfile.mkdtemp(prefix="nstest-"))
    case.addCleanup(shutil.rmtree, folder, ignore_errors=True)
    return folder


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write(path, text, newline=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline=newline) as f:
        f.write(text)
    return path
