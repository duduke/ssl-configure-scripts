#!/usr/bin/env python3
"""
ns_configure_tools.py - INTERACTIVE Netskope dev-tools SSL configuration helper.

What it does
  1. Gets the Netskope certificate bundle:
       a) downloads the tenant Root + Intermediate with the Netskope REST API v2
          (GET /api/v2/services/certs/subordinates?purpose=tenant_ca, needs a token with read access;
          the token comes from NETSKOPE_API_TOKEN or a hidden prompt and is never saved), else
       b) lets you point to an existing bundle, or to the Root + Intermediate files and builds it.
  2. Detects which of the documented developer tools exist on this machine.
  3. Configures the ones you select to trust the bundle (manual-only tools are listed with instructions).
  4. Saves your selection to ns_tools_config.json so ns_deploy_tools.py can replay it unattended (MDM).

Portable: config and log files live next to this script. Standard library only (Python 3.8+).
"""
import argparse, getpass, json, os, re, ssl, sys, tempfile, urllib.error, urllib.request

import ns_tools_common as c

CURL_CA_URL = "https://curl.se/ca/cacert.pem"
PUBLIC_CA_MIN_BYTES = 50000          # the real cacert.pem is ~200+ KB; less means an error page, not the bundle
BUILD_PATH = c.BUNDLE_LOCAL          # --dry-run points this at a temporary folder
CERT_API_PATH = "/api/v2/services/certs/subordinates?purpose=tenant_ca"
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
TENANT_RE = re.compile(r"[A-Za-z0-9.-]+(:\d{1,5})?")


def ask(prompt, default=None):
    suffix = " [%s]" % default if default else ""
    try:
        v = input(prompt + suffix + ": ").strip()
    except EOFError:
        v = ""
    return v or default


def yes(prompt, default=True):
    v = ask(prompt + (" (Y/n)" if default else " (y/N)"))
    if not v:
        return default
    return v.lower().startswith("y")


def read_pem(path):
    """The certificates in a PEM or DER file, as PEM text. Raises ValueError when there are none."""
    with open(path, "rb") as f:
        raw = f.read()
    blocks = PEM_RE.findall(raw.decode("utf-8", errors="ignore").replace("\r\n", "\n"))
    try:
        if not blocks:
            blocks = [ssl.DER_cert_to_PEM_cert(raw)]
        for block in blocks:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=block.strip())
    except (ssl.SSLError, ValueError):
        raise ValueError("%s is not a certificate file" % path)
    return "".join(block.strip() + "\n" for block in blocks)


def download(url, headers=None, extra_ca=None):
    """extra_ca: PEM text to trust besides the usual CAs."""
    ctx = ssl.create_default_context()
    if extra_ca:
        ctx.load_verify_locations(cadata=extra_ca)
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        return r.read().decode("utf-8", errors="ignore")


def write_bundle(netskope_pems, public_path):
    """Order matters: Intermediate, then Root (the caller passes them in that order), then public CAs.
    The public CA download may itself be inspected, so it also trusts the Netskope certificates."""
    parts = list(netskope_pems)
    if public_path and os.path.exists(public_path):
        parts.append(read_pem(public_path))
    else:
        try:
            c.log("Downloading public CA bundle from %s" % CURL_CA_URL)
            body = download(CURL_CA_URL, extra_ca="".join(netskope_pems))
            if len(body) < PUBLIC_CA_MIN_BYTES:
                raise ValueError("the download looks truncated (%d bytes)" % len(body))
            parts.append(body.strip() + "\n")
        except Exception as e:
            c.log("WARNING: could not download public CA bundle (%s). Bundle will contain only the Netskope certs; "
                  "bypassed sites will fail until you add cacert.pem." % e)
    with open(BUILD_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(parts))
    return BUILD_PATH


def build_bundle(root_path, inter_path, public_path):
    return write_bundle([read_pem(inter_path), read_pem(root_path)], public_path)


# ------------------------------------------------------------ REST API v2
class ApiError(Exception):
    pass


def fetch_tenant_certs(tenant, token):
    """Read the tenant's Root/Intermediate certificates with REST API v2. Returns a list of PEM strings.
    TLS verification stays ON. Only PEM CERTIFICATE blocks are taken from the response."""
    url = "https://%s%s" % (tenant, CERT_API_PATH)
    ctx = ssl.create_default_context()
    body, status = None, None
    # RBAC v3 service-account tokens use a Bearer header; classic v2 tokens use Netskope-Api-Token.
    for header, value in (("Authorization", "Bearer " + token), ("Netskope-Api-Token", token)):
        req = urllib.request.Request(url, headers={"Accept": "application/json", header: value})
        try:
            with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
                body = r.read()
            break
        except urllib.error.HTTPError as e:
            status = e.code
            if e.code in (401, 403):
                continue
            raise ApiError("the tenant answered HTTP %d" % e.code)
        except urllib.error.URLError as e:
            raise ApiError("could not connect to %s (%s)" % (tenant, e.reason))
        except OSError as e:
            raise ApiError("could not connect to %s (%s)" % (tenant, e))
    if body is None:
        raise ApiError("HTTP %s: the token was rejected. It needs read access to "
                       "/api/v2/services/certs/subordinates." % status)
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        raise ApiError("the response was not JSON")
    items = data.get("certificates") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items:
        seen = sorted(data) if isinstance(data, dict) else type(data).__name__
        raise ApiError("no certificates in the response (top-level fields: %s)" % (seen,))
    pems = []
    for item in items:
        if not isinstance(item, dict):
            continue
        for key in ("certificate", "issuer"):
            value = item.get(key)
            if isinstance(value, str):
                for block in PEM_RE.findall(value):
                    pem = block.strip() + "\n"
                    if pem not in pems:
                        pems.append(pem)
    if not pems:
        fields = sorted(items[0]) if isinstance(items[0], dict) else []
        raise ApiError("the response had no PEM certificates (fields seen: %s)" % (fields,))
    return pems


def _der_fields(data):
    """(tag, whole field, content) of each field in a piece of DER."""
    at = 0
    while at < len(data):
        start, length, at = at, data[at + 1], at + 2
        if length & 0x80:
            size = length & 0x7f
            length, at = int.from_bytes(data[at:at + size], "big"), at + size
        yield data[start], data[start:at + length], data[at:at + length]
        at += length


def cert_names(pem):
    """(subject, issuer) of a PEM certificate, as DER, or None when it cannot be read. Windows usually has no openssl."""
    try:
        certificate = next(_der_fields(ssl.PEM_cert_to_DER_cert(pem.strip())))[2]
        fields = list(_der_fields(next(_der_fields(certificate))[2]))
        if fields[0][0] == 0xa0:                   # the version, which the oldest certificates leave out
            fields = fields[1:]
        return fields[4][1], fields[2][1]          # serial, signature, issuer, validity, subject, ...
    except (ValueError, IndexError, StopIteration):
        return None


def order_intermediate_first(pems):
    """The bundle must start with the Intermediate and then the Root. Returns (pems, note)."""
    if len(pems) != 2:
        return pems, "%d certificates returned: kept in the order the API gave them" % len(pems)
    a, b = cert_names(pems[0]), cert_names(pems[1])
    if not a or not b:
        return pems, "could not check the Intermediate -> Root order (a certificate could not be read)"
    if a[1] == b[0] and a[0] != a[1]:
        return pems, None
    if b[1] == a[0] and b[0] != b[1]:
        return [pems[1], pems[0]], "swapped into Intermediate -> Root order"
    return pems, "WARNING: the two certificates do not look like an Intermediate -> Root pair"


def bundle_from_api(tenant, token, public_path):
    pems = fetch_tenant_certs(tenant, token)
    pems, note = order_intermediate_first(pems)
    c.log("Downloaded %d Netskope certificate(s) from %s%s" % (len(pems), tenant, " (%s)" % note if note else ""))
    return write_bundle(pems, public_path)


def clean_tenant(value):
    """Accept 'tenant.goskope.com' or a pasted URL; return the bare host[:port] or None."""
    if not value:
        return None
    value = re.sub(r"^https?://", "", value.strip(), flags=re.I).split("/")[0].strip()
    return value if value and TENANT_RE.fullmatch(value) else None


def try_api_download(args, cfg):
    """Returns (bundle_path, tenant) or (None, None). The token is read from the environment or a hidden
    prompt, kept only in memory, and never written to the config, the log or the screen."""
    tenant = clean_tenant(args.tenant or os.environ.get("NETSKOPE_TENANT") or cfg.get("tenant"))
    token = os.environ.get("NETSKOPE_API_TOKEN")
    if not args.tenant and not token:
        if not yes("Download the Root + Intermediate from your tenant with an API v2 token?", True):
            return None, None
    if not tenant:
        tenant = clean_tenant(ask("Tenant host name (for example mytenant.eu.goskope.com)"))
    if not tenant:
        print("No valid tenant host name, skipping the API download.")
        return None, None
    if not token:
        try:
            token = getpass.getpass("API v2 token (input hidden, not saved): ").strip()
        except (EOFError, KeyboardInterrupt):
            token = ""
    if not token:
        print("No token given, skipping the API download.")
        return None, None
    try:
        return bundle_from_api(tenant, token, None), tenant
    except ApiError as e:
        c.log("API download failed: %s" % e)
    except Exception as e:
        c.log("API download failed: %s" % type(e).__name__)
    return None, None


def obtain_bundle(args, cfg):
    """Returns (bundle_path, tenant_or_None)."""
    # 1. explicit existing bundle
    if args.bundle:
        return args.bundle, None
    # 2. already sitting next to the script
    if os.path.exists(c.BUNDLE_LOCAL) and yes("Found %s next to the script. Use it?" % c.BUNDLE_NAME):
        return c.BUNDLE_LOCAL, None
    # 3. download with the Netskope REST API v2
    path, tenant = try_api_download(args, cfg)
    if path:
        return path, tenant
    # 4. ask the user
    print("\nDownload the certificates from your tenant by hand:")
    print("  Settings > Manage > Certificates > Signing CA > download Root and Intermediate\n")
    p = ask("Path to a ready bundle (.pem), or press Enter to build one from Root + Intermediate")
    if p:
        return p, None
    root = ask("Path to the Root certificate (.pem)")
    inter = ask("Path to the Intermediate certificate (.pem)")
    if not root or not inter or not os.path.exists(root) or not os.path.exists(inter):
        sys.exit("Root and Intermediate files are required.")
    try:
        return build_bundle(root, inter, ask("Path to cacert.pem (Enter to download from curl.se)")), None
    except ValueError as e:
        sys.exit("ERROR: %s" % e)


def main():
    ap = argparse.ArgumentParser(description="Interactive Netskope dev-tools SSL configurator")
    ap.add_argument("--bundle", help="path to an existing netskope-cert-bundle.pem")
    ap.add_argument("--tenant", help="tenant host name for the API download, e.g. mytenant.eu.goskope.com "
                                     "(the token is read from NETSKOPE_API_TOKEN or asked, hidden, never saved)")
    ap.add_argument("--all", action="store_true", help="configure every detected tool without asking per tool")
    ap.add_argument("--dry-run", action="store_true", help="show what would be done, change nothing")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--uninstall", action="store_true", help="undo the settings and restore the earlier ones "
                                                              "(with --dry-run: only list them)")
    mode.add_argument("--verify", action="store_true", help="check that each configured tool trusts the certificate")
    args = ap.parse_args()
    if args.uninstall or args.verify:
        sys.exit(manage(args))
    if not args.dry_run:
        return configure(args)
    global BUILD_PATH
    with tempfile.TemporaryDirectory() as tmp:
        BUILD_PATH = os.path.join(tmp, c.BUNDLE_NAME)
        configure(args)


def sudo_user():
    """Under sudo, per-user settings belong to the person who typed sudo, not to root."""
    user = os.environ.get("SUDO_USER") if c.is_root() else None
    return user if user != "root" else None


def saved_config():
    try:
        with open(c.CONFIG_FILE, encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


def manage(args):
    """--uninstall and --verify. Returns an exit code."""
    import ns_tools_manage as m
    if args.uninstall:
        if args.dry_run:
            return m.report_uninstall(sudo_user(), dry_run=True)
        if not args.all and not yes("Undo the settings this script made? (--uninstall --dry-run lists them)", False):
            return 0
        return m.report_uninstall(sudo_user())
    installed = os.path.join(c.default_bundle_dir(), c.BUNDLE_NAME)
    bundle = args.bundle or (installed if os.path.exists(installed) else c.BUNDLE_LOCAL)
    return m.report_verify(bundle, None if args.all else saved_config().get("selected"), sudo_user())


def configure(args):
    cfg = saved_config()
    c.log("== Netskope dev-tools SSL configurator (%s) ==" % c.OS)
    src, tenant = obtain_bundle(args, cfg)
    if not os.path.exists(src):
        sys.exit("Bundle not found: %s" % src)
    n = c.count_certs(src)
    if n < 3:
        print("WARNING: bundle contains only %d certificate(s). Expected the Netskope Root + Intermediate plus the public CAs." % n)
        if not yes("Continue anyway?", False):
            sys.exit(1)
    print("Bundle OK: %d certificates" % n)

    # detect
    tools = c.tools_for_this_os()
    found = [t for t in tools if c.detect(t)]
    manual_always = [t for t in tools if t["method"] == "manual" and not t.get("exes")]
    print("\nDetected %d of %d documented tool groups on this machine:" % (len(found), len(tools)))
    for t in found:
        print("  - %s  [%s]" % (t["name"], t["method"]))

    if not found:
        print("Nothing detected on PATH.")

    selected = []
    for t in found:
        if args.all or yes("Configure %s?" % t["name"]):
            selected.append(t)

    # install bundle to the standard Netskope location
    installed = src if args.dry_run else c.install_bundle(src)
    print("\nBundle location used for configuration: %s" % installed)

    user = sudo_user()
    if args.dry_run:
        applied = [(t["name"], "dry-run", t["method"]) for t in selected]
    else:
        applied = c.apply_tools(selected, installed, user)
    needs_root = {t["name"] for t in selected if t.get("needs_root")}
    results = []
    for name, st, d in applied:
        c.log("[%s] %s - %s" % (st.upper(), name, d))
        results.append(dict(name=name, status=st))
        if name in needs_root and st == "fail":
            print("   (this step may need administrator/root rights)")

    # manual-only tools that cannot be detected
    print("\nTools that need manual steps (cannot be automated or detected):")
    for t in manual_always:
        print("  - %s: %s" % (t["name"], t.get("note", "")))

    # save selection for the MDM script
    out = dict(
        version=1, os=c.OS,
        tenant=tenant or clean_tenant(cfg.get("tenant")) or "",   # host name only, never a token
        selected=[t["name"] for t in selected],
    )
    if not args.dry_run:
        json.dump(out, open(c.CONFIG_FILE, "w", encoding="utf-8"), indent=2)
        print("\nSaved selection to %s" % c.CONFIG_FILE)
        print("Ship ns_deploy_tools.py + ns_tools_common.py + this JSON + your bundle to deploy via MDM.")
    ok = sum(1 for r in results if r["status"] == "ok")
    print("Done: %d configured, %d failed." % (ok, sum(1 for r in results if r["status"] == "fail")))
    if c.OS != "win":
        print("Open a new terminal (or run 'source ~/.zshrc' / '~/.bashrc') for env vars to take effect.")
    else:
        print("Open a new terminal for the new environment variables to take effect.")


if __name__ == "__main__":
    main()
