#!/usr/bin/env python3
"""
ns_deploy_tools.py - UNATTENDED deployment for MDM.

No prompts, no scanning, no downloading, no bundle building.
  * Bundle: --bundle PATH, or netskope-cert-bundle.pem sitting next to this script.
  * Tools : exactly the ones saved in ns_tools_config.json by ns_configure_tools.py.

Whose settings: MDM runs this as root or SYSTEM, but most tools keep their settings in a person's account.
  * macOS/Linux as root: machine-wide steps run as root, the others as the logged-in user (or --user NAME).
  * Windows as SYSTEM  : machine-wide environment variables, plus files in the logged-in user's profile.
  * Anyone else        : the account that runs the script.

--uninstall undoes the settings; --verify checks that the tools trust the certificate. Both need ns_tools_manage.py.

Exit codes:  0 = all applied   1 = some tools failed   2 = bundle/config problem, or no user to configure
             --verify: 1 = a tool refuses the certificate   3 = some tools could not be checked
Log: ns_tools.log next to this script. Standard library only.
"""
import argparse, json, os, sys

import ns_tools_common as c


def target_user(args):
    """Whose account to configure. Returns (ok, user); user is None when it is the account running the script."""
    user = None
    if c.is_root():
        import pwd
        user = args.user or c.logged_in_user()
        try:
            pwd.getpwnam(user or "")
        except KeyError:
            c.log("ERROR: running as root and %s. Pass --user NAME (--user root to configure root itself)."
                  % ("user '%s' does not exist" % user if user else "nobody is logged in"), quiet=True)
            return False, None
    elif c.is_windows_system():
        if not c.set_windows_target(args.user):
            c.log("WARNING: no profile found for %s; settings kept in user files will fail"
                  % (args.user or "a logged-in user"), quiet=True)
    elif args.user:
        c.log("ERROR: --user needs root (macOS/Linux) or SYSTEM (Windows)", quiet=True)
        return False, None
    return True, user


def manage(args):
    """--uninstall and --verify."""
    ok, user = target_user(args)
    if not ok:
        return 2
    import ns_tools_manage as m
    if args.uninstall:
        return m.report_uninstall(user, quiet=True)
    try:
        with open(args.config, encoding="utf-8") as f:
            selected = json.load(f).get("selected")
    except (OSError, ValueError, AttributeError):
        selected = None                                     # no config: check every tool that is installed
    installed = os.path.join(c.default_bundle_dir(), c.BUNDLE_NAME)
    return m.report_verify(args.bundle or (installed if os.path.exists(installed) else c.BUNDLE_LOCAL), selected, user, quiet=True)


def main():
    ap = argparse.ArgumentParser(description="Unattended Netskope dev-tools SSL deployment")
    ap.add_argument("--bundle", help="path to netskope-cert-bundle.pem (default: next to this script)")
    ap.add_argument("--config", default=c.CONFIG_FILE, help="config written by ns_configure_tools.py")
    ap.add_argument("--user", help="account to configure when running as root or SYSTEM (default: the logged-in user)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--uninstall", action="store_true", help="undo the settings and restore the earlier ones")
    mode.add_argument("--verify", action="store_true", help="check that each configured tool trusts the certificate")
    args = ap.parse_args()
    if args.uninstall or args.verify:
        return manage(args)

    src = args.bundle or c.BUNDLE_LOCAL
    if not os.path.exists(src):
        c.log("ERROR: bundle not found: %s" % src, quiet=True)
        return 2
    if c.count_certs(src) < 3:
        c.log("ERROR: bundle has fewer than 3 certificates: %s" % src, quiet=True)
        return 2
    if not os.path.exists(args.config):
        c.log("ERROR: config not found: %s (run ns_configure_tools.py first)" % args.config, quiet=True)
        return 2
    try:
        cfg = json.load(open(args.config, encoding="utf-8"))
    except Exception as e:
        c.log("ERROR: cannot read config: %s" % e, quiet=True)
        return 2
    if cfg.get("os") and cfg["os"] != c.OS:
        c.log("ERROR: config was created on '%s' but this machine is '%s'" % (cfg["os"], c.OS), quiet=True)
        return 2

    selected = sorted(set(cfg.get("selected", [])))
    tools = sorted((t for t in c.tools_for_this_os() if c.named_in(t, selected)), key=lambda t: t["name"])
    for name in selected:
        if not any(c.named_in(t, [name]) for t in tools):
            c.log("[SKIP] %s - not defined for this OS" % name, quiet=True)

    ok, user = target_user(args)
    if not ok:
        return 2

    installed = c.install_bundle(src)
    c.log("Deploying %d tool(s)%s using bundle %s" % (len(tools), " for user %s" % user if user else "", installed),
          quiet=True)

    results = c.apply_tools(tools, installed, user)
    for name, status, detail in results:
        c.log("[%s] %s - %s" % (status.upper(), name, detail), quiet=True)
    failed = sum(1 for _, status, _ in results if status == "fail")
    c.log("Finished: %d failure(s)" % failed, quiet=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
