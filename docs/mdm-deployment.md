# MDM deployment

[Back to the README](../README.md)

First run `ns_configure_tools.py` once on a reference machine, as described in [Using the scripts](usage.md). It saves your
selection of tools and builds the certificate bundle.

Ship one folder containing `ns_deploy_tools.py`, `ns_tools_common.py`, `ns_tools_config.json`
and `netskope-cert-bundle.pem`, then run one of the commands below. Add `ns_tools_manage.py` to use `--verify`
or `--uninstall`. The interactive run
prints where it put the bundle. As root or SYSTEM, the deployment puts it in `C:\Netskope` (Windows) or `/opt/netskope`
(macOS, Linux) on each device, and lets only administrators change that folder. See
[Where the bundle is kept](usage.md#where-the-bundle-is-kept), also for devices set up with an earlier version.

    python ns_deploy_tools.py                     # bundle next to the script
    python ns_deploy_tools.py --bundle <path>     # or pass the bundle path

Exit codes: `0` all applied, `1` some tools failed, `2` bundle or config problem, or no user to configure.

MDM agents run as root or SYSTEM, but most tools keep their settings in a person's account:
* **macOS/Linux as root:** the Java keystore, Linux OS store, Snowflake and Livepatch steps run as root. Everything else runs as
  the logged-in user, with that user's `PATH`. Use `--user NAME` to choose the account. If nobody is logged in, the
  script changes nothing and exits `2`. Use `--user root` to configure root itself.
  If the user's `PATH` or `JAVA_HOME` leads to another Java that belongs to them, as with SDKMAN, that one is configured
  too, running as the user. Other Java versions they have installed are not; run the script again after switching.
* **Windows as SYSTEM:** settings become machine-wide environment variables, which apply to every user. Mercurial,
  curl, the JetBrains IDEs, Android Studio's Gradle and Storage Explorer have no such variable, so their files go into the
  profile of the logged-in user, also over Remote Desktop, or of `--user NAME`. If nobody is logged in, those are not
  configured and the rest is still done.
* **Any other account:** the script configures the account that runs it.

To check or undo a deployment, see [Check that it works](usage.md#check-that-it-works) and [Undo](usage.md#undo).
