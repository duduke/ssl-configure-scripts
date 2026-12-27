# ssl-configure-scripts

Scripts for Windows, macOS and Linux that detect popular developer tools and desktop applications on a device that goes
through SSL inspection (MITM), and configure them to trust the Netskope certificate bundle. They can also check that the
tools connect, and undo the settings. They need only Python 3.8 or later.

To configure a tool by hand, or to read about one that the scripts can't configure, see the
[SSL inspection guides for development and CLI tools](docs/ssl-inspection-guides.md).

## Repository layout
| Path | Purpose |
|------|---------|
| `ns_configure_tools.py` | Interactive. Gets the bundle, detects tools, configures the ones you pick, saves `ns_tools_config.json`. |
| `ns_deploy_tools.py` | Unattended, for MDM. No prompts, no scanning, no downloading. Replays the saved config. |
| `ns_tools_common.py` | Shared tool definitions and helpers. Must sit next to both scripts. |
| `ns_tools_manage.py` | The `--verify` and `--uninstall` commands of both scripts. |
| [`docs/ssl-inspection-guides.md`](docs/ssl-inspection-guides.md) | Manual instructions for each tool, on Windows, macOS and Linux. |
| `tests/` | Automated tests. See [Tests](#tests). |

## Supported tools
| Tool | Windows | macOS | Linux | `--verify` |
|------|---------|-------|-------|------------|
| OpenSSL, Ruby | tested | tested | tested | yes |
| cURL, Git, Mercurial | tested | tested | tested | yes |
| Python Requests, pip, Azure CLI, OpenAI for Python | tested | tested | tested | yes |
| Oracle Cloud CLI | tested | tested | tested | no |
| AWS CLI | tested | tested | tested | yes |
| Boto3 | configured | configured | configured | no |
| Node.js, npm, pnpm, Yarn 1 and 2+ | tested | tested | tested | yes |
| Heroku CLI | tested | tested | tested | no |
| Composer, Conda, Cargo | tested | tested | tested | yes |
| Java (admin), with Maven and Gradle | tested | tested | tested | Java |
| Google Cloud CLI | tested | configured | tested | yes |
| Subversion | tested | configured | tested | yes |
| Go | OS store | OS store | tested | yes |
| GitLab CLI | OS store | OS store | configured | no |
| NuGet | OS store | OS store | tested | yes |
| Docker | OS store | OS store | tested, through the OS store | yes |
| Fastlane, Amplify, Salesforce CLI, Shopify CLI, Volta | configured | configured | configured | no |
| Swift Package Manager | - | tested | - | no |
| WinGet (admin) | configured | - | - | no |
| Linux OS store (admin), for Yum, DNF, Zypper | - | - | tested | no |
| Ubuntu Livepatch (admin) | - | - | configured | no |
| JetBrains IDEs | configured, tried by hand | configured | tested | no |
| Android Studio, with its Gradle builds | configured, tried by hand | configured | configured | no |
| Azure Storage Explorer | configured, tried by hand | configured | tested | no |
| Sourcetree | through Git | configured | - | no |
| Snowflake ODBC driver 3.x (admin) | tested | - | tested | no |
| Arduino IDE 1.x (admin) | tested | - | - | no |
| Visual Studio Code, GitHub Copilot | OS store | OS store | OS store | no |

* **tested**: the automated tests run the real tool. It refuses an inspected connection first, and accepts it once the
  script has configured it.
* **configured**: the script makes the setting, but the real tool was not tried with it.
* **tried by hand**: checked in the application, behind Netskope.
* **OS store**: the tool reads the operating system's certificates, so the script changes nothing. On Windows and macOS
  the Netskope client installs the certificate there. On Linux, the script's Linux OS store entry does.
* **admin**: this step needs administrator or root rights.

The scripts have no setting for kubectl, Cursor, Arduino IDE 2.x, and the Snowflake driver 4.x or on macOS. See
[Tool-specific behaviour](#tool-specific-behaviour-verified-against-current-vendor-docs-nov-2026).

## Quick start
macOS and Linux (use `python3` if there is no `python`):

    export NETSKOPE_API_TOKEN=<token>
    python ns_configure_tools.py --tenant mytenant.eu.goskope.com

Windows (Command Prompt):

    set NETSKOPE_API_TOKEN=<token>
    python ns_configure_tools.py --tenant mytenant.eu.goskope.com

Then open a new terminal and check the result with `python ns_configure_tools.py --verify`.

No token? Run `python ns_configure_tools.py` and point it at the Root and Intermediate certificates you downloaded
from **Settings > Manage > Certificates > Signing CA**. Details below.

Run it as yourself. For the steps marked "admin", use an administrator's terminal on Windows, or `sudo` on macOS and
Linux: the script then still puts the per-user settings in your own account.

Config (`ns_tools_config.json`) and log (`ns_tools.log`) are written next to the scripts, so the folder is portable.

## 1. Interactive run (once, on a reference machine)
1. Run `python ns_configure_tools.py`.
2. Get the bundle in one of two ways:
   * **Automatic (API v2).** Give your tenant host name and an API v2 token. The script downloads the tenant
     Root + Intermediate and builds the bundle (order: Intermediate, Root, then the public CAs from curl.se).
   * **Manual.** In your tenant go to **Settings > Manage > Certificates > Signing CA**, download the **Root** and
     **Intermediate**, and point the script at them (or at a ready bundle).
3. Pick the tools to configure. Your selection is saved to `ns_tools_config.json`.

Options: `--bundle PATH`, `--tenant HOST`, `--all` (no per-tool questions), `--dry-run` (change nothing, only log).

### API download
The [quick start](#quick-start) shows the commands.

* Endpoint: `GET https://<tenant>/api/v2/services/certs/subordinates?purpose=tenant_ca`. **It is not in Netskope's
  public documentation.** It was taken from a community script (ns-toconnor/ssl-configure-script), so confirm it
  with Netskope before relying on it. It worked with one real tenant.
* The token needs read access to `/api/v2/services/certs/subordinates`. Tenants with the newer roles (RBAC v3) create it as
  a **Service Account** under **Settings > Administration > Administrators & Roles**. The organization key is not such a
  token. A Bearer header is tried first, then the `Netskope-Api-Token` header.
* The token is read from `NETSKOPE_API_TOKEN` or a hidden prompt. It is never written to the config, the log or the
  screen. Only the tenant host name is saved in `ns_tools_config.json`.
* No tenant is built in. Give yours with `--tenant`, the `NETSKOPE_TENANT` variable or at the prompt; later runs reuse
  the saved one. `ns_deploy_tools.py` never contacts a tenant: it installs the bundle you ship with it.
* TLS verification is always on. If the call fails (bad token, wrong scope, network), the script says why and falls
  back to the manual steps.

## 2. MDM deployment
Ship one folder containing `ns_deploy_tools.py`, `ns_tools_common.py`, `ns_tools_config.json`
and `netskope-cert-bundle.pem`, then run one of the commands below. Add `ns_tools_manage.py` to use `--verify`
or `--uninstall`. The interactive run leaves the bundle in `C:\ProgramData\Netskope\STAgent\download` (Windows),
`/Library/Application Support/Netskope/STAgent/data` (macOS) or `/opt/netskope` (Linux), and the deployment puts it in
the same place on each device.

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

## 3. Check that it works
    python ns_configure_tools.py --verify         # the tools you configured; add --all for every installed tool
    python ns_deploy_tools.py --verify            # the same for MDM; the results are in ns_tools.log

Runs one harmless, read-only command per tool, as a new terminal would, and reports whether the tool trusts the
certificate it is shown. Yarn 1 and pip download one tiny package to a temporary folder, because their read-only
commands hide the reason for a failure, and so does NuGet. npm, pnpm, Yarn, pip, Composer, NuGet and Go use the registry
you have set. The Docker check goes through Docker's background service, which is what pulls images.

* `OK`: the tool connected. `FAIL`: it refuses the certificate. `UNKNOWN`: it got no answer for another reason, such as
  no network or a blocked site.
* A tool also connects, whatever its settings, when Netskope does not inspect the site. The script therefore checks
  `https://example.com` first and warns you if it isn't inspected. A tool that reached such a site is `UNKNOWN`, not
  `OK`. Git is tested by itself, because Netskope can inspect other programs and leave Git out; if GitHub isn't
  inspected, the script tries GitLab. For gcloud and tools that use a registry, an `OK` shows only that they connect.
* `SKIPPED`: the check could not run, because Python has no `requests` package, or because the script runs as SYSTEM and
  has no user whose curl or Mercurial file it can check. Docker is skipped when it isn't running, or when your account
  may not use it; run `--verify` with `sudo` to check it then.
* Exit codes: `0` all OK, `1` a tool refuses the certificate, `3` some tools could not be checked.
* Not checked: the desktop applications (JetBrains, Android Studio, Storage Explorer, Sourcetree, Arduino, Snowflake), WinGet, Livepatch, OCI CLI, GitLab CLI, Fastlane, Amplify, Heroku, Salesforce CLI and Shopify CLI.

## 4. Undo
    python ns_configure_tools.py --uninstall --dry-run    # list the changes
    python ns_configure_tools.py --uninstall              # undo them (add --all to skip the question)
    python ns_deploy_tools.py --uninstall                 # the same for MDM

Puts back the value each setting had before the script first changed it, and removes settings that had none. Settings
you changed afterwards are left alone. The earlier values are kept in `~/.netskope-dev-tools.json`, or next to the
installed bundle for the machine-wide variables that Windows' SYSTEM account sets.

* The bundle stays, because other accounts may use it. The script prints its path so you can delete it.
* It only touches settings it has a record of making. Settings made by a version without `--uninstall` have no record, so
  they stay. The script lists those that point at the installed bundle as `KEPT`, so you can remove them by hand. The
  block in `.bashrc` or `.zshrc` needs no record and is always removed.
* Ubuntu Livepatch keeps its setting.
* As root, the script undoes the settings of one user, chosen as for a deployment. Run it once per user.

## Tool-specific behaviour (verified against current vendor docs, Nov 2026)
* **Yarn** is version-aware. Classic (1.x) gets `cafile`, Berry (2+) gets `httpsCaFilePath` in the home folder's `.yarnrc.yml`. Berry also needs
  `NODE_EXTRA_CA_CERTS`, which the NodeJS entry sets.
* **Mercurial** does not use the OS certificate store on any platform. The script writes `[web] cacerts = <bundle>`
  to `~/.hgrc` (Windows: `%USERPROFILE%\mercurial.ini`). Existing settings are preserved and re-runs do not duplicate the line.
* **Conda** gets `ssl_verify` pointed at the bundle (it must contain root + intermediate).
  The alternative `ssl_verify truststore` needs Conda 23.9+ and Python 3.10+.
* **NodeJS** gets two settings. `NODE_EXTRA_CA_CERTS` (the bundle) is always set and works on every Node version.
  On top of that, `NODE_USE_SYSTEM_CA=1` is set only when the installed Node is 22.19+ or 24.6+; on older Node it is
  skipped with a log message, because older versions silently ignore it. The check runs on each machine, so one saved
  config can be deployed to machines with different Node versions. Node 23.x is deliberately skipped (no source
  confirms the variable there). The OS-store setting only helps if the Netskope certificate is in the OS store,
  and tools that bundle their own Node or set their own CA list may ignore it.
* **Volta** is treated as covered by `NODE_EXTRA_CA_CERTS`. Its OS-store support is unreliable (open Volta issue).
* **Java keytool** imports only the Netskope Intermediate and Root, as two separate aliases, never the whole bundle.
  After a tenant CA rotation, re-run the script: it replaces the old certificates.
* **Linux OS store** also gets only those two certificates, as one file each. Zypper, Yum and DNF read this store and
  ignore `SSL_CERT_FILE`. So does Docker, which must be restarted afterwards; the script does not do that, because it can
  stop running containers.
* **Git** uses `GIT_SSL_CAINFO` (a file), not `GIT_SSL_CAPATH` (a directory). Git for Windows ignores it when set to the
  `schannel` backend, and reads the Windows store instead, where the Netskope client installs its certificate.
* **Go** programs built with Go 1.26 or older read only the OS store on Windows and macOS, whatever `SSL_CERT_FILE` says.
* **OpenAI's Python library** and **NuGet on Linux** read `SSL_CERT_FILE`. Recent versions of the library (3.76 was tried)
  also trust the OS store; older ones such as 1.109 need the variable. NuGet uses the OS store on Windows and macOS.
* **Cargo on Windows** also gets `CARGO_HTTP_CHECK_REVOKE=false`. Its revocation check fails on inspection certificates
  that carry no revocation address, even when they are trusted.
* **Python 3.13+**: an older tenant CA without an Authority Key Identifier fails strict verification even with the
  bundle set. Use a newer tenant CA or bypass the affected domains.
* **JetBrains IDEs and Android Studio** normally trust the OS store. The script also adds the Netskope Root and
  Intermediate to the IDE's own list (**Settings > Tools > Server Certificates**), for each version you have started once.
  On Windows, the command `pycharm64 installPlugins` refused the certificate even so; on Linux it accepts it.
* **Android Studio's Gradle** runs on the Java inside the application. Changing that Java breaks the application's
  signature on macOS, and every update undoes it. The script instead makes a trust store from the bundle and names it in
  `~/.gradle/gradle.properties`, so it applies to all your Gradle builds. If you already set a trust store there, it is
  left alone.
* **Azure Storage Explorer** gets the two certificates in its `certs` folder, as its own import menu does. After a
  certificate error it switches its proxy source to "system proxy" by itself, and there it can ignore imported
  certificates. If you started it behind Netskope before running the script, check **Edit > Configure Proxy**.
* **Sourcetree on macOS** does not see the shell's variables, so Git's `http.sslCAInfo` is set in `~/.gitconfig`.
* **Snowflake ODBC 3.x** (Windows and Linux) gets `CABundleFile`, in the registry or in `simba.snowflake.ini`. Version 4
  has no such setting: on Linux it reads the OS store and `SSL_CERT_FILE`. It is untested on Windows.
* **Arduino IDE 1.x** on Windows is switched to the Windows store in `arduino.l4j.ini`. No method is known for 2.x.
* Restart these applications afterwards.
* **Not automated:** kubectl (each cluster's file names the only certificate it accepts, and is written again with every
  new login), Cursor (it pins certificates, so its domains need a steering exception), and GitHub Copilot and Visual Studio
  Code (they read the OS store).
* Not verified against vendor docs: svn, GitLab CLI, Fastlane, Heroku CLI, Amplify, Oracle Cloud CLI, Ruby and Shopify CLI.

## Notes
* The config is OS-specific. Create one per OS. The deploy script refuses a config from another OS.
* Some steps need admin/root (Java keystore, Linux OS store, WinGet, Snowflake, Arduino). Run the MDM job with those rights.
* Environment variables apply to **new** terminals only.
* On macOS and Linux the variables go into `.zshrc` (macOS) or `.bashrc` and an existing `.zshrc` (Linux). Other shells,
  such as fish, and applications started from the desktop don't read them.
* After the tenant's CA is replaced, get the new bundle and run the script again.
* Tools that cannot be automated (kubectl, Cursor, ...) are listed with instructions.
* Configurations saved by an earlier version keep working. To add the tools that are new, run `ns_configure_tools.py` again.
* `NS_BUNDLE_DIR` overrides where the bundle is installed (useful for testing).
* Use a token limited to read access on the certificate endpoint, and rotate it if it was ever exposed (chat, ticket, script).

## Tests
    python -m unittest tests.test_unit      # the scripts themselves; needs Python and openssl
    python -m unittest tests.test_tools     # every supported tool installed on this machine

`test_tools` starts a local HTTPS server whose certificate chain only a throwaway test CA vouches for, as an inspecting
proxy would present. Each tool must first refuse it, then get through once the script has configured the tool, and refuse
it again after `--uninstall`. The `--verify` command of each tool is checked along the way. This runs in temporary home
folders. Tools that are not installed are skipped.

`tests.test_system` changes the machine itself (accounts, OS certificate store, Windows registry), so it runs only with
`NS_TEST_SYSTEM=1` and root or administrator rights. Use a throwaway machine. On Windows, `test_tools` needs that
variable too. GitHub Actions runs everything on Linux, macOS and Windows for each pull request, and weekly.

## Status
Besides the automated tests, the scripts ran behind Netskope on one Windows 10 and one Ubuntu 26.04 machine: configure,
`--verify`, `--uninstall`, and the MDM script as SYSTEM and as root. The certificate download worked against one real
tenant, from Windows; the tests use a local mock server.

Not tried: a deployment by a real MDM agent, a Mac behind Netskope, a project sync inside Android Studio, Sourcetree
itself, and the tools marked "configured" [above](#supported-tools). Test on a few devices before a wide deployment.
