# Using the scripts

[Back to the README](../README.md)

For unattended installation on many devices, see [MDM deployment](mdm-deployment.md).

## Interactive run
1. Run `python ns_configure_tools.py`.
2. Get the bundle in one of two ways:
   * **Automatic (API v2).** Give your tenant host name and an API v2 token. The script downloads the tenant
     Root + Intermediate and builds the bundle (order: Intermediate, Root, then the public CAs from curl.se).
   * **Manual.** In your tenant go to **Settings > Manage > Certificates > Signing CA**, download the **Root** and
     **Intermediate**, and point the script at them (or at a ready bundle).
3. Pick the tools to configure. Your selection is saved to `ns_tools_config.json`.

Options: `--bundle PATH`, `--tenant HOST`, `--all` (no per-tool questions), `--dry-run` (change nothing, only log).

Run it as yourself. For the steps marked "admin", use an administrator's terminal on Windows, or `sudo` on macOS and
Linux: the script then still puts the per-user settings in your own account.

Config (`ns_tools_config.json`) and log (`ns_tools.log`) are written next to the scripts, so the folder is portable.

## Where the bundle is kept
| The script runs | Windows | macOS and Linux |
|-----------------|---------|-----------------|
| as administrator, root (`sudo`) or SYSTEM | `C:\Netskope` | `/opt/netskope` |
| as an ordinary user | `%USERPROFILE%\.netskope-dev-tools` | `~/.netskope-dev-tools` |

* Whoever can change the bundle decides which certificates the tools trust. The script therefore lets only administrators
  change `C:\Netskope` or `/opt/netskope`, and everybody read it. **This also applies if the folder existed before**: other
  files in `C:\Netskope` can then become read-only for ordinary users.
* A `netskope-cert-bundle.pem` that the script did not make stays as it is. The script's own bundle is then called
  `netskope-cert-bundle-tools.pem`. Linux has one exception, because earlier versions used `/opt/netskope` too: the first
  run replaces the file there and keeps the old one as `netskope-cert-bundle.pem.old`.
* Earlier versions used the Netskope Client's own folders on Windows and macOS, which recent client versions protect by
  default. **Run the script again on those devices**, or deploy again. It moves the settings of the tools you select to the
  new folder, and `--uninstall` still puts back what was there before the first run. The old bundle stays where it was.

## API download
macOS and Linux (use `python3` if there is no `python`):

    export NETSKOPE_API_TOKEN=<token>
    python ns_configure_tools.py --tenant mytenant.eu.goskope.com

Windows (Command Prompt):

    set NETSKOPE_API_TOKEN=<token>
    python ns_configure_tools.py --tenant mytenant.eu.goskope.com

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

## Check that it works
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

## Undo
    python ns_configure_tools.py --uninstall --dry-run    # list the changes
    python ns_configure_tools.py --uninstall              # undo them (add --all to skip the question)
    python ns_deploy_tools.py --uninstall                 # the same for MDM

Puts back the value each setting had before the script first changed it, and removes settings that had none. Settings
you changed afterwards are left alone. The earlier values are kept in `~/.netskope-dev-tools.json`, or in
`C:\Program Files\ssl-configure-scripts` for the settings that Windows' SYSTEM account makes.

* The bundle stays, because other accounts may use it. The script prints its path so you can delete it.
* It only touches settings it has a record of making. Settings made by a version without `--uninstall` have no record, so
  they stay. The script lists those that point at the installed bundle as `KEPT`, so you can remove them by hand. The
  block in `.bashrc` or `.zshrc` needs no record and is always removed.
* Ubuntu Livepatch keeps its setting.
* As root, the script undoes the settings of one user, chosen as for a [deployment](mdm-deployment.md). Run it once per user.

## Notes
* The config is OS-specific. Create one per OS. The deploy script refuses a config from another OS.
* Some steps need admin/root (Java keystore, Linux OS store, WinGet, Snowflake, Arduino). Run the MDM job with those rights.
* Environment variables apply to **new** terminals only.
* On macOS and Linux the variables go into `.zshrc` (macOS) or `.bashrc` and an existing `.zshrc` (Linux). Other shells,
  such as fish, and applications started from the desktop don't read them.
* After the tenant's CA is replaced, get the new bundle and run the script again.
* Tools that cannot be automated (kubectl, Cursor, ...) are listed with instructions.
* Configurations saved by an earlier version keep working. To add the tools that are new, run `ns_configure_tools.py` again.
* `NS_BUNDLE_DIR` overrides where the bundle is installed (useful for testing). The script does not protect that folder.
* Use a token limited to read access on the certificate endpoint, and rotate it if it was ever exposed (chat, ticket, script).
