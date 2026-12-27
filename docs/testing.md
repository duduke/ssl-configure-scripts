# Testing

[Back to the README](../README.md)

## What was tested
Besides the automated tests, the scripts ran behind Netskope on one Windows 10 and one Ubuntu 26.04 machine: configure,
`--verify`, `--uninstall`, and the MDM script as SYSTEM and as root. The certificate download worked against one real
tenant, from Windows; the tests use a local mock server.

Those runs used the earlier folders for the bundle. `C:\Netskope` and `/opt/netskope`, their protection, and the move from the
earlier folder as SYSTEM are covered by the automated tests only.

Not tried: a deployment by a real MDM agent, a Mac behind Netskope, a project sync inside Android Studio, Sourcetree
itself, and the tools marked "configured" in the [list of supported tools](supported-tools.md). Test on a few devices before a wide deployment.

## Run the tests
    python -m unittest tests.test_unit      # the scripts themselves; needs Python and openssl
    python -m unittest tests.test_tools     # every supported tool installed on this machine

`test_tools` starts a local HTTPS server whose certificate chain only a throwaway test CA vouches for, as an inspecting
proxy would present. Each tool must first refuse it, then get through once the script has configured the tool, and refuse
it again after `--uninstall`. The `--verify` command of each tool is checked along the way. This runs in temporary home
folders. Tools that are not installed are skipped.

`tests.test_system` changes the machine itself (accounts, OS certificate store, Windows registry), so it runs only with
`NS_TEST_SYSTEM=1` and root or administrator rights. Use a throwaway machine. On Windows, `test_tools` needs that
variable too. GitHub Actions runs everything on Linux, macOS and Windows for each pull request, and weekly.

## Files
| Path | Purpose |
|------|---------|
| `ns_configure_tools.py` | Interactive. Gets the bundle, detects tools, configures the ones you pick, saves `ns_tools_config.json`. |
| `ns_deploy_tools.py` | Unattended, for MDM. No prompts, no scanning, no downloading. Replays the saved config. |
| `ns_tools_common.py` | Shared tool definitions and helpers. Must sit next to both scripts. |
| `ns_tools_manage.py` | The `--verify` and `--uninstall` commands of both scripts. |
| [`docs/ssl-inspection-guides.md`](ssl-inspection-guides.md) | Manual instructions for each tool, on Windows, macOS and Linux. |
| `tests/` | Automated tests. See [Run the tests](#run-the-tests). |
