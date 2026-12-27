# ssl-configure-scripts

Many developer tools ignore the operating system's certificates, so they fail when Netskope inspects their traffic.
These scripts find the tools on a Windows, macOS or Linux device and configure them to trust your Netskope certificates.
They can also check that the tools connect, and undo the settings.

You need Python 3.8 or later, and nothing else.

## Quick start
1. Download this repository and open a terminal in its folder.
2. In your Netskope tenant, go to **Settings > Manage > Certificates > Signing CA** and download the **Root** and
   **Intermediate** certificates.
3. Run the script. Answer `n` when it offers to download the certificates, then give it the two files and pick the tools
   to configure:

       python ns_configure_tools.py

4. Open a new terminal and check the result:

       python ns_configure_tools.py --verify

On macOS and Linux, use `python3` if there is no `python`. Run the script as yourself. A few tools, such as Java, need an
administrator's terminal on Windows, or `sudo` on macOS and Linux.

With an API v2 token, the script can [download the certificates](docs/usage.md#api-download) for you instead.

## Undo

    python ns_configure_tools.py --uninstall

This puts back the settings you had before.

## Deploy to many devices
Run `ns_configure_tools.py` once on a reference machine, then ship the result with `ns_deploy_tools.py`, which asks no
questions. See [MDM deployment](docs/mdm-deployment.md), and test on a few devices first.

## Supported tools
Git, cURL, Python, Node.js, Java, Go, Ruby, Cargo, Docker, the AWS, Azure and Google Cloud CLIs, JetBrains IDEs, Android
Studio and more. The [full list](docs/supported-tools.md) shows each tool, and where it was tested.

## Documentation
| Page | Contents |
|------|----------|
| [Using the scripts](docs/usage.md) | All options, the API token, what `--verify` and `--uninstall` do, and notes. |
| [MDM deployment](docs/mdm-deployment.md) | Files to ship, commands, exit codes, and running as root or SYSTEM. |
| [Supported tools](docs/supported-tools.md) | Every tool on each system, how it is configured, and known limits. |
| [SSL inspection guides](docs/ssl-inspection-guides.md) | How to configure each tool by hand. |
| [Testing](docs/testing.md) | What was and wasn't tested, how to run the tests, and the files in this repository. |
