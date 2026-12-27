# Supported tools

[Back to the README](../README.md)

To configure a tool by hand, see the [SSL inspection guides](ssl-inspection-guides.md).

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
[Tool-specific behaviour](#tool-specific-behaviour).

## Tool-specific behaviour
Verified against the vendors' documentation in November 2026, except where noted.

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
