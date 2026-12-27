# SSL Inspection \- Development Tools / CLI Tools

**Page restructured (November 2026):** tools are now grouped into five categories, each with its own table (same columns and check marks as before). The certificate bundle can now be downloaded from the tenant, the old configure\_tools scripts are replaced by the Python scripts on GitHub, and Copilot, NodeJS, Android Studio, Gradle, Volta and Docker were rechecked against vendor documentation. Tools whose instructions changed may need re-verification.

Numerous development tools and libraries don’t use the OS certificate store, and instead use their own certificate store to verify CA Certificates presented when establishing an SSL connection.

This is particularly evident in dev and devops environments where those tools are required by the developer to perform his job.

Since Netskope by default, inspects all traffic, some manual configuration needs to be performed to make sure that the Netskope tenant CA Certificate is trusted by each of the tools.

I’m constantly updating this document, adding new tools and modifications to existing tools. I’m also merging new discoveries to the set of scripts mentioned below.    
Any ideas, suggestions and general questions are highly appreciated.

## Contents

- [Configure scripts](#configure-scripts)
- [Certificate Bundle](#certificate-bundle)
- [Core libraries and operating system](#core-libraries-and-operating-system)
    - [OpenSSL](#openssl)
    - [cURL](#curl)
    - [Linux](#linux)
    - [Ubuntu LivePatch](#ubuntu-livepatch)
    - [Yum Package Manager](#yum-package-manager)
    - [Zypper](#zypper)
    - [WinGet](#winget)
- [Source control](#source-control)
    - [Git](#git)
    - [GitLab CLI glab](#gitlab-cli-glab)
    - [Subversion svn](#subversion-svn)
    - [Mercurial hg](#mercurial-hg)
    - [Sourcetree](#sourcetree)
- [Languages and package managers](#languages-and-package-managers)
    - [Python Requests](#python-requests)
    - [Python pip](#python-pip)
    - [Conda](#conda)
    - [NodeJS](#nodejs)
    - [NPM](#npm)
    - [Yarn](#yarn)
    - [PNPM](#pnpm)
    - [Volta](#volta)
    - [Ruby](#ruby)
    - [Golang](#golang)
    - [Cargo](#cargo)
    - [SwiftPM](#swiftpm)
    - [Composer](#composer)
    - [NuGet](#nuget)
    - [JAVA Jar](#java-jar)
    - [Maven mvn](#maven-mvn)
    - [Gradle](#gradle)
    - [Fastlane](#fastlane)
- [Cloud and platform tools](#cloud-and-platform-tools)
    - [AWS CLI](#aws-cli)
    - [Boto v3](#boto-v3)
    - [Google Cloud CLI gcloud](#google-cloud-cli-gcloud)
    - [Azure CLI azcli](#azure-cli-azcli)
    - [AzureStorageExplorer](#azurestorageexplorer)
    - [Oracle Cloud CLI oci](#oracle-cloud-cli-oci)
    - [Heroku CLI](#heroku-cli)
    - [Salesforce SFDX CLI](#salesforce-sfdx-cli)
    - [Amplify CLI](#amplify-cli)
    - [Shopify CLI](#shopify-cli)
    - [Snowflake ODBC Driver](#snowflake-odbc-driver)
    - [OpenAI API](#openai-api)
    - [Kubernetes](#kubernetes)
    - [Docker](#docker)
- [IDEs and editors](#ides-and-editors)
    - [Visual Studio Code](#visual-studio-code)
    - [JetBrains Application Suites](#jetbrains-application-suites)
    - [Android Studio](#android-studio)
    - [Cursor](#cursor)
    - [GitHub Copilot](#github-copilot)
    - [Arduino IDE](#arduino-ide)

How to read the tables: ✅ means instructions exist for that operating system, N/A means the tool does not exist or does not apply there, ❌ means there is no workable method. The **Verified?** columns show where the settings were tested successfully:

- ✅ tested on that operating system behind Netskope, by hand or with the [configure scripts](#configure-scripts).
- 🧪 tested only in the scripts' automated tests on GitHub. The real tool refuses a connection that is inspected with a test certificate, and accepts it with the setting from this guide. Netskope itself is not involved.
- ⚙️ tested behind Netskope with the configure scripts only, which use a different method than the manual steps in this guide. The manual steps were not tested.
- Empty: not tested, or not tested successfully.

The marks for Windows and MacOS are from before December 2026, when this guide still kept the certificates in the Netskope Client's own folders. The settings are the same, but the commands were not repeated behind Netskope with the new paths.

Some marks cover only part of a tool:

- **Git** on Windows: with `GIT_SSL_CAINFO` behind Netskope, and with `schannel` in the automated tests.
- **golang** on Windows: through the operating system certificate store.
- **Yarn** on Linux: version 1.x behind Netskope, and version 2+ in the automated tests.
- **SwiftPM**: with a current Swift version, through the Git setting. The `xcodebuild` command for old Xcode versions was not tested.
- **mvn** and **Gradle**: with the certificates imported by `keytool`. The Maven options that use the operating system store were not tested.
- **OpenAI API**: the Python library.
- **Snowflake ODBC**: driver 3.4.1.
- **Docker** on Linux: pulling images. Certificates inside images and containers were not tested.
- **Android Studio** on Windows: Gradle on the command line with Android Studio's own Java, not a project sync inside the application.
- **JetBrains Suite**: PyCharm.
- **Arduino IDE**: version 1.8.19.

## Configure scripts

A set of Python scripts detects the tools below on a machine and configures most of them to trust the Netskope certificate bundle. They run on Windows, macOS and Linux (Python 3.8+, standard library only). Download them from GitHub: [GitHub - duduke/ssl-configure-scripts](https://github.com/duduke/ssl-configure-scripts)

- `ns_configure_tools.py` - interactive. Gets the certificate bundle, detects the tools on the machine, configures the ones you select and saves your selection to `ns_tools_config.json`. The bundle is built from the Root and Intermediate certificates you downloaded, or downloaded with an API v2 token (see [API download](usage.md#api-download) for details and the required token permission).
- `ns_deploy_tools.py` - unattended, for MDM. No prompts, no scanning and no downloads: it replays the saved selection with a ready bundle.
- Both accept `--verify`, which checks that the tools connect through the inspection, and `--uninstall`, which removes the settings again.

The scripts cover most of the tools in this guide on Windows, macOS and Linux, including desktop applications such as the JetBrains IDEs, Android Studio and Azure Storage Explorer. The [list of supported tools](supported-tools.md) shows each tool, and where it was tested. A tool that the scripts have configured doesn't need the manual steps below. Open a new terminal and restart desktop applications afterwards.

These still need the steps below:

- **Kubernetes** and **Cursor**: no setting on the device is enough.
- **Snowflake ODBC driver** on MacOS, and version 4.x.
- **Certificates inside Docker images and containers.**
- **SwiftPM** with Xcode older than 12.5.

GitHub Copilot, Visual Studio Code and Docker Desktop read the operating system certificate store, so the scripts change nothing for them. There is no known method for Arduino IDE 2.x.

**NOTE:** The scripts are tested automatically on Linux, macOS and Windows. The [testing page](testing.md) also lists what was not tested, so try the scripts on a test machine before a wide deployment.

## Certificate Bundle

A Certificate Bundle contains the Netskope tenant Root and Intermediate (SSL CA) certificates together with all other global CAs.    
Using the certificate bundle is required to support both Netskope SSL inspection and SSL Bypass scenarios.  

### Step 1 - Download the tenant certificates

1. Log in to your Netskope tenant as an administrator.
2. Go to **Settings → Manage → Certificates**.
3. Open the **Signing CA** tab.
4. Locate the Netskope certificate and click the download icons to download both the **Root** certificate and the **Intermediate** certificate.
5. Save them in one folder that you can write to, such as Downloads, as `nsroot.pem` and `nsintermediate.pem`.   
NOTE: If the files were downloaded in a different format, convert them to PEM first.

### Step 2 - Download the public CA bundle

The Netskope certificates alone are not enough, because traffic that is bypassed from SSL inspection is signed by the public CAs. Download the Mozilla CA bundle from <https://curl.se/ca/cacert.pem> and save it in the same folder, as `cacert.pem`.

### Step 3 - Combine everything into one bundle

In that folder, combine the files into a single file named `netskope-cert-bundle.pem`. Use this order: Intermediate first, then Root, then the public CA bundle.

**Windows (cmd)**:

```none
copy /b nsintermediate.pem + nsroot.pem + cacert.pem netskope-cert-bundle.pem
```

**MacOS**:

```bash
cat nsintermediate.pem nsroot.pem cacert.pem > netskope-cert-bundle.pem
```

**Linux**:

```bash
cat nsintermediate.pem nsroot.pem cacert.pem > netskope-cert-bundle.pem
```

**NOTE:** Make sure each certificate file ends with a new line before combining. If a file does not, the last line of one certificate and the first line of the next will be joined and the bundle will be invalid. On MacOS and Linux you can add a new line between files with:

```bash
cat nsintermediate.pem <(echo) nsroot.pem <(echo) cacert.pem > netskope-cert-bundle.pem
```

### Step 4 - Copy the files to a permanent folder

The tool entries below expect the files in this folder:

| Windows | MacOS | Linux |
| --- | --- | --- |
| `C:\Netskope` | `/opt/netskope` | `/opt/netskope` |

**NOTE:** Earlier versions of this guide used the Netskope Client's own folders, `C:\ProgramData\Netskope\STAgent\download` on Windows and `/Library/Application Support/Netskope/STAgent/data` on MacOS. Recent Netskope Client versions protect those folders by default. If you followed the earlier guide, do this step and repeat the commands for your tools with the new paths.

Run these commands in the folder with the files. Whoever can change the bundle decides which certificates your tools trust, so only administrators should be able to write there.

**Windows (cmd, as Administrator)**. By default every user can add files to a new folder on `C:`, and the `icacls` command prevents that. The three codes stand for Administrators, SYSTEM and Users:

```none
mkdir C:\Netskope
icacls C:\Netskope /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX
copy nsroot.pem C:\Netskope
copy nsintermediate.pem C:\Netskope
copy netskope-cert-bundle.pem C:\Netskope
```

**MacOS and Linux**:

```bash
sudo mkdir -p /opt/netskope
sudo cp nsroot.pem nsintermediate.pem netskope-cert-bundle.pem /opt/netskope/
sudo chmod 755 /opt/netskope
sudo chmod 644 /opt/netskope/*.pem
```

### Step 5 - Verify the bundle

Check that the bundle contains the Netskope certificates, for example by counting the certificates in the file:

```bash
grep -c "BEGIN CERTIFICATE" netskope-cert-bundle.pem
```

The count should be the number of public CAs plus two (the Netskope Root and Intermediate). You can also confirm that inspection is working by checking that the certificate presented for a non-bypassed HTTPS site is issued by `ca.<tenant-name>.goskope.com`.

---

## Core libraries and operating system

Libraries that many tools share, and the package and update tools of the operating system. Configure these first, because other tools depend on them.

| Name | MacOS | Windows | Linux | MacOS Verified? | Linux Verified? | Windows Verified? | Dependencies |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [OpenSSL](#openssl) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| [cURL](#curl) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| [Linux](#linux) | N/A | N/A | ✅ |  | ✅ |  |  |
| [Ubuntu LivePatch](#ubuntu-livepatch) | N/A | N/A | ✅ |  | ✅ |  |  |
| [Yum Package Manager](#yum-package-manager) | N/A | N/A | ✅ |  |  |  | [**Linux**](#linux) |
| [Zypper](#zypper) | N/A | N/A | ✅ |  |  |  | [**Linux**](#linux) |
| [WinGet](#winget) | N/A | ✅ | N/A |  |  | ✅ |  |

### OpenSSL

[OpenSSL](https://www.openssl.org/) is a software library for applications that provide secure communications over computer networks against eavesdropping, and identify the party at the other end. It is widely used by Internet servers, including the majority of HTTPS websites.

The OpenSSL backend is used by other tools and libraries (such as [**Ruby**](#ruby)), and some tools that do not use OpenSSL read the same `SSL_CERT_FILE` variable (such as [**golang**](#golang), depending on its version). Configuring OpenSSL should cover those tools as well.

- **Windows**:

```bash
setx SSL_CERT_FILE C:\Netskope\netskope-cert-bundle.pem
```

- **Mac**:

```bash
export SSL_CERT_FILE=/opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```bash
export SSL_CERT_FILE=/opt/netskope/netskope-cert-bundle.pem
```

Reference: [https://www.openssl.org/docs/man1.1.1/man3/SSL\_CTX\_set\_default\_verify\_paths.html](https://www.openssl.org/docs/man1.1.1/man3/SSL_CTX_set_default_verify_paths.html)

### cURL

[curl](https://curl.se/) is a computer software project providing a library and command-line tool for transferring data using various network protocols. The name stands for "Client for URL".

cURL is commonly used by scripts to perform requests and download files. The settings below apply to the `curl` command only. Programs built on the libcurl library, such as [**yum**](#yum-package-manager), do not read `SSL_CERT_FILE` and need their own setting.

- **Windows**:    
Note: Due to changes in cURL for Windows, the following is now recommended:

```none
echo --ca-native>> "%USERPROFILE%\.curlrc"
echo --ssl-revoke-best-effort>> "%USERPROFILE%\.curlrc"
```

- **Mac**:

```none
export SSL_CERT_FILE=/opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```none
export SSL_CERT_FILE=/opt/netskope/netskope-cert-bundle.pem
```

Reference: <https://curl.se/docs/sslcerts.html>

### Linux

In some cases, such as running a VM inside a host with a Netskope Client, it is required to install the Netskope Root and Intermediate certificates to the OS store. The public CAs are already there, so the full bundle is not needed.

- **Ubuntu/Debian**:

```none
sudo cp /opt/netskope/nsroot.pem /usr/local/share/ca-certificates/nsroot.crt
sudo cp /opt/netskope/nsintermediate.pem /usr/local/share/ca-certificates/nsintermediate.crt
sudo chmod 644 /usr/local/share/ca-certificates/nsroot.crt /usr/local/share/ca-certificates/nsintermediate.crt
sudo update-ca-certificates
```

  **NOTE:** `update-ca-certificates` ignores files without the `.crt` extension, and expects one certificate per file.

- **OpenSUSE**:

```none
sudo cp /opt/netskope/nsroot.pem /opt/netskope/nsintermediate.pem /etc/pki/trust/anchors/
sudo update-ca-certificates
```

- **RedHat**:

```none
sudo cp /opt/netskope/nsroot.pem /opt/netskope/nsintermediate.pem /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust
```

### Ubuntu LivePatch

[Livepatch](https://ubuntu.com/security/livepatch) eliminates the need for unplanned maintenance windows for high and critical severity kernel vulnerabilities by patching the Linux kernel while the system runs. Reduce fire drills while keeping uninterrupted service with the Ubuntu Livepatch service for up to 10 years.

Livepatch client is the software running on a machine, that periodically checks for the availability of new patches. Once new patches are available, they are downloaded, verified and applied to the current kernel.

Livepatch is part of the Ubuntu Pro or Enterprise subscriptions.

- **Linux**:

```none
sudo canonical-livepatch config ca-certs="/opt/netskope/netskope-cert-bundle.pem"
```

Alternatively, the certificate can be read from standard input:

```bash
sudo canonical-livepatch config ca-certs=@stdin < /opt/netskope/netskope-cert-bundle.pem
```

Reference: [https://ubuntu.com/security/livepatch/docs/livepatch\_on\_prem/how-to/tls](https://ubuntu.com/security/livepatch/docs/livepatch_on_prem/how-to/tls)

### Yum Package Manager

[The Yellowdog Updater Modified](https://www.redhat.com/sysadmin/how-manage-packages) (YUM) is a free and open-source command-line package-management utility for computers running the Linux operating system using the RPM Package Manager.    
Though YUM has a command-line interface, several other tools provide graphical user interfaces to YUM functionality. YUM allows for automatic updates and package and dependency management on RPM-based distributions. Like the Advanced Package Tool (APT) from Debian, YUM works with software repositories (collections of packages), which can be accessed locally or over a network connection.

YUM (and its successor DNF) uses the libcurl library, which does not read `SSL_CERT_FILE`. By default it trusts the [OS certificate store](#linux), so install the Netskope certificates there. Alternatively, set `sslcacert=/opt/netskope/netskope-cert-bundle.pem` in the `[main]` section of `/etc/yum.conf` or `/etc/dnf/dnf.conf`.

Reference: <https://access.redhat.com/articles/2039753>

### Zypper

[ZYpp](https://documentation.suse.com/smart/systems-management/html/concept-zypper/index.html) is a package manager engine that powers Linux applications like YaST, Zypper and the implementation of PackageKit for openSUSE and SUSE Linux Enterprise. Unlike some more basic package managers, it provides a satisfiability solver to compute package dependencies.    
Zypper relies on the [OS Certificate store](#linux).

Reference: <https://www.suse.com/support/kb/doc/?id=000021221>

### WinGet

The [**WinGet**](https://learn.microsoft.com/en-us/windows/package-manager/winget/) command line tool enables users to discover, install, upgrade, remove and configure applications on Windows 10 and Windows 11 computers. This tool is the client interface to the Windows Package Manager service.

As of [**Jul-2022**](https://github.com/microsoft/winget-cli/pull/2347), WinGet enforces certificate pinning of the microsoft store.    
To workaround WinGet enforcement of certificate pinning, configure the following registry entry:

- Create the following Registry Key:    
`HKLM:\Software\Policies\Microsoft\Windows\AppInstaller`
- Create the following DWORD with a value of “1”:    
`EnableBypassCertificatePinningForMicrosoftStore`

Alternatively, an administrator can enable the same setting with a command:

```none
winget settings --enable BypassCertificatePinningForMicrosoftStore
```

For many machines, use the group policy.

Reference: <https://techcommunity.microsoft.com/t5/windows-it-pro-blog/manage-windows-package-manager-with-group-policy/ba-p/2346322>

## Source control

Git and the other version control clients.

| Name | MacOS | Windows | Linux | MacOS Verified? | Linux Verified? | Windows Verified? | Dependencies |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [GitHub - “git”](#git) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| [GitLab cli](#gitlab-cli-glab) | ✅ | ✅ | ✅ |  |  |  | [**golang**](#golang) |
| [Subversion - svn](#subversion-svn) | ✅ | ✅ | ✅ | ✅ | ✅ | 🧪 | [**OpenSSL**](#openssl) |
| [Mercurial - hg](#mercurial-hg) | ✅ | ✅ | ✅ | ✅ | ✅ | 🧪 | Its own `web.cacerts` setting |
| [Sourcetree](#sourcetree) | ✅ | ✅ | N/A |  |  |  | [**Git**](#git), [**Mercurial**](#mercurial-hg) |

### Git

[GitHub](https://github.com/), Inc. is a platform and cloud-based service for software development and version control, allowing developers to store and manage their code.

The “git” cli tool used to access GitHub repositories has a different behavior based on the version of the CLI tool.

- **Windows**:    
Git Ver \<2.14:

```none
setx GIT_SSL_CAINFO C:\Netskope\netskope-cert-bundle.pem
```

Git Ver \>2.14:

```none
git config --global http.sslbackend schannel
```

This means that it will use the Windows certificate storage mechanism and you don't need to explicitly configure the curl CA storage (http.sslCAInfo) mechanism.    
This setting, can also be controlled during the installation of Git on Windows.

- **Mac**:

```bash
export GIT_SSL_CAINFO=/opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```bash
export GIT_SSL_CAINFO=/opt/netskope/netskope-cert-bundle.pem
```

**NOTE:** Use `GIT_SSL_CAINFO` for a single certificate bundle file. The variable `GIT_SSL_CAPATH` expects a directory of certificates, not a file.

Reference: <https://github.com/git/git/blob/master/Documentation/config/http.txt> , <https://copyprogramming.com/howto/shell-configure-git-config-to-able-http-acses>

### GitLab CLI glab

[GitLab](https://about.gitlab.com/) Inc. is an open-core company that operates GitLab, a DevOps software package that can develop, secure, and operate software. The open-source software project was created by Ukrainian developer Dmytro Zaporozhets and Dutch developer Sytse Sijbrandij.    
[GLab](https://docs.gitlab.com/ee/editor_extensions/gitlab_cli/) is an open source GitLab CLI tool. It brings GitLab to your terminal: next to where you are already working with Git and your code, without switching between windows and browser tabs.    
GLab is written in Go, so the [**Golang**](#golang) instructions apply.

Reference: [https://docs.gitlab.com/omnibus/settings/ssl/ssl\_troubleshooting.html](https://docs.gitlab.com/omnibus/settings/ssl/ssl_troubleshooting.html) 

### Subversion svn

[Apache Subversion](https://subversion.apache.org/) is a software versioning and revision control system distributed as open source under the Apache License. Software developers use Subversion to maintain current and historical versions of files such as source code, web pages, and documentation.    
svn relies on [**OpenSSL**](#openssl), same instructions apply.

Reference: <https://svnbook.red-bean.com/en/1.4/svn.serverconfig.httpd.html#svn.serverconfig.httpd.authn.sslcerts>

### Mercurial hg

Mercurial is a distributed revision control tool for software developers. It is supported on Microsoft Windows, Linux, and other Unix-like systems, such as FreeBSD and macOS.

- **Windows / Mac / Linux:**

  Mercurial does not use the operating system certificate store. Point it at the certificate bundle with the `cacerts` setting in your [configuration file](https://wiki.mercurial-scm.org/.hgrc): `mercurial.ini` in the user profile folder on Windows, `~/.hgrc` on Mac and Linux (or `/etc/mercurial/hgrc` system-wide on Unix-like systems).

  **Windows:**

```none
[web]
cacerts = C:\Netskope\netskope-cert-bundle.pem
```

**Mac:**

```none
[web]
cacerts = /opt/netskope/netskope-cert-bundle.pem
```

**Linux:**

```none
[web]
cacerts = /opt/netskope/netskope-cert-bundle.pem
```

- **Linux alternative** (only if the Netskope certificate is installed in the OS store, see [Linux](#linux)), use the system bundle of your distribution:

  **Debian/Ubuntu/Gentoo/Arch Linux:**

```none
[web]
cacerts = /etc/ssl/certs/ca-certificates.crt
```

**Fedora/RHEL**

```none
[web]
cacerts = /etc/pki/tls/certs/ca-bundle.crt
```

**openSUSE/SLE**    
Suse should already ship hg with included link to the ssl bundle, else use this global configuration:

```none
[web]
cacerts = /etc/ssl/ca-bundle.pem
```

Reference: <https://wiki.mercurial-scm.org/CACertificates>

### Sourcetree

[Sourcetree](https://www.sourcetreeapp.com/) is a free Git/Mercurial client for Windows and Mac    
Sourcetree simplifies how you interact with your Git repositories so you can focus on coding. Visualize and manage your repositories through Sourcetree's simple Git GUI.

Sourcetree invokes [**Git**](#git) or [**Mercurial**](#mercurial-hg) same instructions apply.

Reference: <https://confluence.atlassian.com/sourcetreekb/resolving-ssl-self-signed-certificate-errors-284368425.html>

## Languages and package managers

Language runtimes and the tools that download dependencies for them.

| Name | MacOS | Windows | Linux | MacOS Verified? | Linux Verified? | Windows Verified? | Dependencies |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [Python (REQUESTS)](#python-requests) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| [Python pip](#python-pip) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | [**REQUESTS**](#python-requests) |
| [Conda](#conda) | ✅ | ✅ | ✅ | 🧪 | ✅ | 🧪 |  |
| [NodeJS](#nodejs) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| [NPM](#npm) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| [Yarn](#yarn) | ✅ | ✅ | ✅ | 🧪 | ✅ | 🧪 |  |
| [PNPM](#pnpm) | ✅ | ✅ | ✅ | 🧪 | ✅ | ✅ | [**NodeJS**](#nodejs), [**NPM**](#npm) |
| [Volta](#volta) | ✅ | ✅ | ✅ |  |  | ✅ | [**NodeJS**](#nodejs) (`NODE_EXTRA_CA_CERTS`) |
| [Ruby](#ruby) | ✅ | ✅ | ✅ | 🧪 | ✅ | 🧪 | [**OpenSSL**](#openssl) |
| [golang](#golang) | ✅ | ✅ | ✅ |  | ✅ | 🧪 | [**OpenSSL**](#openssl) variable, or the OS certificate store (see the section) |
| [Cargo](#cargo) | ✅ | ✅ | ✅ | 🧪 | ✅ | 🧪 | [**cURL/libcURL**](#curl), [**libgit**](#git) |
| [SwiftPM](#swiftpm) | ✅ | N/A | N/A | 🧪 |  |  |  |
| [Composer](#composer) | ✅ | ✅ | ✅ | 🧪 | ✅ | 🧪 |  |
| [NuGet](#nuget) | ✅ | ✅ | ✅ |  | ✅ | ✅ | [**OpenSSL**](#openssl) (Linux: see the section) |
| [JAVA Jar](#java-jar) | ✅ | ✅ | ✅ | 🧪 | ✅ | 🧪 |  |
| [mvn](#maven-mvn) | ✅ | ✅ | ✅ | 🧪 | 🧪 | 🧪 |  |
| [Gradle](#gradle) | ✅ | ✅ | ✅ | 🧪 | 🧪 | 🧪 | [**JAVA Jar**](#java-jar), [**Android Studio**](#android-studio) |
| [Fastlane](#fastlane) | ✅ | ✅ | ✅ |  |  |  | [**OpenSSL**](#openssl) |

### Python Requests

The REQUESTS library (<https://pypi.org/project/requests/>) is a very popular library used to perform HTTP/S requests.    
Due to the popularity of Python and the Requests library, it is used by many development and CLI tools. It is also used by [**AZcli the Microsoft Azure CLI tool**](#azure-cli-azcli).

- **Windows**:

```none
setx REQUESTS_CA_BUNDLE C:\Netskope\netskope-cert-bundle.pem
```

- **Mac**:

```none
export REQUESTS_CA_BUNDLE=/opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```none
export REQUESTS_CA_BUNDLE="/opt/netskope/netskope-cert-bundle.pem"
```

**NOTE:** Python 3.13 and later enables strict X.509 verification by default. If the Netskope tenant CA does not include an Authority Key Identifier extension, requests fail with `CERTIFICATE_VERIFY_FAILED: Missing Authority Key Identifier` even when `REQUESTS_CA_BUNDLE` is set correctly. This also affects Azure CLI 2.77 and later and other tools built on Python. Workarounds: use a tenant CA that includes the extension, or bypass the affected domains from SSL inspection.

Reference: <https://requests.readthedocs.io/en/latest/user/advanced/>

### Python pip

[pip](https://pypi.org/project/pip/) is the package installer for Python. You can use pip to install packages from the Python Package Index and other indexes.

pip honors the same environment variable as [**REQUESTS**](#python-requests). Same instructions apply.

Reference: <https://pip.pypa.io/en/stable/topics/https-certificates/#using-a-specific-certificate-store>

### Conda

[Conda](https://github.com/conda/conda) is an open-source, cross-platform, language-agnostic package manager and environment management system. It was originally developed to solve difficult package management challenges faced by Python data scientists, and today is a popular package manager for Python and R. At first part of Anaconda Python distribution developed by Anaconda Inc. Later, it was spun out as a separate package, released under the BSD license. The Conda package and environment manager is included in all versions of Anaconda, Miniconda, and Anaconda Repository. Conda is a NumFOCUS affiliated project.

Conda can be configured to use the Netskope certificate bundle (on any OS). The file must contain the root and any intermediate certificates:

- **Windows**:

```none
conda config --set ssl_verify "C:\Netskope\netskope-cert-bundle.pem"
```

- **Mac**:

```none
conda config --set ssl_verify "/opt/netskope/netskope-cert-bundle.pem"
```

- **Linux**:

```none
conda config --set ssl_verify /opt/netskope/netskope-cert-bundle.pem
```

Alternatively, Conda can be configured to trust the operating system certificate store (on any OS). This requires Conda 23.9.0 or later and Python 3.10 or later:

- **Windows/Linux/Mac**

```none
conda config --set ssl_verify truststore
```

Reference: <https://docs.conda.io/projects/conda/en/latest/user-guide/troubleshooting.html#id4>

### NodeJS

[Node.js](https://nodejs.org/en) is a cross-platform, open-source server environment that can run on Windows, Linux, Unix, macOS, and more. Node.js is a back-end JavaScript runtime environment, runs on the V8 JavaScript engine, and executes JavaScript code outside a web browser.

- **Windows**:

```none
setx NODE_EXTRA_CA_CERTS C:\Netskope\netskope-cert-bundle.pem
```

- **Mac**:

```none
export NODE_EXTRA_CA_CERTS=/opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```none
export NODE_EXTRA_CA_CERTS=/opt/netskope/netskope-cert-bundle.pem
```

**Optional - use the OS certificate store (newer Node.js versions only):** recent Node.js versions can trust the operating system certificate store instead of, or in addition to, a certificate file. It can be combined with `NODE_EXTRA_CA_CERTS`.

- **Windows**:

```none
setx NODE_USE_SYSTEM_CA 1
```

- **Mac / Linux**:

```bash
export NODE_USE_SYSTEM_CA=1
```

`NODE_USE_SYSTEM_CA=1` (or the command-line option `--use-system-ca`) makes Node.js trust the operating system certificate store in addition to its bundled CAs and `NODE_EXTRA_CA_CERTS`. According to the Node.js documentation, the `NODE_USE_SYSTEM_CA` variable was added in Node.js 22.19.0 and 24.6.0, and older versions silently ignore it. The `--use-system-ca` option is older: it was added in 22.15.0 and 23.8.0 (on Linux from 23.9.0). On Windows and MacOS it reads the native certificate stores, and on Linux it uses the standard OpenSSL certificate locations (`SSL_CERT_FILE` / `SSL_CERT_DIR` if set), so the Netskope certificate must be present in the OS store. Tools that run on Node.js and inherit the environment (such as npm, Yarn, Amplify CLI and Heroku CLI) may benefit from it. Tools that bundle their own Node.js, or that set their own CA list in code, may not honour it. `NODE_EXTRA_CA_CERTS` pointing to the certificate bundle remains the method that works on all Node.js versions.

**Configure script:** it sets `NODE_USE_SYSTEM_CA=1` automatically, only on Node.js 22.19+ and 24.6+, the versions that support it. On other versions it relies on `NODE_EXTRA_CA_CERTS` alone.

Reference: [https://nodejs.org/api/cli.html#node\_extra\_ca\_certsfile](https://nodejs.org/api/cli.html#node_extra_ca_certsfile)  , [https://nodejs.cn/api/cli/use\_system\_ca.html](https://nodejs.cn/api/cli/use_system_ca.html) , <https://nodejs.cn/en/learn/http/enterprise-network-configuration> (mirrors of the <http://nodejs.org>  documentation)

### NPM

[npm](https://www.npmjs.com/) is a package manager for the NodeJS JavaScript programming language maintained by npm, Inc. npm is the default package manager for the JavaScript runtime environment Node.js and is included as a recommended feature in the Node.js installer.

- **Windows**:

```none
npm config set cafile C:\Netskope\netskope-cert-bundle.pem
```

- **Mac**:

```none
npm config set cafile /opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```none
npm config set cafile /opt/netskope/netskope-cert-bundle.pem
```

Reference: <https://docs.npmjs.com/cli/v10/using-npm/config#cafile>

### Yarn

Yarn is a package manager that doubles down as project manager. Whether you work on simple projects or industry monorepos, whether you're an open source developer or an enterprise user, Yarn has your back.

The setting depends on the Yarn version.

**Yarn 2 and later (Berry)** - uses `httpsCaFilePath`, stored in `.yarnrc.yml`. The `--home` option saves it for all of your projects; without it, the setting applies only to the current project. It also needs `NODE_EXTRA_CA_CERTS` to be set (see [NodeJS](#nodejs)).

**Windows**:

```none
yarn config set --home httpsCaFilePath "C:\Netskope\netskope-cert-bundle.pem"
```

**Mac**:

```bash
yarn config set --home httpsCaFilePath /opt/netskope/netskope-cert-bundle.pem
```

**Linux**:

```bash
bash -c "yarn config set --home httpsCaFilePath /opt/netskope/netskope-cert-bundle.pem"
```

**Yarn Classic (1.x)** - uses `cafile`.

**Windows**:

```none
yarn config set cafile "C:\Netskope\netskope-cert-bundle.pem"
```

**Mac**:

```bash
yarn config set cafile /opt/netskope/netskope-cert-bundle.pem
```

**Linux**:

```bash
bash -c "yarn config set cafile /opt/netskope/netskope-cert-bundle.pem"
```

Reference: <https://yarnpkg.com/configuration/yarnrc#httpsCaFilePath>

### PNPM

[PNPM](https://pnpm.io/) is a Fast, disk space efficient package manager

PNPM uses the [**NodeJS**](#nodejs) and [**NPM**](#npm) libraries. Same instructions apply.

### Volta

[Volta](https://volta.sh/) is a Hassle-Free JavaScript Tool Manager

Caveat: Volta as of version 1.1.1 is documented to use the OS certificate store to validate SSL certificates, but an open Volta issue reports that it does not use all certificates in the system store. If it fails, set `NODE_EXTRA_CA_CERTS` to the certificate bundle (see [NodeJS](#nodejs), same instructions apply). Recent Node.js versions can also read the OS store with `NODE_USE_SYSTEM_CA=1` (see [NodeJS](#nodejs) for the versions).

Reference: <https://github.com/volta-cli/volta/issues/1427#issuecomment-1402927374> , <https://github.com/volta-cli/volta/issues/1629>

### Ruby

[Ruby](https://www.ruby-lang.org/en/) is an interpreted, high-level, general-purpose programming language which supports multiple programming paradigms. It was designed with an emphasis on programming productivity and simplicity. In Ruby, everything is an object, including primitive data types.

Ruby relies on [**OpenSSL**](#openssl), same instructions apply.

Reference: [https://bundler.io/guides/rubygems\_tls\_ssl\_troubleshooting\_guide.html](https://bundler.io/guides/rubygems_tls_ssl_troubleshooting_guide.html) 

### Golang

[Go](https://go.dev/) is a statically typed, compiled high-level programming language designed at Google by Robert Griesemer, Rob Pike, and Ken Thompson. It is syntactically similar to C, but also has memory safety, garbage collection, structural typing, and CSP-style concurrency.

- **Linux**: Go does not use OpenSSL, but it reads the same `SSL_CERT_FILE` variable. The [**OpenSSL**](#openssl) instructions apply.
- **Windows / Mac**: programs built with Go 1.26 or earlier read only the operating system certificate store and ignore `SSL_CERT_FILE`. Install the Netskope Root and Intermediate certificates there (the Netskope client does this on managed machines). Programs built with Go 1.27 or later also read `SSL_CERT_FILE`, and then use that file instead of the operating system store, so it must point to the full bundle.

Reference: <https://pkg.go.dev/crypto/x509#NewCertPool>

### Cargo

Cargo is the [Rust](https://www.rust-lang.org/) [*package manager*](https://doc.rust-lang.org/cargo/appendix/glossary.html#package-manager). Cargo downloads your Rust [package](https://doc.rust-lang.org/cargo/appendix/glossary.html#package)’s dependencies, compiles your packages, makes distributable packages, and uploads them to [crates.io](https://crates.io/), the Rust community’s [*package registry*](https://doc.rust-lang.org/cargo/appendix/glossary.html#package-registry).

**Cargo** relies on [**libcurl**](#curl) and [**libgit**](#git), both need to be set. For libcurl, Cargo has its own variable, `CARGO_HTTP_CAINFO`. For libgit, follow the [**Git**](#git) instructions.

- **Windows**: also turn off Cargo's certificate revocation check. It fails on inspection certificates that carry no revocation address, even when they are trusted:

```none
setx CARGO_HTTP_CAINFO C:\Netskope\netskope-cert-bundle.pem
setx CARGO_HTTP_CHECK_REVOKE false
```

- **Mac**:

```bash
export CARGO_HTTP_CAINFO=/opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```bash
export CARGO_HTTP_CAINFO=/opt/netskope/netskope-cert-bundle.pem
```

Reference: <https://github.com/rust-lang/cargo>

### SwiftPM

The [Swift Package Manager (SwiftPM)](https://www.swift.org/documentation/package-manager/) is a tool for managing the distribution of [Swift](https://www.swift.org/about/) code. It’s integrated with the Swift build system to automate the process of downloading, compiling, and linking dependencies.

Versions earlier than 12.5, by default don’t use git provided by the operating system.

When using Xcode \< 12.5

- **Mac**:

```none
xcodebuild -resolvePackageDependencies -scmProvider system
```

When using Xcode \> 12.5

Xcode versions later than 12.5 are already set to use [**git**](#git) provided by the OS, same instructions apply in that case.

Reference: <https://forums.swift.org/t/xcode-not-follows-system-proxy-settings-to-resolve-swiftpm-dependencies/34137/5> , [/7](https://forums.swift.org/t/xcode-not-follows-system-proxy-settings-to-resolve-swiftpm-dependencies/34137/7) , [/8](https://forums.swift.org/t/xcode-not-follows-system-proxy-settings-to-resolve-swiftpm-dependencies/34137/8)

### Composer

[Composer](https://getcomposer.org/) is an application-level dependency manager for the PHP programming language that provides a standard format for managing dependencies of PHP software and required libraries. It was developed by Nils Adermann and Jordi Boggiano, who continue to manage the project.

- **Windows**:

```none
composer config --global cafile "C:\Netskope\netskope-cert-bundle.pem"
```

- **Mac**:

```none
bash -c "composer config --global cafile /opt/netskope/netskope-cert-bundle.pem"
```

- **Linux**:

```none
bash -c "composer config --global cafile /opt/netskope/netskope-cert-bundle.pem"
```

**NOTE:** The `capath` option needs a directory of hashed certificates, so it does not suit a single bundle file. Alternatively, set `openssl.cafile` in php.ini to the path of the certificate bundle.

Reference: <https://getcomposer.org/doc/06-config.md#cafile>

### NuGet

[NuGet](https://www.nuget.org/) is the package manager for .NET. The NuGet client tools provide the ability to produce and consume packages. The NuGet Gallery is the central package repository used by all package authors and consumers.

- **Windows**:

```none
Netskope certificate needs to be installed in either LocalMachine\Root or CurrentUser\Root
```

**NOTE**: For Windows there is no need for manual configuration as installing the Netskope Client deploys the certificate to the correct location.

- **Linux**:

  According to Microsoft's documentation, .NET on Linux finds trusted root certificates through OpenSSL, including the `SSL_CERT_FILE` and `SSL_CERT_DIR` variables. Either install the certificates into the operating system trust store (see [Linux](#linux)) or follow the [**OpenSSL**](#openssl) instructions. If a build still fails, run `dotnet build-server shutdown`: a build process that was already running keeps the old certificates.

- **Mac**:

  .NET uses the trust settings of the macOS keychain. Install the Netskope Root and Intermediate certificates there (the Netskope client does this on managed machines).

Reference: <https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography>

### JAVA Jar

Java is a high-level, class-based, object-oriented programming language that is designed to have as few implementation dependencies as possible.

- **Windows**:

```none
%JAVA_HOME%\bin\keytool -import -alias netskope-root -keystore "%JAVA_HOME%\lib\security\cacerts" -file "C:\Netskope\nsroot.pem" -trustcacerts
%JAVA_HOME%\bin\keytool -import -alias netskope-intermediate -keystore "%JAVA_HOME%\lib\security\cacerts" -file "C:\Netskope\nsintermediate.pem" -trustcacerts
```

- **Mac**:

```bash
$JAVA_HOME/bin/keytool -import -alias netskope-root -keystore $JAVA_HOME/lib/security/cacerts -file /opt/netskope/nsroot.pem -trustcacerts
$JAVA_HOME/bin/keytool -import -alias netskope-intermediate -keystore $JAVA_HOME/lib/security/cacerts -file /opt/netskope/nsintermediate.pem -trustcacerts
```

- **Linux**:

```bash
$JAVA_HOME/bin/keytool -import -alias netskope-root -keystore $JAVA_HOME/lib/security/cacerts -file /opt/netskope/nsroot.pem -trustcacerts
$JAVA_HOME/bin/keytool -import -alias netskope-intermediate -keystore $JAVA_HOME/lib/security/cacerts -file /opt/netskope/nsintermediate.pem -trustcacerts
```

**NOTE:** `keytool` imports one certificate per command, so it cannot import the full bundle. Import the Netskope Root (`nsroot.pem`) and Intermediate (`nsintermediate.pem`) certificates as two separate files, each with its own alias. These are the files downloaded in the Certificate Bundle section.

Reference: [https://docs.oracle.com/javase/tutorial/security/toolfilex/rstep1.html](https://docs.oracle.com/javase/tutorial/security/toolfilex/rstep1.html)

Additionally, if [The SunMSCAPI Provider](https://docs.oracle.com/javase/10/security/oracle-providers.htm#JSSEC-GUID-4F1737D6-1569-4340-B140-678C70E63CD5) is included with your JRE distribution, JAVA can be configured to trust the Operating System certificate store, this can be accomplished by either passing **-Djavax.net.ssl.trustStoreType=** to the JAVA command line argument, where the following values are supported:

- **Windows:**

```none
-Djavax.net.ssl.trustStoreType=WINDOWS-ROOT
```

- **Mac:**

```none
-Djavax.net.ssl.trustStoreType=KeychainStore
```

- **Linux:** there is no such value. `jks` is only a file format and still uses the JDK's own `cacerts` file, so import the certificates with `keytool` as above. On Debian and Ubuntu, a JDK installed with `apt` already links its `cacerts` to the OS store, so the [Linux](#linux) instructions cover it.

This can be further used as an environment variable. `java` reads `JAVA_TOOL_OPTIONS`; it ignores `JAVA_OPTS`, which only some applications' start scripts use:

- **Windows:**

```none
setx JAVA_TOOL_OPTIONS "-Djavax.net.ssl.trustStoreType=WINDOWS-ROOT"
```

- **Mac:**

```none
export JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStoreType=KeychainStore
```

Reference: <https://docs.oracle.com/javase/10/security/oracle-providers.htm#JSSEC-GUID-4F1737D6-1569-4340-B140-678C70E63CD5> , <https://chancharles.medium.com/java-consultant-tip-ssl-certificates-and-man-in-the-middle-ssl-proxy-3867b81ee5f0>

### Maven mvn

[Apache Maven](https://maven.apache.org/) is a software project management and comprehension tool. Based on the concept of a project object model (POM), Maven can manage a project's build, reporting and documentation from a central piece of information.    
Apache Maven uses the Java trust store, so either import the certificate into the [**JAVA keystore**](#java-jar), or alternatively, point Maven to the Operating System certificate store:

- **Windows**    
Option 1:    
Create or edit the file **%USERPROFILE%\mavenrc_pre.cmd** (Maven 3) or **%USERPROFILE%\mavenrc.cmd** (Maven 4), and add the following setting. Windows does not read `.mavenrc`:

```none
set "MAVEN_OPTS=-Djavax.net.ssl.trustStoreType=WINDOWS-ROOT"
```

Option 2:    
Set an environment variable:

```none
setx MAVEN_OPTS "-Djavax.net.ssl.trustStoreType=WINDOWS-ROOT"
```

- **Mac**    
Option 1:    
Locate the **.mavenrc** file, and add to it with the following setting:

```none
MAVEN_OPTS="-Djavax.net.ssl.trustStoreType=KeychainStore"
```

Option 2:    
Set an environment variable:

```bash
export MAVEN_OPTS="-Djavax.net.ssl.trustStoreType=KeychainStore"
```

**NOTE:** Use `trustStoreType` (certificates to trust), not `keyStoreType` (client certificates). `WINDOWS-ROOT` only reads the current user's certificate store. JDK 19 and later also support `WINDOWS-ROOT-LOCALMACHINE`.

Reference: <https://maven.apache.org/guides/mini/guide-repository-ssl.html>

### Gradle

[Gradle](https://gradle.org/) is a build automation tool for multi-language software development. It controls the development process in the tasks of compilation and packaging to testing, deployment, and publishing. Supported languages include Java, C/C++, and JavaScript.

- **Windows / Linux / MacOS**:

  Gradle runs on a JDK. It uses the JDK from `JAVA_HOME` (or the `java` found on `PATH`) unless another JDK is configured in the Gradle properties. Import the Netskope Root and Intermediate certificates into the `cacerts` keystore of that JDK, as described in [**JAVA Jar**](#java-jar).    
When Gradle is started from Android Studio it uses the JDK selected in the IDE (by default the bundled one), so the [**Android Studio**](#android-studio) instructions apply as well.

Reference: <https://discuss.gradle.org/t/cert-issues-with-android-studio-gradle/48723> , <https://medium.com/@ma.labbao/how-to-get-rid-of-the-pesky-gradle-certificate-error-21ce133c4aee>

### Fastlane

[*fastlane*](https://fastlane.tools/) is the easiest way to automate beta deployments and releases for your iOS and Android apps.    
It handles all tedious tasks, like generating screenshots, dealing with code signing, and releasing your application.

Fastlane relies on [**OpenSSL**](#openssl) - same instructions apply.

Reference: <https://docs.fastlane.tools/faqs/#im-getting-an-ssl-error>

## Cloud and platform tools

Cloud provider CLIs, SDKs, drivers and container tooling.

| Name | MacOS | Windows | Linux | MacOS Verified? | Linux Verified? | Windows Verified? | Dependencies |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [AWSCli](#aws-cli) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |  |
| [Boto v3](#boto-v3) | ✅ | ✅ | ✅ |  |  |  | [**awscli**](#aws-cli) |
| [gcloud CLI](#google-cloud-cli-gcloud) | ✅ | ✅ | ✅ |  | ✅ | 🧪 |  |
| [Azure azcli](#azure-cli-azcli) | ✅ | ✅ | ✅ | 🧪 | 🧪 | ✅ | [**REQUESTS**](#python-requests) |
| [AzureStorageExplorer](#azurestorageexplorer) | ✅ | ✅ | ✅ |  | ⚙️ | ⚙️ |  |
| [oci-cli](#oracle-cloud-cli-oci) | ✅ | ✅ | ✅ | ✅ | 🧪 | 🧪 | [**REQUESTS**](#python-requests) |
| [heroku-cli](#heroku-cli) | ✅ | ✅ | ✅ | ✅ | 🧪 | 🧪 | [**NodeJS**](#nodejs) |
| [Salesforce SFDX CLI](#salesforce-sfdx-cli) | ✅ | ✅ | ✅ |  |  |  | [**NodeJS**](#nodejs) |
| [Amplify CLI](#amplify-cli) | ✅ | ✅ | ✅ |  |  |  | [**NodeJS**](#nodejs) |
| [Shopify CLI](#shopify-cli) | ✅ | ✅ | ✅ |  |  |  | [**NodeJS**](#nodejs), [**NPM**](#npm) |
| [Snowflake ODBC](#snowflake-odbc-driver) | ✅ | ✅ | ✅ |  | 🧪 | 🧪 |  |
| [OpenAI API](#openai-api) | ✅ | ✅ | ✅ | 🧪 | ✅ | ✅ | [**NodeJS**](#nodejs), [**OpenSSL**](#openssl) variable (Python) |
| [Kubernetes](#kubernetes) | ❌ | ❌ | ❌ |  |  |  |  |
| [Docker](#docker) | ✅ | ✅ | ✅ |  | ✅ |  |  |

### AWS CLI

[The AWS Command Line Interface](https://aws.amazon.com/cli/) (AWS CLI) is a unified tool to manage your AWS services. With just one tool to download and configure, you can control multiple AWS services from the command line and automate them through scripts.

- **Windows**:

```none
setx AWS_CA_BUNDLE C:\Netskope\netskope-cert-bundle.pem
```

- **Mac**:

```none
export AWS_CA_BUNDLE=/opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```none
export AWS_CA_BUNDLE="/opt/netskope/netskope-cert-bundle.pem"
```

Reference: <https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-envvars.html>

### Boto v3

[Boto3](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html) is the Amazon Web Services (AWS) Software Development Kit (SDK) for Python, which allows Python developers to write software that makes use of services like Amazon S3 and Amazon EC2. You can find the latest, most up to date, documentation at our doc site, including a list of services that are supported.

Boto v3 reads the same `AWS_CA_BUNDLE` variable as [**awscli**](#aws-cli). Same instructions apply.

Reference: <https://boto3.amazonaws.com/v1/documentation/api/latest/guide/configuration.html>

### Google Cloud CLI gcloud

[The Google Cloud CLI](https://cloud.google.com/sdk/gcloud) is a set of tools to create and manage Google Cloud resources. You can use these tools to perform many common platform tasks from the command line or through scripts and other automation.

- **Windows**:

```none
gcloud config set core/custom_ca_certs_file C:\Netskope\netskope-cert-bundle.pem
```

- **Mac**:

```none
gcloud config set core/custom_ca_certs_file /opt/netskope/netskope-cert-bundle.pem
```

- **Linux**:

```none
gcloud config set core/custom_ca_certs_file /opt/netskope/netskope-cert-bundle.pem
```

**NOTE:** When Google domains are bypassed from SSL inspection, `core/custom_ca_certs_file` must point to the full certificate bundle (including the public CAs), not only the Netskope root certificate.

Reference: <https://cloud.google.com/sdk/gcloud/reference/config/set>

### Azure CLI azcli

[The Azure command-line interface](https://github.com/Azure/azure-cli) (Azure CLI) is a set of commands used to create and manage Azure resources. The Azure CLI is available across Azure services and is designed to get you working quickly with Azure, with an emphasis on automation.

The azcli app uses the [**Python REQUESTS**](#python-requests) library. Same instructions apply.

**NOTE:** `REQUESTS_CA_BUNDLE` is Microsoft's documented method, but some MSAL-based sign-ins have open issues honouring it for proxy certificates. See also the Python 3.13 note in the [Python (REQUESTS)](#python-requests) section.

Reference: [https://learn.microsoft.com/en-us/cli/azure/use-cli-effectively#work-behind-a-proxy](https://learn.microsoft.com/en-us/cli/azure/use-cli-effectively?tabs=bash%2Cbash2#work-behind-a-proxy)

### AzureStorageExplorer

Easily manage the contents of your storage account with [Azure Storage Explorer](https://azure.microsoft.com/en-us/products/storage/storage-explorer). Upload, download, and manage blobs, files, queues, tables, and Cosmos DB entities. Gain easy access to manage your virtual machine disks. Work with either Azure Resource Manager or classic storage accounts, plus manage and configure cross-origin resource sharing.

- **Windows**:

```none
Open the AzureStorageExplorer App
Click on Edit | SSL Certificates | Import Certificates
Browse to "C:\Netskope\"
Select netskope-cert-bundle.pem
```

- **MacOS**:

```none
Open the AzureStorageExplorer App
Click on Edit | SSL Certificates | Import Certificates
Browse to "/opt/netskope/" (Finder hides /opt: press Cmd+Shift+G and type the path)
Select netskope-cert-bundle.pem
```

or:

```none
cp /opt/netskope/netskope-cert-bundle.pem "$HOME/Library/Application Support/StorageExplorer/certs"
Restart Azure Storage Explorer
```

- **Linux**:

```none
Open the AzureStorageExplorer App
Click on Edit | SSL Certificates | Import Certificates
Browse to "/opt/netskope/"
Select netskope-cert-bundle.pem
```

**NOTE:** When the certificate chain contains several certificates, import all of them (both root and intermediate; the bundle contains both). When you copy a file into the `certs` folder yourself, it must begin with the line `-----BEGIN CERTIFICATE-----`; files with text before it are ignored. Restart Storage Explorer afterwards. Known issue: imported certificates can be silently ignored when the proxy source is set to System proxy.

Reference: [https://learn.microsoft.com/en-us/troubleshoot/azure/azure-storage/storage-explorer-troubleshooting#ssl-certificate-issues](https://learn.microsoft.com/en-us/troubleshoot/azure/azure-storage/storage-explorer-troubleshooting?toc=%2Fazure%2Fstorage%2Fqueues%2Ftoc.json&tabs=Windows#ssl-certificate-issues)

### Oracle Cloud CLI oci

[oci-cli](https://github.com/oracle/oci-cli) is the command Line Interface for Oracle Cloud Infrastructure.

The oci-cli app uses the [**Python REQUESTS**](#python-requests) library. Same instructions apply.

Reference: <https://docs.public.oneportal.content.oci.oraclecloud.com/en-us/iaas/Content/API/SDKDocs/clitroubleshooting.htm>

### Heroku CLI

The [Heroku Command Line Interface (CLI)](https://devcenter.heroku.com/articles/heroku-cli) is an essential part of using Heroku. With it, you can create and manage Heroku apps directly from the terminal.

Heroku Cli relies on the [**NodeJS**](#nodejs) library. Same instructions apply.

Reference: <https://devcenter.heroku.com/articles/using-the-cli#using-an-http-proxy>

### Salesforce SFDX CLI

The Salesforce CLI is a powerful command line interface that simplifies development and build automation when working with your Salesforce org. Use it to:

Aggregate all the tools you need to develop with and perform commands against your Salesforce org.    
Synchronize source to and from scratch orgs.    
Create and manage orgs.    
Import and export data.    
Create and execute tests.    
Create and install packages.

The SFDX CLI uses [**NodeJS**](#nodejs) libraries. Same instructions apply.

Reference: [https://developer.salesforce.com/docs/atlas.en-us.sfdx\_setup.meta/sfdx\_setup/sfdx\_setup\_install\_cli\_firewall.htm](https://developer.salesforce.com/docs/atlas.en-us.sfdx_setup.meta/sfdx_setup/sfdx_setup_install_cli_firewall.htm) 

### Amplify CLI

The AWS Amplify CLI is a toolchain for simplifying serverless web and mobile development.

The Amplify CLI tool relies on [**NodeJS**](#nodejs) libraries. Same instructions apply.

Reference: <https://github.com/aws-amplify/amplify-cli/issues/2739#issuecomment-751908597> , <https://github.com/aws-amplify/amplify-cli/issues/6791#issuecomment-794320255>

### Shopify CLI

[Shopify CLI](https://shopify.dev/docs/api/shopify-cli) is a command-line interface tool that helps you generate and work with Shopify apps, themes and custom storefronts. You can also use it to automate many common development tasks.

The Shopify CLI uses the [**NodeJS**](#nodejs) and [**NPM**](#npm) libraries. Same instructions apply.

### Snowflake ODBC Driver

Snowflake provides a driver for connecting to Snowflake using ODBC-based client applications.

- **Windows**:

```none
reg add "HKLM\SOFTWARE\Snowflake\Driver" /v CABundleFile /t REG_SZ /d "C:\Netskope\netskope-cert-bundle.pem" /f
```

  This is for driver 3.x, in a command prompt opened as administrator. Copying the bundle into the driver's `etc` folder is not enough by itself: `CABundleFile` sets which file the driver uses.

**NOTE:** The configuration depends on the driver version. Linux and MacOS, driver 3.x: set `CABundleFile` to the path of `netskope-cert-bundle.pem` in `simba.snowflake.ini`. The newer 4.x driver uses a different configuration file (`sf.odbc.ini`) and does not use `CABundleFile` on Linux. There it reads the OS certificate store (see [Linux](#linux)) and the `SSL_CERT_FILE` variable (see [OpenSSL](#openssl)). For 4.x on Windows and MacOS, check the Snowflake documentation.

Reference: <https://docs.snowflake.com/en/developer-guide/odbc/odbc-parameters>

### OpenAI API

[OpenAI API](https://openai.com/blog/openai-api) Toolkit is used to integrate to OpenAI offerings (ChatGPT etc).    
OpenAI provides their API via python and nodejs libraries.    
OpenAI API NodeJS is covered by the above [**NodeJS**](#nodejs) instructions.    
OpenAI API Python does not use the Requests library and ignores `REQUESTS_CA_BUNDLE`. It reads the `SSL_CERT_FILE` variable, so the [**OpenSSL**](#openssl) instructions apply.

Reference: <https://platform.openai.com/docs/api-reference/introduction>

### Kubernetes

[Kubernetes](https://kubernetes.io/) is an open-source container orchestration system for automating software deployment, scaling, and management. Originally designed by Google, the project is now maintained by the Cloud Native Computing Foundation. The name Kubernetes originates from Ancient Greek, meaning 'helmsman' or 'pilot'.

“kubectl” is one of the main tools used for interacting with kubernetes clusters.    
Due to the way kubernetes works, there is no (at least none that I’m aware of) “best” method to use the netskope certificate bundle - this is mostly because kubernetes configuration files contain the cluster certificate, and expect it when connecting.    
Thus, there are 2 workarounds available:

- Disable “kubectl” certificate verification:

```none
Add --insecure-skip-tls-verify to the "kubectl" command
```

- Create a Netskope Certificate Pinned App and an Exception in Steering Configuration

### Docker

Docker is a set of platform as a service products that use OS-level virtualization to deliver software in packages called containers. The service has both free and premium tiers. The software that hosts the containers is called Docker Engine. It was first released in 2013 and is developed by Docker, Inc.

Per Docker's documentation, the host trusts a custom CA through the operating system trust store. Install the Netskope Root and Intermediate certificates there, then start Docker Desktop and confirm that `docker pull` works.

- **Windows (Docker Desktop)**: open `mmc.exe`, add the **Certificates** snap-in for the Computer account (Local computer), expand **Trusted Root Certification Authorities**, right-click **Certificates**, choose **All Tasks → Import** and import the certificates. Alternatively use the browser setting **Manage certificates → Trusted Root Certification Authorities → Import**.
- **MacOS (Docker Desktop)**: open **Keychain Access**, select **System** and the **Certificates** tab, drag the certificate in, double-click it, expand **Trust** and set **Always Trust**.
- **Linux**: Docker's page does not give host steps and refers to the documentation of your distribution. See [Linux](#linux) for the OS store. Restart the Docker daemon afterwards (for example with `sudo systemctl restart docker`), because `docker pull` keeps failing until then. A restart can stop running containers.

**Images (build time)** - the example from Docker's documentation, for an Ubuntu base image (the certificate file needs the `.crt` extension):

```dockerfile
RUN apt-get update && apt-get install -y ca-certificates
COPY your_certificate.crt /usr/local/share/ca-certificates/
RUN update-ca-certificates
```

**Running containers (temporary)** - the changes are lost when the container is destroyed or recreated:

```bash
docker cp myca.crt <containerid>:/tmp
docker exec -it <containerid> sh
apt-get update && apt-get install -y ca-certificates
cp /tmp/myca.crt /usr/local/share/ca-certificates/root_cert.crt
update-ca-certificates
```

Docker notes that some SDKs and runtimes need further steps beyond the OS trust store. Tools inside a container follow the same rules as on the host, so they need the settings described in the sections above (for example `NODE_EXTRA_CA_CERTS` or `REQUESTS_CA_BUNDLE`) pointing at a certificate file that exists inside the container.

Reference: <https://docs.docker.com/engine/network/ca-certs/>

## IDEs and editors

Development environments and the assistants that run inside them.

| Name | MacOS | Windows | Linux | MacOS Verified? | Linux Verified? | Windows Verified? | Dependencies |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [Visual Studio Code](#visual-studio-code) | ✅ | ✅ | ✅ |  |  | ✅ | [**git**](#git) |
| [JetBrains Suite](#jetbrains-application-suites) | ✅ | ✅ | ✅ |  | ⚙️ |  |  |
| [Android Studio](#android-studio) | ✅ | ✅ | ✅ |  |  | ⚙️ |  |
| [Cursor](#cursor) | ✅ | ✅ | ✅ | ✅ |  |  | [**NodeJS**](#nodejs) |
| [GitHub Copilot](#github-copilot) | ✅ | ✅ | ✅ |  |  |  |  |
| [Arduino IDE](#arduino-ide) |  | ✅ |  |  |  | 🧪 |  |

### Visual Studio Code

[Visual Studio Code](https://code.visualstudio.com/), also commonly referred to as VS Code, is a source-code editor developed by Microsoft for Windows, Linux and macOS. Features include support for debugging, syntax highlighting, intelligent code completion, snippets, code refactoring, and embedded Git.    
VSCode employs embedded Git and embedded Chromium.

- **Windows / Linux / MacOS**:

  The embedded [**git**](#git) relies on the same instructions listed above.    
The embedded chromium trusts the OS certificate store and is covered by installing the Netskope client.

Reference: <https://code.visualstudio.com/docs/setup/network> , [https://code.visualstudio.com/docs/setup/network#\_ssl-certificates](https://code.visualstudio.com/docs/setup/network#_ssl-certificates)

### JetBrains Application Suites

[JetBrains](https://www.jetbrains.com/) s.r.o. is a Czech software development private limited company which makes tools for software developers and project managers. The company has its headquarters in Prague, and has offices in China, Europe, and the United States.

JetBrains suite of applications include:    
[**Aqua**](https://www.jetbrains.com/aqua/), [**CLion**](https://www.jetbrains.com/clion/), [**DataGrip**](https://www.jetbrains.com/datagrip/), [**DataSpell**](https://www.jetbrains.com/dataspell/), [**GoLand**](https://www.jetbrains.com/go/), [**IntelliJ IDEA**](https://www.jetbrains.com/idea/), [**PhpStorm**](https://www.jetbrains.com/phpstorm/), [**PyCharm**](https://www.jetbrains.com/pycharm/), [**RubyMine**](https://www.jetbrains.com/ruby/), [**WebStorm**](https://www.jetbrains.com/webstorm/)

They share the same instructions:

- **Windows**:

```none
Open the App
Goto File | Settings | Tools | Server Certificates
Click + to add a new certificate and browse to "C:\Netskope\"
Import nsroot.pem and nsintermediate.pem
```

- **Mac**:

```none
Open the App
Click on PyCharm | Settings | Tools | Server Certificates
Click + to add a new certificate and browse to "/opt/netskope/" (Finder hides /opt: press Cmd+Shift+G and type the path)
Import nsroot.pem and nsintermediate.pem
```

- **Linux**:

```none
Open the App
Goto File | Settings | Tools | Server Certificates
Click + to add a new certificate and browse to "/opt/netskope/"
Import nsroot.pem and nsintermediate.pem
```

**NOTE:** The Server Certificates page only affects connections made by the IDE itself. To also cover Gradle and Maven, add the certificates to the JDK trust store as well (see [JAVA Jar](#java-jar)). On Windows, the IDE's Git integration has its own option: Settings → Advanced Settings → Use Windows certificate store.

Reference: [GoLand](https://www.jetbrains.com/help/go/settings-tools-server-certificates.html) , [PyCharm](https://www.jetbrains.com/help/pycharm/settings-tools-server-certificates.html) , [IntelliJ IDEA](https://www.jetbrains.com/help/idea/settings-tools-server-certificates.html) , [CLion](https://www.jetbrains.com/help/clion/settings-tools-server-certificates.html) , [DataGrip](https://www.jetbrains.com/help/datagrip/settings-tools-server-certificates.html) , [DataSpell](https://www.jetbrains.com/help/dataspell/settings-tools-server-certificates.html) , [PhpStorm](https://www.jetbrains.com/help/phpstorm/settings-tools-server-certificates.html) , [RubyMine](https://www.jetbrains.com/help/ruby/settings-tools-server-certificates.html) , [WebStorm](https://www.jetbrains.com/help/webstorm/settings-tools-server-certificates.html)

### Android Studio

[Android Studio](https://developer.android.com/studio) is the official integrated development environment for Google's Android operating system, built on JetBrains' IntelliJ IDEA software and designed specifically for Android development. It is available for download on Windows, macOS and Linux based operating systems.

Per JetBrains' documentation, IntelliJ-based IDEs trust the operating system certificate store (Windows, macOS and Linux), so the IDE itself is normally covered by installing the Netskope certificates in the OS store (Settings → Tools → Server Certificates only changes the IDE's own list). Gradle builds started from the IDE use the Java runtime bundled with Android Studio, which has its own list of trusted certificates. The commands below add the Netskope certificates for those builds.

- **Windows**:

```none
Open CMD as Administrator
cd "C:\Program Files\Android\Android Studio\jbr\bin"
keytool -import -trustcacerts -file C:\Netskope\nsroot.pem -alias custom-Root-CA -keystore ..\lib\security\cacerts
keytool -import -trustcacerts -file C:\Netskope\nsintermediate.pem -alias custom-Intermediate-CA -keystore ..\lib\security\cacerts
```

- **Mac**:

  Do not import into the Java runtime inside the application: that breaks the application's code signature. Make a copy of its `cacerts` file, import the certificates into the copy, and point Gradle at it:

```bash
mkdir -p ~/.gradle
cp /Applications/Android\ Studio.app/Contents/jbr/Contents/Home/lib/security/cacerts ~/.gradle/netskope-truststore.jks
chmod u+w ~/.gradle/netskope-truststore.jks
keytool -import -trustcacerts -file /opt/netskope/nsroot.pem -alias custom-Root-CA -keystore ~/.gradle/netskope-truststore.jks
keytool -import -trustcacerts -file /opt/netskope/nsintermediate.pem -alias custom-Intermediate-CA -keystore ~/.gradle/netskope-truststore.jks
```

  Then add these lines to `~/.gradle/gradle.properties`, with your own user name. They apply to all of your Gradle builds:

```none
systemProp.javax.net.ssl.trustStore=/Users/<username>/.gradle/netskope-truststore.jks
systemProp.javax.net.ssl.trustStorePassword=changeit
```

- **Linux**:

  Use the same method as on Mac. The keystore to copy is `jbr/lib/security/cacerts` in the folder where you unpacked Android Studio, and the certificates are in `/opt/netskope/`:

```bash
mkdir -p ~/.gradle
cp <android-studio-folder>/jbr/lib/security/cacerts ~/.gradle/netskope-truststore.jks
chmod u+w ~/.gradle/netskope-truststore.jks
keytool -import -trustcacerts -file /opt/netskope/nsroot.pem -alias custom-Root-CA -keystore ~/.gradle/netskope-truststore.jks
keytool -import -trustcacerts -file /opt/netskope/nsintermediate.pem -alias custom-Intermediate-CA -keystore ~/.gradle/netskope-truststore.jks
```

  In `~/.gradle/gradle.properties`, the path is then `/home/<username>/.gradle/netskope-truststore.jks`.

NOTE: `keytool` imports one certificate per command, so import the Netskope Root (`nsroot.pem`) and Intermediate (`nsintermediate.pem`) certificates as two separate files, each with its own alias. These are the files downloaded in the Certificate Bundle section. The commands ask for the keystore password. The default password of a JDK `cacerts` keystore is "changeit"; check it on your machine, because a managed installation may use another one.

NOTE: Current Android Studio versions bundle the runtime in the `jbr` folder. Older versions used `jre` (Windows: `...\Android Studio\jre\bin`, keystore `..\lib\security\cacerts`). The Windows `jbr` path above was not tested; check that the folder exists on your installation. On Windows, an Android Studio update can replace the runtime, so the import may have to be repeated.

Reference: [https://docs.oracle.com/javase/8/docs/technotes/tools/unix/keytool.html#keytool\_option\_importcert](https://docs.oracle.com/javase/8/docs/technotes/tools/unix/keytool.html#keytool_option_importcert)  , <https://www.jetbrains.com/help/idea/ssl-certificates.html> , <https://sanaebadi97.medium.com/solve-the-certificate-error-in-android-studio-5773551e97f3>

### Cursor

The [**Cursor IDE**](https://www.cursor.com/) is a proprietary AI-powered integrated development environment for Windows, macOS and Linux designed to enhance developer productivity.

Cursor Agent support requires the Cursor IDE v0.50.x and modifying the following settings (Windows, MacOS, Linux):

- Navigate to Settings → General → Open Editor Settings:
    - `Cursor › General: Disable Http2`
    - `Http: Fetch Additional Support (Applies to all profiles)`

Cursor's documentation also recommends setting `NODE_EXTRA_CA_CERTS` when a proxy performs SSL inspection (see [NodeJS](#nodejs)). If streaming still fails, set HTTP Compatibility Mode to HTTP/1.1 (Settings → Network → HTTP Compatibility Mode, or `cursor.general.disableHttp2` in settings.json).

**NOTE:** These settings may not be enough. The vendor recommends excluding Cursor's domains from SSL inspection, because streaming responses can stall otherwise, and says that it uses certificate pinning for critical services. To exclude them, create an SSL Do Not Decrypt policy for the domains in its [network configuration page](https://docs.grok.com/build/agents-window/enterprise/network-configuration.md), such as `*.cursor.sh`, `*.cursor.com` and `marketplace.cursorapi.com`.

Reference: <https://docs.cursor.com/troubleshooting/common-issues> , <https://forum.cursor.com/t/add-authorized-certificates-to-cursor/21765/4>

### GitHub Copilot

[GitHub Copilot](https://github.com/features/copilot) is a code completion tool developed by GitHub and OpenAI that assists users of Visual Studio Code, Visual Studio, Neovim, and JetBrains integrated development environments by autocompleting code.

According to GitHub's documentation, the Copilot extensions read custom certificates from the operating system trust store: `win-ca` on Windows, `mac-ca` on MacOS, and on Linux the files `/etc/ssl/certs/ca-certificates.crt` and `/etc/ssl/certs/ca-bundle.crt`. Installing the Netskope Root and Intermediate certificates in the OS trust store (the Netskope client does this on managed machines) is therefore the documented way to make Copilot trust SSL inspection.

GitHub's page does not mention `NODE_EXTRA_CA_CERTS` for Copilot, so it is not listed here as a fix. The page also states no subscription-plan restriction for this behaviour, but please confirm it for your plan.

If Copilot still fails, these workarounds exist:

- Create an SSL Do Not Decrypt policy for the following domain: `api.githubcopilot.com` (GitHub's page suggests asking IT to exclude Copilot traffic from interception).
- Configure GitHub Copilot to ignore certificate errors (GitHub does not recommend this). In Visual Studio Code, deselect **Proxy Strict SSL** in the proxy settings. In a JetBrains IDE, select **Accept non-trusted certificates automatically**.

Reference: <https://docs.github.com/en/copilot/how-tos/troubleshoot-copilot/troubleshoot-network-errors> , <https://docs.github.com/en/copilot/how-tos/configure-personal-settings/configure-network-settings>

### Arduino IDE

Arduino is an Italian open-source hardware and software company, project, and user community that designs and manufactures single-board microcontrollers and microcontroller kits for building digital devices.    
The [**Arduino Software (IDE)**](https://www.arduino.cc/en/software) *allows you to write programs and upload them to your board*.

- `Windows`    
Edit "C:\\Program Files (x86)\\Arduino\\arduino.l4j.ini", and add the following lines:

```none
-Djavax.net.ssl.trustStore=NUL
-Djavax.net.ssl.trustStoreType=Windows-ROOT
```

**NOTE:** These steps apply to Arduino IDE 1.x only. For Arduino IDE 2.x there is currently no documented way to add a root certificate (open request on the Arduino IDE project).

Reference: <https://github.com/arduino/Arduino/issues/8474#issuecomment-494798961>
