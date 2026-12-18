# VPSGuard

VPSGuard runs **on the Linux server you want to check**. Start with a read-only audit. You can also check installed packages against vendor security advisories or, on Ubuntu, Debian and Oracle Linux, approve changes to SSH, the firewall and automatic updates.

## Quick start

### 1. Copy VPSGuard to your server

On your Mac or workstation, open a terminal in this project folder. Replace `user@your-vps` with your SSH login and server address. Use a new folder so you don't overwrite an existing installation.

```sh
ssh user@your-vps 'mkdir -m 700 ~/vpsguard' &&
scp vpsguard.py audit.py profiles.py scanner.py oval_report.py user@your-vps:~/vpsguard/
```

### 2. Run a read-only audit

Log in to the server:

```sh
ssh user@your-vps
```

Run the remaining commands **on the server**. You'll need Python 3.10 or newer. The audit needs no extra Python packages.

```sh
cd ~/vpsguard
python3 --version
python3 vpsguard.py audit
```

The JSON report covers SSH, listening ports, firewall rules, updates, privileged accounts, Docker and post-quantum encryption. Review warnings first. `unknown` means VPSGuard couldn't verify a check. If permissions limited the results, rerun with `sudo python3 vpsguard.py audit`. Keep the report private.

### 3. Optional: scan installed packages

Check [distribution support](#supported-audit-and-scan-targets) and [install OpenSCAP](#vulnerability-scanning) first. Then choose a **new** report directory for each scan:

```sh
sudo python3 vpsguard.py scan --output /var/lib/vpsguard-scan-001
sudo less /var/lib/vpsguard-scan-001/summary.json
```

The scan downloads vendor definitions and writes reports without installing fixes. Exit code `2` means findings were detected; `1` means the scan was incomplete or failed.

## Optional: harden Ubuntu, Debian or Oracle Linux

Check the [hardening requirements](#supported-hardening-configuration) first. Keep a backup and provider-console access in case you lose SSH access.

Preview the changes without applying them. Replace the example ports with every externally bound TCP/UDP service you intend to keep, including the **actual SSH port**. Use `--allow udp:PORT` for UDP.

```sh
sudo python3 vpsguard.py plan --allow tcp:22 --allow tcp:443
```

Review the entire plan. Only if you approve it, repeat the same port list and replace `DIGEST` with the plan's exact SHA-256 digest:

```sh
sudo python3 vpsguard.py apply --allow tcp:22 --allow tcp:443 --approve DIGEST
```

The first `apply` prepares a transaction without changing configuration. **Hardening removes every SSH key exchange except ML-KEM-768 with X25519, and every cipher except AES-256-GCM.** Test a new, independent connection from your workstation as a non-root sudo user with a public key:

```sh
ssh -o KexAlgorithms=mlkem768x25519-sha256 -o Ciphers=aes256-gcm@openssh.com -o ControlMaster=no -o ControlPath=none user@host
```

If this fails, stop. The login journal proves public-key access, not which key exchange the client used. Check every client you rely on, including automation. Run the printed `verify-access` command in the new connection, then repeat the identical `apply` command within ten minutes.

After reloading SSH, VPSGuard asks the running daemon what it offers on each listen address and rolls back unless the answer is ML-KEM-768 alone. Use another new key-authenticated SSH connection and run the printed `confirm` command before the rollback deadline (five minutes by default); it repeats that check, so a confirmed login is one that negotiated ML-KEM-768. Until confirmation, a persistent systemd timer is scheduled to restore the saved configuration. Failure to restore is an error, not a guarantee of recovery: keep console access.

```sh
sudo python3 vpsguard.py status
sudo python3 vpsguard.py rollback TRANSACTION_ID
```

Do not edit server configuration while a transaction is pending. Backups and the recovery runner live under root-owned `/var/lib/vpsguard`.

Before applying, VPSGuard checks the backups and recovery runner. Once the timer is armed, it rechecks the approved files, APT inputs, live firewall, listeners and SSH proof age. If they changed or the proof expired, start over with a new plan. If the deadline expires during apply, VPSGuard attempts recovery instead of reporting success. Failed recovery keeps its retry service.

Both IPv4 and IPv6 UFW user input rules, or the ports firewalld's default zone opens, must match the approved services. Confirmation also checks for changes to the live rules since apply. These checks do not make concurrent administrator changes safe. Finish existing transactions with their archived recovery runner before upgrading; older plans without runtime firewall baselines or a recorded platform are refused by the updated CLI.

## Supported audit and scan targets

Profiles use the exact `/etc/os-release` ID and release, not `ID_LIKE`. Every target below supports read-only audit collection; missing tools, permissions or evidence remain `unknown`.

| Distribution | Releases | Official OVAL scan stream |
| --- | --- | --- |
| Ubuntu LTS | 20.04, 22.04, 24.04, 26.04 | CVE vulnerability definitions |
| Debian | 11, 12, 13 | Vulnerability and patch definitions; Debian 11 needs a separately provisioned trusted OpenSCAP |
| RHEL | 8, 9 | Security-advisory patch definitions, base stream only |
| AlmaLinux | 8, 9, 10 | Security-advisory patch definitions |
| Oracle Linux | 8, 9, 10 | Security-advisory patch definitions |
| Rocky Linux | 8, 9 | Security-advisory patch streams configured, but currently stale and rejected |
| SLES | 12.5; 15.4, 15.5, 15.6, 15.7; 16.0, 16.1 | Vulnerability definitions |
| openSUSE Leap | 16.0, 16.1 | Vulnerability definitions |
| openSUSE Tumbleweed | Dated eight-digit `VERSION_ID` (`YYYYMMDD`, beginning with `20`) | Rolling vulnerability stream |
| RHEL | 10 | **Audit only:** publisher does not provide OVAL; CSAF/VEX is not implemented |
| Rocky Linux | 10 | **Audit only:** no verified official OVAL stream |
| Amazon Linux | 2, 2023 | **Audit only:** no verified official OVAL stream; ALAS advisories/RSS are not OVAL |
| Fedora | 43, 44, 45 | **Audit only:** no verified official OVAL stream; Bodhi metadata is not OVAL |

A configured stream is not a guarantee of vendor support entitlement, current coverage or successful evaluation. Feed generator timestamps older than seven days are refused on every scan, including Rocky 8/9; an unavailable or stale feed produces an incomplete scan, never a clean result. RHEL base feeds do not cover extended-support or layered-product streams. VPSGuard never substitutes RHEL OVAL for another distribution.

Publisher indexes are recorded in `profiles.py` and report provenance: [Canonical](https://security-metadata.canonical.com/oval/), [Debian](https://www.debian.org/security/oval/), [Red Hat](https://security.access.redhat.com/data/oval/v2/), [AlmaLinux](https://security.almalinux.org/oval/), [Oracle](https://linux.oracle.com/security/oval/), [Rocky](https://dl.rockylinux.org/pub/oval/) and [SUSE/openSUSE](https://ftp.suse.com/pub/projects/security/oval/).

Audit checks SSH configuration, listeners, firewall observations, cached update metadata, privileged accounts and local Docker publishing. `ok` means that scoped collection succeeded without a known warning, not that the host is secure. It does not refresh repositories or install packages. Ubuntu `-security` candidate suites are only a partial security hint; Debian candidates are not classified using that heuristic. DNF/DNF5/YUM security advisories and Zypper security patches are cache-only observations. Missing/stale metadata, held or excluded packages, unsupported output and absent advisory coverage remain limitations; zero updates is not proof the host is patched. Container observations describe their local namespace, not the host's firewall or kernel.

The `quantum` check warns unless the SSH configuration requires `mlkem768x25519-sha256` alone (`ssh_mlkem768_only`). Offering it alongside classical algorithms or sntrup761 still allows clients to skip ML-KEM-768. The audit also sends one unfinished SSH handshake to the configured port and reads what the running daemon offers (`ssh_running`), so a daemon that was never reloaded cannot pass on its files alone; sshd logs that connection. The check separately reports post-quantum SSH host keys (`ssh-mldsa44-ed25519`, OpenSSH 10.6+).

For TLS, the audit sends one unfinished handshake to local TCP listeners on ports 443, 465, 636, 853, 993, 995 and 8443, and warns if a service chooses a different parameter set or classical exchange. If the service chooses ML-KEM-768, a second handshake offers everything else instead. Unless the service answers that one with a TLS alert, it still accepts a fallback (`fallback_key_exchange`) and the audit warns; most public HTTPS services will, because older clients need it. Services may log both handshakes. VPSGuard does not change TLS services or assess certificates, user SSH keys, VPNs, QUIC, STARTTLS, CDNs or application encryption.

The `ssh` check warns when the configuration offers any cipher other than AES-256-GCM, or any MAC other than SHA-2 encrypt-then-MAC. That is the set hardening leaves in place: ML-KEM-768 is [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), AES-256 is the symmetric strength CNSA 2.0 asks for, and nothing on the CIS Ubuntu 24.04 Benchmark lists of weak SSH key exchanges, ciphers or MACs remains. CNSA 2.0 itself requires ML-KEM-1024, which OpenSSH does not offer.

Empty listener output, incomplete SSH authentication settings and ambiguous account records produce `unknown`. Review any partial evidence even when a check could not finish.

## Supported hardening configuration

Applying changes deliberately refuses configurations it cannot safely handle:

| Distribution | Releases | Firewall | Automatic security updates | SSH unit |
| --- | --- | --- | --- | --- |
| Ubuntu | 24.04, 26.04 | UFW | unattended-upgrades from `noble-security` / `resolute-security` | `ssh.service` |
| Debian | 12, 13 | UFW | unattended-upgrades from `bookworm-security` / `trixie-security` (label `Debian-Security`) | `ssh.service` |
| Oracle Linux | 9, 10 | firewalld | dnf-automatic with `upgrade_type = security` | `sshd.service` |

- Running systemd and installed OpenSSH server and nftables tools. Ubuntu and Debian also need UFW, unattended-upgrades and the nftables-backed iptables tools; Oracle Linux needs firewalld and dnf-automatic. Hardening runs on the system `python3` (Oracle Linux 9's 3.9 included), because the rollback timer uses `/usr/bin/python3`.
- SSH must already offer `mlkem768x25519-sha256` ([OpenSSH 9.9+](https://www.openssh.org/pq.html) or a compatible backport), with GSSAPI key exchange disabled. The running daemon is asked too, so configuration edits that were never reloaded are refused. A supported release alone does not guarantee support: Ubuntu 24.04, Debian 12 and Oracle Linux 9 ship older OpenSSH, and an Oracle Linux crypto policy can leave ML-KEM out. If the algorithm is unavailable, `plan` and `apply` stop before making changes.
- The SSH unit and the update timers (`apt-daily.timer` and `apt-daily-upgrade.timer`, or `dnf-automatic.timer`) must already be active and enabled. SSH socket activation is not supported; a default Ubuntu installation may need manual migration with console access before hardening. On Oracle Linux, `firewalld.service` must also be active and enabled.
- Complex SSH Match/custom Include configurations, active Docker/containerd, custom firewall tables/chains, and incompatible existing firewall rules need manual review. Oracle Linux's own `Include` of its crypto-policy file is allowed; VPSGuard's `00-vpsguard.conf` takes precedence over it.
- UFW must have IPv6 enabled and initialized IPv4/IPv6 rule files. Existing rules are not reset; standard UFW before/after exceptions remain.
- firewalld's default zone must already reject or drop unlisted traffic, match its permanent configuration, and be the only active zone. Rich rules, forwarding, masquerading, port ranges and custom policies need manual review. Every port the zone already opens, including services such as `cockpit` (`tcp:9090`) and `dhcpv6-client` (`udp:546`), must be in `--allow` or removed first. Only the stock `allow-host-ipv6` policy may stay active.
- SSH access proof requires matching journal records for the fresh connection and successful non-root sudo access. Missing evidence blocks changes.

No packages are installed automatically. Automatic updates take security fixes from the distribution only and never reboot; third-party repositories are not covered. On Oracle Linux, VPSGuard rewrites `/etc/dnf/automatic.conf` with its other settings kept but its comments dropped; rollback restores the original file.

## Vulnerability scanning

VPSGuard uses **OpenSCAP** to evaluate the selected distribution's official OVAL feed against local packages. It does not implement its own package-version matching. Vendor definitions account for distribution fixes within the feed's coverage.

Use **Python 3.10 or later** for the CLI: scanning calls `platform.freedesktop_os_release()`, introduced in 3.10. Older distribution defaults, notably Ubuntu 20.04 and RHEL-family 8/9, may need a newer trusted Python installation. Do not replace the operating system's Python or mix distribution repositories. Install `ca-certificates` and the native scanner package explicitly:

| Target | Package supplying `oscap` | Native installation command |
| --- | --- | --- |
| Ubuntu 20.04 / 22.04 | `libopenscap8` | `sudo apt-get install --no-install-recommends ca-certificates libopenscap8` |
| Ubuntu 24.04 / 26.04; Debian 12 / 13 | `openscap-scanner` | `sudo apt-get install --no-install-recommends ca-certificates openscap-scanner` |
| Debian 11 | No official scanner package in its release repository | Provision a compatible, trusted OpenSCAP separately; no cross-release repository mixing |
| RHEL 8/9; AlmaLinux and Oracle Linux 8/9/10; Rocky Linux 8/9 | `openscap-scanner` | `sudo dnf install ca-certificates openscap-scanner` |
| Listed SLES and openSUSE releases | `openscap-utils` | `sudo zypper install --no-recommends ca-certificates openscap-utils` |

Refresh native repository metadata as needed before manual installation (for example, `sudo apt-get update`). Installing OpenSCAP does not enable scans on audit-only targets or bypass stale-feed rejection. VPSGuard itself installs no packages.

After installation, run the [quick-start scan](#3-optional-scan-installed-packages) as root for authenticated local probe access. `summary.json` contains definition-level findings, vendor severity and CVE references where supplied, evaluation counts, limitations and feed provenance. Raw OVAL results and an HTML report provide supporting evidence.

Read each finding's `class`: `vulnerability` identifies a matching vendor vulnerability definition; `patch` identifies an applicable vendor security advisory, not a complete inventory of CVEs. Security-advisory patch feeds are not interchangeable with CVE vulnerability feeds or a general all-updates inventory. A finding may reference multiple CVEs or none, and definition counts are not unique CVE counts. Coverage is limited to vendor-covered packages, releases, repositories and support entitlements.

The feed is fetched over verified HTTPS; recorded SHA-256 hashes identify downloaded bytes but are not detached publisher signatures. XML inputs have a 2 GiB ceiling and are parsed incrementally by VPSGuard; OpenSCAP itself can still require substantial memory. Resource exhaustion, stale feeds, missing evidence and unsupported evaluations must be treated as incomplete, not as a clean bill of health.

Inventory-only definitions cannot establish a complete scan. If the HTML report is missing or invalid, the scan is incomplete even when `summary.json` contains findings recovered from valid XML results.

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Complete evaluation with no matching finding-class definitions |
| `2` | Complete evaluation with vulnerability or security-advisory patch findings |
| `1` | Failed or incomplete evaluation; never interpret as clean |

**Coverage is not equivalent to Tenable Nessus.** This is an authenticated local vendor-package assessment, not a network, web-application, container-image, third-party dependency or exploit scanner. A complete evaluation only describes the supplied feed's coverage, not proof that the server is secure. Reports can contain sensitive host/package information; keep them private.

The manual **Verify native distro scans** GitHub Actions workflow is configured to run regression tests, then real native-package scans in disposable Debian 13, Ubuntu 24.04, AlmaLinux 9 and openSUSE Leap 16.0 containers. Fedora 43 and Amazon Linux 2023 containers exercise audit-only behavior. The scan checks require actual DPKG/RPM package-probe evidence, not merely a successful process exit. This is not host/kernel/firewall validation, does not exercise destructive hardening, and is not evidence that every listed release works. No passing workflow or test result is asserted here.

Live validation on 2026-11-16 completed the Ubuntu 24.04 scan and Fedora 43/Amazon Linux 2023 audits, but did **not** establish complete scanning on the other tested distributions. Debian's published feed declared a future generator timestamp and was rejected; its timestamp is not silently reinterpreted. AlmaLinux's feed server returned HTTP 403 to the CI runner. The openSUSE feed omitted criteria for 2,198 active definitions and required release package version `16.0`, while the official container installed `16.0+leap`. These failures are not clean vulnerability results; VPSGuard does not rewrite publisher definitions or bypass feed access restrictions. The workflow retains its complete-evaluation assertions so such failures stay visible.

## Safety boundaries

- Keep provider-console access and an independent backup before changing a server.
- Host hardening does not fix vulnerable applications, stolen cloud credentials, or provider-network exposure.
- Review every listening service before choosing a firewall allowlist. Docker-published ports can bypass ordinary host INPUT filtering.
- Security-update results depend on local package metadata. An old cache is not proof that a host is up to date.
- Configuration rollback is not a full system snapshot and cannot undo packages already upgraded by the operating system.
- Never upload audit reports without reviewing them: they can contain host addresses, account names, and service information.

## Development

No third-party Python dependencies. The CLI requires Python 3.10+ for audit and scan; hardening also runs on Python 3.9 for Oracle Linux 9, and the container integration checks require Python 3.12+. Older-release Python/OpenSCAP combinations still need native validation; the support matrix describes configured profiles, not a tested-version certification.

```sh
python3 -m unittest discover -v
python3 vpsguard.py --help
```

Real SSH, firewall, systemd rollback, and automatic-update integration must be validated on a disposable VM of each supported distribution before production deployment. Local unit tests alone do not establish lockout safety.
