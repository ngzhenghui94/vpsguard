"""Read-only Linux observations; successful collection is not a security pass."""

import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import time

from profiles import select_profile
from vpsguard import SSH_CIPHERS, SSH_MACS, ssh_kex_offer


_TIMEOUT = 15
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
_SSH_AUTH = {
    "permitrootlogin": {"yes", "no", "prohibit-password", "without-password", "forced-commands-only"},
    "passwordauthentication": {"yes", "no"},
    "kbdinteractiveauthentication": {"yes", "no"},
    "pubkeyauthentication": {"yes", "no"},
    "permitemptypasswords": {"yes", "no"},
}
_SSH_KEYS = _SSH_AUTH.keys() | {
    "port", "listenaddress", "authenticationmethods",
    "usepam", "allowusers", "allowgroups", "denyusers",
    "denygroups", "maxauthtries", "x11forwarding", "allowtcpforwarding",
    "kexalgorithms", "gssapikeyexchange", "hostkeyalgorithms", "hostkey", "ciphers", "macs",
}
_TLS_PORTS = {443, 465, 636, 853, 993, 995, 8443}
# IANA TLS supported groups, offered in preference order.
_TLS_GROUPS = {4588: "X25519MLKEM768", 4587: "SecP256r1MLKEM768", 513: "MLKEM768",
               4589: "SecP384r1MLKEM1024", 514: "MLKEM1024", 29: "x25519", 23: "secp256r1", 24: "secp384r1",
               30: "x448", 25: "secp521r1", 256: "ffdhe2048", 257: "ffdhe3072"}
_TLS_FALLBACK = {group: name for group, name in _TLS_GROUPS.items() if not name.endswith("MLKEM768")}


class _Refused(ValueError):
    """A TLS alert: the server accepts nothing that was offered."""


def _run(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=_TIMEOUT,
                                env=_ENV, check=False, errors="replace")
    except FileNotFoundError:
        return None, "Command is not installed."
    except subprocess.TimeoutExpired:
        return None, "Command timed out."
    except OSError:
        return None, "Command could not be executed."
    if result.returncode:
        # Never echo diagnostics: command errors can contain configuration secrets.
        return None, f"Command failed (exit {result.returncode}); permissions may be required."
    return result.stdout, None


def _check(status, data=None, note=None):
    result = {"status": status, "data": data if data is not None else {}}
    if note:
        result["note"] = note
    return result


def _os_release():
    values = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            key, separator, value = line.partition("=")
            if separator and key in {"ID", "VERSION_ID", "PRETTY_NAME"}:
                values[key] = value.strip().strip("\"'")
    except (OSError, UnicodeError):
        pass
    return values


def _unsigned(value, maximum):
    if not value.isascii() or not value.isdecimal():
        return None
    try:
        number = int(value)
    except ValueError:
        return None
    return number if number <= maximum else None


def _ssh():
    text, error = _run(["sshd", "-T"])
    if error:
        return _check("unknown", note=error)
    settings = {}
    malformed = False
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        key = key.lower()  # Newer OpenSSH prints mixed-case names.
        if key not in _SSH_KEYS:
            continue
        value = value.strip()
        if (not value or (key == "port" and not _unsigned(value, 65535))
                or (key in _SSH_AUTH and value not in _SSH_AUTH[key])):
            malformed = True
            continue
        settings.setdefault(key, []).append(value)
    complete = "port" in settings and all(len(settings.get(key, ())) == 1 for key in _SSH_AUTH)
    status = "ok" if complete and not malformed else "unknown"
    note = "Incomplete or invalid SSH settings. " if status == "unknown" else ""
    return _check(status, {"settings": settings, "scope": "global defaults"},
                  note + "sshd -T reads configuration on disk, not the running daemon. Match blocks "
                  "can change settings for individual connections; access is not verified.")


def _listeners():
    text, error = _run(["ss", "-H", "-lntu"])
    if error:
        return _check("unknown", note=error)
    listeners = []
    malformed = False
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6 or (fields[0], fields[1]) not in {("tcp", "LISTEN"), ("udp", "UNCONN")}:
            malformed = True
            continue
        address, separator, value = fields[4].rpartition(":")
        port = _unsigned(value, 65535)
        if not separator or not port:
            malformed = True
            continue
        # ss can print the interface either inside or after IPv6 brackets.
        if address.startswith("[") and address.endswith("]"):
            address = address[1:-1]
        host, marker, interface = address.partition("%")
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if marker and (not interface or "%" in interface):
            malformed = True
            continue
        if host != "*":
            try:
                ipaddress.ip_address(host)
            except ValueError:
                malformed = True
                continue
        listeners.append({"protocol": fields[0], "address": host + marker + interface, "port": port})
    complete = bool(listeners) and not malformed
    note = "" if complete else "Empty or unrecognized listener output. "
    return _check("ok" if complete else "unknown", {"listeners": listeners},
                  note + "Local network namespace only; listeners do not prove Internet reachability.")


def _firewall():
    backends = {}
    incomplete = False
    warning = False
    for command in ("ufw", "firewall-cmd", "nft"):
        if not shutil.which(command, path=_ENV["PATH"]):
            continue
        backend = {"ufw": "ufw", "firewall-cmd": "firewalld", "nft": "nftables"}[command]
        args = {"ufw": ["ufw", "status", "verbose"],
                "firewall-cmd": ["firewall-cmd", "--state"],
                "nft": ["nft", "--json", "list", "ruleset"]}[command]
        text, error = _run(args)
        if error:
            backends[backend] = _check("unknown", note=error)
            incomplete = True
            continue
        if command == "ufw":
            lines = [line.split("#", 1)[0].rstrip() for line in text.splitlines()]
            active = "Status: active" in lines
            inactive = "Status: inactive" in lines
            if active == inactive:
                backends[backend] = _check("unknown", note="Unrecognized or conflicting UFW status.")
                incomplete = True
                continue
            backends[backend] = _check("ok" if active else "warning",
                                       {"active": active, "rules": lines})
            warning |= inactive
        elif command == "firewall-cmd":
            if text.strip() != "running":
                backends[backend] = _check("unknown", note="firewalld is not confirmed running.")
                incomplete = True
                continue
            zones, error = _run(["firewall-cmd", "--get-active-zones"])
            rules, rules_error = _run(["firewall-cmd", "--list-all-zones"])
            backends[backend] = _check(
                "unknown" if error or rules_error or not rules.strip() else "ok",
                {"active": True, "active_zones": zones.splitlines() if zones is not None else [],
                 "zones": rules.splitlines() if rules is not None else []},
                error or rules_error)
            incomplete |= backends[backend]["status"] == "unknown"
        else:
            try:
                entries = json.loads(text)["nftables"]
                if not isinstance(entries, list) or any(not isinstance(entry, dict) for entry in entries):
                    raise ValueError("Invalid ruleset")
                chains = []
                rule_count = 0
                for entry in entries:
                    if "chain" in entry:
                        chain = entry["chain"]
                        if not isinstance(chain, dict):
                            raise ValueError("Invalid chain")
                        chains.append({key: chain[key] for key in
                                       ("family", "table", "name", "type", "hook", "prio", "policy")
                                       if key in chain})
                    if "rule" in entry:
                        if not isinstance(entry["rule"], dict):
                            raise ValueError("Invalid rule")
                        rule_count += 1
                backends[backend] = _check("ok" if chains else "warning",
                                           {"chains": chains, "rule_count": rule_count})
                warning |= not chains
            except (ValueError, KeyError, TypeError, RecursionError):
                backends[backend] = _check("unknown", note="Unrecognized nftables JSON ruleset.")
                incomplete = True
    return _check("warning" if warning and not incomplete else "unknown",
                  {"backends": backends},
                  "Installed UFW, firewalld and nftables views only; missing tools are not evidence "
                  "of an absent firewall. Collection does not establish effective filtering: "
                  "rule ordering, interfaces, legacy iptables, cloud firewalls and Docker forwarding "
                  "need review. Backend errors remain unknown; no firewall changes were made.")


def _cache_age():
    try:
        timestamps = [path.stat().st_mtime for path in Path("/var/lib/apt/lists").iterdir()
                      if path.name.endswith(("_InRelease", "_Release")) and path.is_file()]
    except OSError:
        return None
    if not timestamps or max(timestamps) > time.time():
        return None
    return round(time.time() - min(timestamps))


def _updates(profile):
    if profile["family"] != "debian":
        return _rpm_updates(profile["family"])
    age = _cache_age()
    ubuntu = profile["id"] == "ubuntu"
    data = {"backend": "apt", "scope": "cached APT upgrade candidates",
            "cache_age_seconds": age, "cache_age_basis": "oldest cached repository Release mtime",
            "security_updates": [] if ubuntu else None, "pending_candidates": [],
            "pending_candidate_count": None}
    text, error = _run(["apt", "list", "--upgradable", "-o", "APT::Color=0"])
    if error:
        return _check("unknown", data, error)
    malformed = False
    pending = 0
    for line in text.splitlines():
        if not line.strip() or line.startswith("Listing..."):
            continue
        fields = line.split()
        package, separator, suites = fields[0].partition("/")
        if not separator or len(fields) < 3:
            malformed = True
            continue
        pending += 1
        candidate = {"package": package, "version": fields[1], "architecture": fields[2]}
        data["pending_candidates"].append(candidate)
        if ubuntu and any(suite.endswith("-security") for suite in suites.split(",")):
            data["security_updates"].append(candidate)
    data["pending_candidate_count"] = pending
    data["cache_stale_or_unknown"] = age is None or age > 86400
    # Candidate suites are not a complete security classification (e.g. superseded fixes).
    status = "warning" if data["security_updates"] else "unknown"
    if malformed:
        status = "unknown"
    return _check(status, data,
                  "No repository refresh performed. Counts use cached candidates only; Ubuntu "
                  "-security suites are a partial hint, not used to classify Debian candidates. "
                  "Security provenance, superseded fixes and held packages may be missing; zero is not proof "
                  "that the host is patched. Cache age is a file timestamp, not refresh verification.")


def _rpm_updates(family):
    candidates = ("zypper",) if family == "suse" else ("dnf", "dnf5", "yum")
    backend = next((name for name in candidates if shutil.which(name, path=_ENV["PATH"])), None)
    data = {"backend": backend, "scope": "cached applicable security patches" if family == "suse"
            else "cached security update advisories", "security_updates": [],
            "cache_age_seconds": None, "cache_stale_or_unknown": True,
            "pending_candidate_count": None}
    note = ("No repository refresh or installation performed. Cached advisory metadata may be "
            "missing, stale or incomplete; repositories without security advisories, excluded "
            "packages and unsupported output are not covered. Zero is not proof that the host is patched.")
    if backend is None:
        return _check("unknown", data, f"No {'/'.join(candidates)} command is installed. " + note)
    if family == "suse":
        args = ["zypper", "--non-interactive", "--no-refresh", "list-patches", "--category", "security"]
    elif backend == "yum":
        args = ["yum", "--cacheonly", "--quiet", "--color=never", "updateinfo", "list", "updates", "security"]
    else:
        args = [backend, "--cacheonly", "--quiet", "--color=never", "updateinfo", "list", "--updates", "--security"]
    text, error = _run(args)
    if error:
        return _check("unknown", data, error + " " + note)
    malformed = False
    columns = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if family == "suse":
            if "|" not in line:
                continue
            fields = [field.strip() for field in line.split("|")]
            if {"Name", "Category", "Status"} <= set(fields):
                columns = {name: fields.index(name) for name in ("Name", "Category", "Status")}
                continue
            if columns is None or len(fields) <= max(columns.values()):
                malformed = True
                continue
            if fields[columns["Category"]] == "security":
                data["security_updates"].append({"advisory": fields[columns["Name"]],
                                                "status": fields[columns["Status"]]})
            else:
                malformed = True
        else:
            fields = line.split()
            if fields[0] in {"Name", "Advisory"}:
                continue
            if len(fields) == 3 and (fields[1].lower().endswith("/sec.") or fields[1].lower() == "security"):
                data["security_updates"].append({"advisory": fields[0], "package": fields[2]})
            elif len(fields) >= 5 and fields[1].lower() == "security":
                data["security_updates"].append({"advisory": fields[0], "package": fields[3]})
            else:
                malformed = True
    return _check("warning" if data["security_updates"] and not malformed else "unknown", data, note)


def _accounts(family="debian"):
    passwd, error = _run(["getent", "passwd"])
    if error:
        return _check("unknown", note=error)
    groups, error = _run(["getent", "group"])
    if error:
        groups = ""
    privileged_groups = {}
    group_names = {"sudo", "admin", "wheel"} if family in {"rhel", "suse"} else {"sudo", "admin"}
    malformed = not groups.strip()
    for line in groups.splitlines():
        fields = line.split(":")
        gid = _unsigned(fields[2], 4294967295) if len(fields) == 4 else None
        if gid is None or not fields[0].strip():
            malformed = True
            continue
        if fields[0] in group_names:
            # Split group records can list different members for the same name and GID.
            gids, members = privileged_groups.setdefault(fields[0], (set(), set()))
            gids.add(gid)
            malformed |= len(gids) > 1
            members.update(filter(None, fields[3].split(",")))
    accounts = []
    seen = set()
    for line in passwd.splitlines():
        fields = line.split(":")
        uid = _unsigned(fields[2], 4294967295) if len(fields) == 7 else None
        gid = _unsigned(fields[3], 4294967295) if len(fields) == 7 else None
        if uid is None or gid is None or not fields[0].strip():
            malformed = True
            continue
        name = fields[0]
        malformed |= name in seen
        seen.add(name)
        memberships = [group for group, (gids, members) in privileged_groups.items()
                       if gid in gids or name in members]
        if uid == 0 or memberships:
            accounts.append({"name": name, "uid": uid, "groups": memberships})
    unresolved = sorted({member for _, members in privileged_groups.values()
                         for member in members if member not in seen})
    complete = not malformed and not unresolved and any(account["uid"] == 0 for account in accounts)
    note = "" if complete else (error or "Incomplete or ambiguous account or group records.") + " "
    return _check("ok" if complete else "unknown",
                  {"accounts": accounts, "unresolved_group_members": unresolved,
                   "privileged_groups_checked": sorted(group_names)},
                  note + "UID 0 and " + "/".join(sorted(group_names)) + " groups only; group membership "
                  "does not prove sudo authorization. Custom sudoers, polkit, capabilities and "
                  "non-enumerable directory users can grant additional privileges.")


def _exposed_port(value):
    ports, _, protocol = value.strip().partition("/")
    first, dash, last = ports.partition("-")
    start = _unsigned(first, 65535)
    end = _unsigned(last, 65535) if dash else start
    return protocol in {"tcp", "udp", "sctp"} and start and end and start <= end


def _docker():
    text, error = _run(["docker", "--host", "unix:///var/run/docker.sock", "ps", "--format",
                        '{{json .Ports}}'])
    if error:
        return _check("unknown", note=error + " Docker absence or port safety is not established.")
    if not text.strip():
        return _check("unknown", note="Docker returned no container observations; "
                      "Docker absence or port safety is not established.")
    published = []
    malformed = False
    for line in text.splitlines():
        try:
            ports = json.loads(line)
        except (ValueError, RecursionError):
            malformed = True
            continue
        if not isinstance(ports, str):
            malformed = True
        elif "->" in ports:
            published.append(ports)
        elif ports and not all(_exposed_port(port) for port in ports.split(",")):
            malformed = True
    status = "unknown" if malformed else ("warning" if published else "ok")
    note = "Unrecognized Docker port output. " if malformed else ""
    return _check(status, {"published_ports": published},
                  note + "Published Docker ports can bypass UFW. Only the local rootful Docker socket "
                  "was queried; rootless daemons, host networking and other runtimes are not covered.")


def _client_hello(groups):
    def vector(data, size=2):
        return len(data).to_bytes(size, "big") + data

    def u16(*values):
        return b"".join(value.to_bytes(2, "big") for value in values)

    extensions = b"".join(u16(kind) + vector(body) for kind, body in (
        (10, vector(u16(*groups))),
        (11, vector(b"\0", 1)),
        (13, vector(u16(0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601,
                        0x0904, 0x0905, 0x0906))),
        (43, vector(u16(0x0304, 0x0303), 1)),
        # No key share: a TLS 1.3 server must name its chosen group before any key exchange.
        (51, vector(b"")),
    ))
    ciphers = u16(0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8)
    body = (u16(0x0303) + os.urandom(32) + vector(os.urandom(32), 1) + vector(ciphers)
            + vector(b"\0", 1) + vector(extensions))
    return b"\x16" + u16(0x0301) + vector(b"\x01" + vector(body, 3))


def _tls_key_exchange(address, port, groups=_TLS_GROUPS):
    """Name the key exchange a TLS server picks from the offered groups, post-quantum first."""
    deadline = time.monotonic() + 5
    reply, size = b"", 0
    with socket.create_connection((address, port), timeout=5) as connection:
        connection.sendall(_client_hello(groups))
        while len(reply) < 9 + size:
            connection.settimeout(max(deadline - time.monotonic(), 0.001))
            chunk = connection.recv(4096)
            reply += chunk
            if reply[:1] == b"\x15":
                raise _Refused("TLS alert")
            if not chunk or reply[0] != 0x16:
                raise ValueError("No TLS ServerHello")
            if len(reply) >= 9:
                size = int.from_bytes(reply[6:9], "big")
                if reply[5] != 2 or not 38 <= size <= 2048:
                    raise ValueError("Invalid ServerHello")
    hello = reply[9:9 + size]
    position = 40 + hello[34]
    extensions = {}
    while position < size:
        end = position + 4 + int.from_bytes(hello[position + 2:position + 4], "big")
        extensions[int.from_bytes(hello[position:position + 2], "big")] = hello[position + 4:end]
        position = end
    if 43 not in extensions:
        return "TLS 1.2 or older"
    group = _TLS_GROUPS.get(int.from_bytes(extensions.get(51, b"")[:2], "big"))
    if group is None:
        raise ValueError("Unrecognized TLS group")
    return group


def _quantum(ssh, listeners):
    settings = ssh["data"].get("settings", {})
    kex = settings.get("kexalgorithms", [])
    algorithms = kex[0].split(",") if len(kex) == 1 else []
    if "" in algorithms:
        algorithms = []
    post_quantum = ("mlkem", "sntrup761")
    safe = [name for name in algorithms if name.startswith(post_quantum)]
    gssapi = settings.get("gssapikeyexchange", ["no"]) != ["no"]
    complete = bool(algorithms) and listeners["status"] == "ok"
    host_keys = []
    for path in settings.get("hostkey", []):
        try:
            host_keys.append(Path(path + ".pub").read_text().split()[0])
        except FileNotFoundError:
            # sshd -T also lists default key paths that were never generated.
            complete &= not Path(path).exists()
        except (OSError, UnicodeError, IndexError):
            complete = False
    accepted = settings.get("hostkeyalgorithms", [""])[0].split(",")
    # The files say what sshd will offer after its next reload; the running daemon says what it offers now.
    offers = [algorithms]
    running, tls = [], []
    for listener in listeners["data"].get("listeners", []):
        ssh_port = str(listener["port"]) in settings.get("port", [])
        if listener["protocol"] != "tcp" or not (ssh_port or listener["port"] in _TLS_PORTS):
            continue
        address = {"*": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}.get(
            listener["address"], listener["address"])
        if ":" not in address:
            address = address.partition("%")[0]
        try:
            found = (ssh_kex_offer if ssh_port else _tls_key_exchange)(address, listener["port"])
        except (OSError, ValueError, IndexError):
            found = None
            complete = False
        entry = {"address": listener["address"], "port": listener["port"]}
        if ssh_port:
            offers.append(found)
            running.append(entry | {"key_exchange_offer": found})
        else:
            fallback, only = None, None if found is None else False
            if found and found.endswith("MLKEM768"):
                try:
                    # The same hello without ML-KEM-768: only an alert shows nothing else is accepted.
                    fallback = _tls_key_exchange(address, listener["port"], _TLS_FALLBACK)
                except _Refused:
                    only = True
                except (OSError, ValueError, IndexError):
                    only = None
                    complete = False
            tls.append(entry | {"key_exchange": found,
                                "post_quantum": None if found is None else "MLKEM" in found,
                                "fallback_key_exchange": fallback, "mlkem768_only": only})
    known = [offer for offer in offers if offer is not None]
    stray = gssapi or any(offer != ["mlkem768x25519-sha256"] for offer in known)
    return _check("ok" if complete and host_keys else "unknown", {
        "ssh_post_quantum_key_exchange": safe if algorithms else None,
        "ssh_classical_fallback": (gssapi or any(not name.startswith(post_quantum) for offer in known
                                                 for name in offer)) if algorithms else None,
        # An unanswered probe is missing evidence, never compliance.
        "ssh_mlkem768_only": (False if stray else None if None in offers else True) if algorithms else None,
        "ssh_running": running,
        "ssh_host_key_types": host_keys,
        "ssh_post_quantum_host_key": any(key.startswith("ssh-mldsa") and key in accepted
                                         for key in host_keys) if host_keys else None,
        "tls": tls,
    }, "Not proof that the host is quantum-proof. Post-quantum key exchange protects recorded traffic "
       "only when the client supports it too. TLS covers local TCP listeners on ports "
       + ", ".join(map(str, sorted(_TLS_PORTS))) + " without a server name; per-site settings, QUIC, "
       "STARTTLS and upstream proxies or CDNs may differ. TLS certificates, user SSH keys, VPNs, "
       "application encryption and package signatures are not assessed.")


def run_audit():
    """Return JSON-safe observations without changing configuration, packages, services or firewall rules.

    Local listeners on well-known TLS ports receive one unfinished TLS handshake.

    ``checks`` maps names to ``status`` (ok/warning/unknown), ``data`` and ``note``.
    ``ok`` means the scoped observation succeeded without a known warning, not that
    the host is secure. Incomplete observations stay ``unknown`` even with warnings.
    Unsupported hosts return empty checks and never invoke host commands.
    """
    release = _os_release()
    profile = select_profile(release)
    supported = platform.system() == "Linux" and profile["family"] in {"debian", "rhel", "suse"}
    report = {"supported": supported, "platform": release, "profile": profile, "checks": {}, "findings": []}
    if not supported:
        report["findings"].append({"check": "platform", "severity": "unknown",
                                   "message": "Unsupported host ID/version or non-Linux platform; no commands were run."})
        return report
    checks = report["checks"]
    for name, collect in (("ssh", _ssh), ("listeners", _listeners), ("firewall", _firewall),
                          ("security_updates", lambda: _updates(profile)),
                          ("privileged_accounts", lambda: _accounts(profile["family"])),
                          ("docker", _docker),
                          ("quantum", lambda: _quantum(checks["ssh"], checks["listeners"]))):
        try:
            checks[name] = collect()
        except (OSError, ValueError):
            checks[name] = _check("unknown", note="Observation could not be collected or parsed.")
        if checks[name]["status"] != "ok":
            report["findings"].append({"check": name, "severity": checks[name]["status"],
                                       "message": checks[name].get("note", "Review required.")})
    settings = checks["ssh"]["data"].get("settings", {})
    for key in ("passwordauthentication", "kbdinteractiveauthentication", "permitemptypasswords"):
        if "yes" in settings.get(key, []):
            report["findings"].append({"check": "ssh", "severity": "warning",
                                       "message": f"Global SSH {key} is enabled."})
    if any(value != "no" for value in settings.get("permitrootlogin", [])):
        report["findings"].append({"check": "ssh", "severity": "warning",
                                   "message": "Global SSH configuration permits some form of root login."})
    for key, hardened in (("ciphers", SSH_CIPHERS), ("macs", SSH_MACS)):
        extra = sorted({name for value in settings.get(key, []) for name in value.split(",")}
                       - set(hardened.split(",")))
        if extra:
            report["findings"].append({"check": "ssh", "severity": "warning",
                                       "message": f"SSH offers {key} outside the hardened set: "
                                                  f"{', '.join(extra)}."})
    for account in checks["privileged_accounts"]["data"].get("accounts", []):
        if account["uid"] == 0 and account["name"] != "root":
            report["findings"].append({"check": "privileged_accounts", "severity": "warning",
                                       "message": f"Additional UID 0 account: {account['name']}"})
    quantum = checks["quantum"]["data"]
    if quantum.get("ssh_mlkem768_only") is False:
        report["findings"].append({"check": "quantum", "severity": "warning",
                                   "message": "SSH does not require ML-KEM-768. Only mlkem768x25519-sha256 "
                                              "should be allowed, with no fallback."})
    if quantum.get("ssh_post_quantum_host_key") is False:
        report["findings"].append({"check": "quantum", "severity": "warning",
                                   "message": "SSH host keys are classical only. Less urgent than key exchange: "
                                              "forging them needs a quantum computer at connection time. "
                                              "OpenSSH 10.6 or later supports ssh-mldsa44-ed25519."})
    for service in quantum.get("tls", []):
        chosen = service["key_exchange"]
        if chosen is not None and not chosen.endswith("MLKEM768"):
            report["findings"].append({"check": "quantum", "severity": "warning",
                                       "message": f"TLS on {service['address']} port {service['port']} chose "
                                                  f"{chosen} instead of ML-KEM-768."})
        elif service["mlkem768_only"] is False:
            report["findings"].append({"check": "quantum", "severity": "warning",
                                       "message": f"TLS on {service['address']} port {service['port']} prefers "
                                                  "ML-KEM-768 but still accepts "
                                                  f"{service['fallback_key_exchange']}."})
    for finding in report["findings"]:
        if finding["severity"] == "warning" and checks[finding["check"]]["status"] == "ok":
            checks[finding["check"]]["status"] = "warning"
    return report
