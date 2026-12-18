#!/usr/bin/env python3
"""Conservative Ubuntu, Debian and Oracle Linux hardening with a persistent rollback transaction."""
import argparse
import configparser
import contextlib
import datetime
import fcntl
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import time

STATE = Path('/var/lib/vpsguard')
UNITS = Path('/etc/systemd/system')
SSH_MAIN = Path('/etc/ssh/sshd_config')
SSH_DIR = Path('/etc/ssh/sshd_config.d')
SSH_DROP = SSH_DIR / '00-vpsguard.conf'
APT_DROP = Path('/etc/apt/apt.conf.d/99zz-vpsguard')
UFW_DIR = Path('/etc/ufw')
UFW_DEFAULT = Path('/etc/default/ufw')
FIREWALLD = Path('/etc/firewalld')
DNF_CONF = Path('/etc/dnf/dnf.conf')
DNF_AUTOMATIC = Path('/etc/dnf/automatic.conf')
# Exact os-release ID and VERSION_ID (major version for Oracle Linux) -> security-only APT source.
# Debian's security suite name ("stable-security") moves at each release, so match its codename.
PLATFORMS = {
    ('ubuntu', '24.04'): ('Allowed-Origins', 'Ubuntu:noble-security'),
    ('ubuntu', '26.04'): ('Allowed-Origins', 'Ubuntu:resolute-security'),
    ('debian', '12'): ('Origins-Pattern', 'origin=Debian,codename=bookworm-security,label=Debian-Security'),
    ('debian', '13'): ('Origins-Pattern', 'origin=Debian,codename=trixie-security,label=Debian-Security'),
    ('ol', '9'): None,
    ('ol', '10'): None,
}
CRYPTO_INCLUDE = 'Include /etc/crypto-policies/back-ends/opensshserver.config'
SAFE_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
TERMINAL = {'confirmed', 'rolled_back'}
SSH_KEX = 'mlkem768x25519-sha256'
# A 256-bit AEAD cipher keeps the session at the key exchange's strength and is immune to Terrapin
# (CVE-2023-48795). With it the MAC is unused; the list only stops CIS-listed weak MACs coming back.
SSH_CIPHERS = 'aes256-gcm@openssh.com'
SSH_MACS = 'hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com'
SSH_TEXT = ('PermitRootLogin no\nPasswordAuthentication no\n'
            'KbdInteractiveAuthentication no\nPubkeyAuthentication yes\n'
            'AuthenticationMethods publickey\n'
            f'KexAlgorithms {SSH_KEX}\nCiphers {SSH_CIPHERS}\nMACs {SSH_MACS}\n')
APT_TEXT = '''APT::Periodic::Enable "1";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
#clear Unattended-Upgrade::Allowed-Origins;
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
'''
DNF_SETTINGS = {'upgrade_type': 'security', 'download_updates': 'yes', 'apply_updates': 'yes', 'reboot': 'never'}


class Refusal(Exception):
    """An unsafe or unsupported condition; never interpreted as success."""


def run(*args, ok=(0,), timeout=60):
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=timeout,
                                env={'PATH': SAFE_PATH, 'LC_ALL': 'C', 'HOME': '/root'})
    except subprocess.TimeoutExpired as exc:
        raise Refusal(f'{args[0]} timed out; command arguments and output [REDACTED].') from exc
    except OSError as exc:
        raise Refusal(f'Cannot execute {args[0]} (errno {exc.errno}); details [REDACTED].') from exc
    except UnicodeError as exc:
        raise Refusal(f'{args[0]} returned invalid text; output [REDACTED].') from exc
    if result.returncode not in ok:
        raise Refusal(f'{args[0]} failed ({result.returncode}); command arguments and output [REDACTED].')
    return result


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def require_root():
    if os.geteuid() != 0:
        raise Refusal('This command requires root. Audit can run without root.')


def require_platform():
    values = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            values[key] = value.strip('"')
    os_id, version = values.get('ID', ''), values.get('VERSION_ID', '')
    platform = (os_id, version.split('.')[0] if os_id == 'ol' else version)
    if platform not in PLATFORMS:
        raise Refusal('Only Ubuntu 24.04/26.04, Debian 12/13 and Oracle Linux 9/10 are supported; no changes made.')
    if not Path('/run/systemd/system').is_dir():
        raise Refusal('A running systemd system is required.')
    return platform


def is_dnf(platform):
    return platform[0] == 'ol'


def ssh_unit(platform):
    return 'sshd.service' if is_dnf(platform) else 'ssh.service'


def targets(platform):
    if is_dnf(platform):
        return (SSH_MAIN, SSH_DIR, FIREWALLD, DNF_AUTOMATIC)
    return (SSH_MAIN, SSH_DIR, UFW_DIR, UFW_DEFAULT, APT_DROP)


def update_inputs(platform):
    return (DNF_CONF, DNF_AUTOMATIC) if is_dnf(platform) else (APT_DROP.parent, Path('/etc/apt/apt.conf'))


def apt_text(platform):
    key, value = PLATFORMS[tuple(platform)]
    return APT_TEXT + f'Unattended-Upgrade::{key} {{ "{value}"; }};\n'


def dnf_automatic_text(text):
    """Set the security-only keys and keep the rest; comments go, the backup keeps the original."""
    config = configparser.ConfigParser(interpolation=None)
    try:
        config.read_string(text)
    except configparser.Error as exc:
        raise Refusal(f'{DNF_AUTOMATIC} cannot be parsed; fix it manually, then re-plan.') from exc
    if not config.has_section('commands'):
        config.add_section('commands')
    for key, value in DNF_SETTINGS.items():
        config.set('commands', key, value)
    output = io.StringIO()
    config.write(output)
    return output.getvalue()


def trusted(path, directory=False):
    """Reject links and writable/non-root-owned ancestors, including the leaf."""
    path = Path(path)
    for part in reversed((path, *path.parents)):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if part == path:
                return False
            raise Refusal(f'Missing parent directory: {part}')
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refusal(f'Unsafe ownership, permissions or symlink: {part}')
        if part != path or directory:
            if not stat.S_ISDIR(info.st_mode):
                raise Refusal(f'Not a directory: {part}')
        elif not stat.S_ISREG(info.st_mode):
            raise Refusal(f'Not a regular file: {part}')
    return True


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, content, mode=0o600):
    path = Path(path)
    trusted(path)
    temporary = path.with_name('.' + path.name + '.' + secrets.token_hex(8))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content.encode() if isinstance(content, str) else content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


@contextlib.contextmanager
def locked():
    require_root()
    if not trusted(STATE, directory=True):
        STATE.mkdir(mode=0o700)
        sync_dir(STATE.parent)
    if stat.S_IMODE(STATE.stat().st_mode) != 0o700:
        raise Refusal(f'{STATE} must have mode 0700.')
    lockfile = STATE / 'lock'
    trusted(lockfile)
    fd = os.open(lockfile, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise Refusal('Another vpsguard command is running; retry after it finishes.') from exc
    try:
        yield
    finally:
        os.close(fd)


def snapshot(paths):
    result = {}
    for root in paths:
        root = Path(root)
        exists = root.exists() or root.is_symlink()
        if not exists:
            trusted(root)
            result[str(root)] = {'kind': 'absent'}
            continue
        entries = [root]
        if root.is_dir() and not root.is_symlink():
            entries += sorted(root.rglob('*'))
        for path in entries:
            directory = path.is_dir() and not path.is_symlink()
            trusted(path, directory=directory)
            info = path.stat()
            record = {'kind': 'directory' if directory else 'file',
                      'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid}
            if not directory:
                record['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            result[str(path)] = record
    return result


def allow_port(value):
    match = re.fullmatch(r'(tcp|udp):([0-9]{1,5})', value)
    if not match or not 1 <= int(match[2]) <= 65535:
        raise argparse.ArgumentTypeError('Use tcp:PORT or udp:PORT, with PORT 1..65535.')
    return f'{match[1]}:{int(match[2])}'


def exposed_ports(text):
    ports = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ('tcp', 'udp'):
            raise Refusal('Unrecognized ss listener: [REDACTED].')
        host, separator, port = fields[4].rpartition(':')
        if not separator or not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise Refusal('Unrecognized listener address: [REDACTED].')
        host = host.strip('[]').split('%', 1)[0]
        if host != '*':
            try:
                if ipaddress.ip_address(host).is_loopback:
                    continue
            except ValueError as exc:
                raise Refusal('Unrecognized listener address: [REDACTED].') from exc
        ports.add(f'{fields[0]}:{int(port)}')
    return sorted(ports)


FIREWALL_PREFIXES = {'iptables-save': 'ufw-', 'ip6tables-save': 'ufw6-'}


def firewall_inventory(text, prefix):
    table = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line == 'COMMIT' and table:
            table = None
        elif line.startswith('*') and table is None and len(line) > 1:
            table = line[1:]
        elif table and line.startswith(':'):
            fields = line[1:].split()
            if len(fields) != 3 or not re.fullmatch(r'\[\d+:\d+\]', fields[2]):
                raise Refusal('Invalid firewall chain declaration: [REDACTED].')
            chain = fields[0]
            if chain not in {'INPUT', 'FORWARD', 'OUTPUT', 'PREROUTING', 'POSTROUTING'} and not chain.startswith(prefix):
                raise Refusal('Unmanaged firewall chain [REDACTED]; Docker/CNI rules are not protected by UFW.')
        elif line.startswith('-A '):
            fields = shlex.split(line)
            if table != 'filter':
                raise Refusal('Existing NAT/raw/mangle rules are unsupported; no firewall reset is performed.')
            if not fields[1].startswith(prefix):
                if len(fields) != 4 or fields[2] != '-j' or not fields[3].startswith(prefix):
                    raise Refusal('Unmanaged firewall rule: [REDACTED].')
        else:
            raise Refusal('Unrecognized firewall inventory: [REDACTED].')
    if table:
        raise Refusal('Incomplete firewall inventory: missing COMMIT.')


def _sshd_settings():
    run('sshd', '-t')
    settings = {}
    for line in run('sshd', '-T').stdout.splitlines():
        key, _, value = line.partition(' ')
        settings.setdefault(key.lower(), []).append(value.strip())
    # Some distro builds negotiate GSSAPI key exchange outside KexAlgorithms.
    if settings.get('gssapikeyexchange', ['no']) != ['no']:
        raise Refusal('Disable GSSAPIKeyExchange before hardening; it permits alternatives to ML-KEM-768.')
    return settings


def ssh_configuration():
    if not trusted(SSH_MAIN) or not trusted(SSH_DIR, directory=True):
        raise Refusal('Standard sshd_config and sshd_config.d directory are required.')
    names = sorted(SSH_DIR.glob('*.conf'))
    if names and names[0].name < SSH_DROP.name:
        raise Refusal('An SSH drop-in sorts before 00-vpsguard.conf; refusing ambiguous precedence.')
    main = SSH_MAIN.read_text()
    active = [line.strip() for line in main.splitlines() if line.strip() and not line.lstrip().startswith('#')]
    include = 'Include /etc/ssh/sshd_config.d/*.conf'
    if not active or active[0] != include:
        raise Refusal(f'The first SSH directive must be exactly: {include}')
    for path in [SSH_MAIN, *names]:
        trusted(path)
        text = main if path == SSH_MAIN else path.read_text()
        for line in text.splitlines():
            directive = line.strip().replace('=', ' ', 1).split(None, 1)
            if not directive or directive[0].startswith('#'):
                continue
            if directive[0].lower() == 'match':
                raise Refusal('SSH Match blocks require manual review and are unsupported.')
            # Oracle Linux pulls its system-wide crypto policy in from a drop-in; 00-vpsguard.conf wins over it.
            if directive[0].lower() == 'include' and not (path == SSH_MAIN and line.strip() == include) \
                    and not (path != SSH_MAIN and line.strip() == CRYPTO_INCLUDE):
                raise Refusal('Custom or nested SSH Includes are unsupported.')
    effective = _sshd_settings()
    kex = effective.get('kexalgorithms', [])
    if len(kex) != 1 or SSH_KEX not in kex[0].split(','):
        raise Refusal(f'SSH must already offer {SSH_KEX} (ML-KEM-768) so you can test access before hardening.')
    if len(effective.get('port', [])) != 1:
        raise Refusal('Exactly one SSH port is supported.')
    if effective.get('pubkeyauthentication') != ['yes']:
        raise Refusal('SSH public-key authentication must already be enabled.')
    if effective.get('authenticationmethods') not in (['any'], ['publickey']):
        raise Refusal('Existing SSH multi-factor authentication will not be weakened.')
    return effective


def preflight(allow):
    require_root()
    platform = require_platform()
    dnf = is_dnf(platform)
    unit = ssh_unit(platform)
    tools = ('sshd', 'ss', 'systemctl', 'journalctl', 'nft')
    if dnf:
        tools += ('firewall-cmd', 'rpm', 'dnf-automatic')
        packages = ('openssh-server', 'firewalld', 'dnf-automatic')
        units = (unit, 'firewalld.service', 'dnf-automatic.timer')
    else:
        tools += ('ufw', 'iptables-save', 'ip6tables-save', 'iptables', 'ip6tables', 'apt-config',
                  'unattended-upgrade', 'dpkg-query')
        packages = ('openssh-server', 'ufw', 'unattended-upgrades')
        units = (unit, 'apt-daily.timer', 'apt-daily-upgrade.timer')
    for command in tools:
        if shutil.which(command, path=SAFE_PATH) is None:
            raise Refusal(f'Prerequisite missing: {command}. Install/configure it manually, then re-plan.')
    for package in packages:
        installed = (run('rpm', '-q', package, ok=(0, 1)).returncode == 0 if dnf else
                     run('dpkg-query', '-W', '-f=${Status}', package).stdout.strip() == 'install ok installed')
        if not installed:
            raise Refusal(f'Prerequisite package is not fully installed: {package}')
    if not dnf:
        for command in ('iptables', 'ip6tables'):
            if '(nf_tables)' not in run(command, '--version').stdout:
                raise Refusal('Only the nftables-backed iptables alternatives are supported.')
    socket_unit = unit.replace('.service', '.socket')
    if run('systemctl', 'is-active', socket_unit, ok=(0, 3, 4)).returncode == 0 or run(
            'systemctl', 'is-enabled', socket_unit, ok=(0, 1, 3, 4)).returncode == 0:
        raise Refusal(f'{socket_unit} activation is unsupported. Manually migrate to {unit} with console access, then re-plan.')
    for name in units:
        if run('systemctl', 'is-active', '--quiet', name, ok=(0, 3, 4)).returncode != 0 or run(
                'systemctl', 'is-enabled', '--quiet', name, ok=(0, 1, 3, 4)).returncode != 0:
            raise Refusal(f'{name} must already be active and enabled; enable it manually, then re-plan.')
    for name in ('docker.service', 'docker.socket', 'containerd.service'):
        if run('systemctl', 'is-active', name, ok=(0, 3, 4)).returncode == 0:
            raise Refusal(f'{name} is active. Docker/container networking bypasses the host firewall; unsupported.')
    ssh = ssh_configuration()
    # The access test only means something if the running daemon can already negotiate ML-KEM-768.
    validate_running(0, exact=False)
    allow = sorted(set(allow))
    if not allow or f'tcp:{ssh["port"][0]}' not in allow:
        raise Refusal('The explicit --allow list must include the current SSH TCP port.')
    listeners = exposed_ports(run('ss', '-H', '-lntu').stdout)
    missing = sorted(set(listeners) - set(allow))
    if missing:
        raise Refusal(f'Allow every non-loopback listener explicitly before proceeding: {", ".join(missing)}')
    firewall = firewall_snapshot(platform)
    nft = json.loads(run('nft', '-j', 'list', 'ruleset').stdout)
    for entry in nft.get('nftables', []):
        if 'table' in entry:
            table = entry['table']
            if dnf:
                managed = table.get('family') in ('inet', 'ip', 'ip6') and table.get('name') == 'firewalld'
            else:
                managed = table.get('family') in ('ip', 'ip6') and table.get('name') in ('filter', 'nat', 'mangle', 'raw', 'security')
            if not managed:
                raise Refusal('Native nftables/custom tables are unsupported; the host firewall cannot protect them.')
    files = snapshot(targets(platform))
    if dnf:
        extra = sorted(set(firewall['open']) - set(allow))
        if extra:
            raise Refusal(f'firewalld already opens ports missing from --allow: {", ".join(extra)}. '
                          'Allow them or remove them manually, then re-plan.')
        if files[str(DNF_AUTOMATIC)].get('kind') != 'file':
            raise Refusal(f'{DNF_AUTOMATIC} must exist; reinstall dnf-automatic.')
        dnf_automatic_text(DNF_AUTOMATIC.read_text())
        run('firewall-cmd', '--check-config')
        firewall_active = True
        changes = ['firewalld: preserve the default zone and its rejection of other incoming traffic; add listed ports',
                   'dnf-automatic: install security updates only; never reboot']
        warnings = ['firewalld standard policies such as allow-host-ipv6 remain in force.']
    else:
        for line in run('ufw', 'show', 'added').stdout.splitlines():
            line = line.strip()
            if not line or line.startswith('#') or line == "Added user rules (see 'ufw status' for running firewall):":
                continue
            match = re.fullmatch(r'ufw allow ([0-9]+)/(tcp|udp)', line)
            if not match or f'{match[2]}:{int(match[1])}' not in allow:
                raise Refusal('Existing UFW rule needs manual review: [REDACTED]. No rules are deleted/reset.')
        ufw_status = run('ufw', 'status').stdout
        if not (ufw_status.startswith('Status: active\n') or ufw_status.strip() == 'Status: inactive'):
            raise Refusal('Cannot determine UFW state.')
        if not re.search(r'^IPV6=yes\s*$', UFW_DEFAULT.read_text(), re.MULTILINE):
            raise Refusal('UFW IPv6 support must already be enabled (IPV6=yes).')
        apt_files = [p.name for p in APT_DROP.parent.iterdir() if re.fullmatch(r'[A-Za-z0-9_-]+', p.name)]
        if any(name > APT_DROP.name for name in apt_files):
            raise Refusal('An APT configuration sorts after 99zz-vpsguard; unsupported precedence.')
        for version in ('', '6'):
            for prefix in ('before', 'after', 'user'):
                if files.get(f'{UFW_DIR}/{prefix}{version}.rules', {}).get('kind') != 'file':
                    raise Refusal('All six UFW before/after/user IPv4/IPv6 rules files must exist; initialize UFW manually first.')
        run('ufw', '--dry-run', 'enable')
        firewall_active = ufw_status.startswith('Status: active\n')
        value = PLATFORMS[platform][1]
        changes = ['UFW: preserve existing rules, add listed ports, deny incoming, allow outgoing, enable IPv4/IPv6',
                   f'APT: automatic updates from {value} only; no automatic reboot']
        warnings = ['UFW standard before/after rules remain in force, including their exceptions.']
    # Include all update-tool inputs in the approval digest, without backing up files we never change.
    plan = {'version': 1, 'platform': list(platform), 'allow': allow, 'ssh_port': int(ssh['port'][0]),
            'listeners': listeners, 'firewall_active': firewall_active,
            'files': files, 'update_inputs': snapshot(update_inputs(platform)), 'firewall': firewall,
            'changes': ['SSH: public keys only; disable root and password/keyboard-interactive login',
                        f'SSH: require ML-KEM-768 ({SSH_KEX}) only; incompatible clients will lose access',
                        'SSH: AES-256-GCM encryption only; SHA-2 encrypt-then-MAC as the only MACs', *changes],
            'warnings': [*warnings, 'Docker/container-published ports are not protected by this policy.',
                         'No service/configuration edits should be made while rollback is pending.']}
    plan['digest'] = digest(plan)
    return plan


def transaction_path(identifier):
    if not isinstance(identifier, str) or not re.fullmatch(r'[0-9a-f]{24}', identifier):
        raise Refusal('Invalid transaction identifier.')
    return STATE / identifier


def save_state(state):
    atomic_write(transaction_path(state['id']) / 'state.json', json.dumps(state, sort_keys=True, indent=2) + '\n')


def load_state(identifier=None):
    if identifier is None:
        active = STATE / 'active'
        if not trusted(active):
            return None
        identifier = active.read_text().strip()
    path = transaction_path(identifier) / 'state.json'
    if not trusted(path):
        raise Refusal('Transaction does not exist.')
    try:
        state = json.loads(path.read_text())
    except (ValueError, UnicodeError) as exc:
        raise Refusal('Invalid transaction state; use provider console.') from exc
    statuses = TERMINAL | {'awaiting_access', 'arming', 'applying', 'applied',
                           'rolling_back', 'rollback_failed'}
    if (not isinstance(state, dict) or state.get('id') != identifier or state.get('version') != 1
            or not isinstance(state.get('status'), str) or state['status'] not in statuses
            or not isinstance(state.get('plan'), dict)
            or type(state['plan'].get('firewall_active')) is not bool):
        raise Refusal('Invalid transaction state; use provider console.')
    validate_backup_plan(state['plan'])
    return state


def backup(plan, identifier):
    directory = transaction_path(identifier)
    directory.mkdir(mode=0o700)
    (directory / 'backup').mkdir(mode=0o700)
    for name, item in plan['files'].items():
        if item['kind'] == 'file':
            data = Path(name).read_bytes()
            if hashlib.sha256(data).hexdigest() != item['sha256']:
                raise Refusal(f'Configuration changed during backup: {name}; re-plan.')
            atomic_write(directory / 'backup' / hashlib.sha256(name.encode()).hexdigest(), data)
    if snapshot(targets(plan['platform'])) != plan['files']:
        raise Refusal('Configuration changed during backup; re-plan.')
    atomic_write(directory / 'runner.py', Path(__file__).read_bytes())
    sync_dir(directory)
    sync_dir(STATE)


def unit_name(state):
    return 'vpsguard-rollback-' + state['id']


def arm_rollback(state):
    name = unit_name(state)
    runner = transaction_path(state['id']) / 'runner.py'
    if not trusted(runner) or runner.read_bytes() != Path(__file__).read_bytes():
        raise Refusal('Recovery runner missing or changed; prepare a new transaction.')
    deadline = datetime.datetime.fromtimestamp(state['deadline'], datetime.timezone.utc)
    service = ('[Unit]\nDescription=Restore vpsguard transaction\nAfter=local-fs.target\n'
               'StartLimitIntervalSec=0\n'
               '[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=5min\n'
               f'ExecStart=/usr/bin/python3 {runner} rollback {state["id"]} --scheduled\n'
               'Restart=on-failure\nRestartSec=30s\n')
    timer = ('[Unit]\nDescription=Rollback unconfirmed vpsguard changes\n'
             '[Timer]\n'
             f'OnCalendar={deadline.strftime("%Y-%m-%d %H:%M:%S UTC")}\n'
             'Persistent=true\nAccuracySec=1s\n'
             '[Install]\nWantedBy=timers.target\n')
    atomic_write(UNITS / (name + '.service'), service, 0o644)
    atomic_write(UNITS / (name + '.timer'), timer, 0o644)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--now', name + '.timer')
    run('systemctl', 'is-active', '--quiet', name + '.timer')
    next_time = run('systemctl', 'show', name + '.timer', '--property=NextElapseUSecRealtime', '--value').stdout.strip()
    if next_time in ('', 'n/a', '0', 'infinity'):
        raise Refusal('Rollback timer has no scheduled deadline; refusing changes.')


def disarm_rollback(state):
    name = unit_name(state)
    timer = UNITS / (name + '.timer')
    if timer.exists():
        run('systemctl', 'disable', '--now', name + '.timer')
    for suffix in ('.timer', '.service'):
        path = UNITS / (name + suffix)
        trusted(path)
        path.unlink(missing_ok=True)
    sync_dir(UNITS)
    run('systemctl', 'daemon-reload')


def prove_access(since, unit):
    """Bind a recent sshd public-key journal event to THIS non-root sudo session."""
    require_root()
    user = os.environ.get('SUDO_USER', '')
    uid = os.environ.get('SUDO_UID', '')
    if not uid.isdecimal() or int(uid) == 0 or not user or pwd.getpwnam(user).pw_uid != int(uid):
        raise Refusal('Run through sudo from a non-root SSH account, not a root shell.')
    connection = os.environ.get('SSH_CONNECTION', '').split()
    if len(connection) != 4 or not all(re.fullmatch(r'[0-9]{1,5}', port) and 1 <= int(port) <= 65535
                                       for port in (connection[1], connection[3])):
        raise Refusal('Preserve SSH_CONNECTION through sudo: sudo --preserve-env=SSH_CONNECTION ...')
    for address in (connection[0], connection[2]):
        try:
            ip = ipaddress.ip_address(address)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            if ip.is_loopback or ip.is_unspecified:
                raise Refusal('A separate external SSH client is required; loopback and unspecified addresses are refused.')
        except ValueError as exc:
            raise Refusal('Invalid SSH_CONNECTION address.') from exc
    pids = []
    parent = os.getppid()
    sudo_seen = False
    visited = set()
    while parent > 1 and parent not in visited:
        visited.add(parent)
        process = Path('/proc') / str(parent)
        comm = (process / 'comm').read_text().strip()
        status = (process / 'status').read_text()
        if comm == 'sudo':
            sudo_seen = True
        if comm in ('sshd', 'sshd-session'):
            pids.append((parent, comm))
        match = re.search(r'^PPid:\s+(\d+)$', status, re.MULTILINE)
        if not match:
            raise Refusal('Cannot establish SSH process ancestry.')
        parent = int(match[1])
    if not sudo_seen or not pids:
        raise Refusal('No independent sshd + sudo ancestry found; do not use tmux/screen or a root shell.')
    service_pid = run('systemctl', 'show', unit, '--property=MainPID', '--value').stdout.strip()
    if not service_pid.isdecimal() or int(service_pid) not in visited:
        raise Refusal(f'This SSH session is not descended from the managed {unit}.')
    expected = f'Accepted publickey for {user} from {connection[0]} port {connection[1]} ssh2:'
    for pid, comm in pids:
        output = run('journalctl', '-b', '--no-pager', '-o', 'json', '--since', f'@{since:.6f}', f'_PID={pid}', f'_COMM={comm}').stdout
        for line in output.splitlines():
            event = json.loads(line)
            message = event.get('MESSAGE', '')
            timestamp = int(event.get('__REALTIME_TIMESTAMP', '0')) / 1_000_000
            if isinstance(message, str) and message.startswith(expected) and timestamp >= since and timestamp <= time.time():
                return {'user': user, 'uid': int(uid), 'client': connection[0],
                        'server_port': int(connection[3]), 'login_at': timestamp, 'verified_at': time.time()}
    raise Refusal('No fresh public-key SSH login for this process found in journal. Open a NEW connection with ControlMaster=no and ControlPath=none; missing logs never count as proof.')


def verify_access(identifier):
    with locked():
        state = load_state(identifier)
        if state['status'] != 'awaiting_access':
            raise Refusal('This transaction is not awaiting access verification.')
        proof = prove_access(state['created_at'], ssh_unit(state['plan']['platform']))
        if proof['server_port'] != state['plan']['ssh_port']:
            raise Refusal('The verified SSH connection used a different port.')
        state['proof'] = proof
        save_state(state)
        return {'id': identifier, 'status': 'access_verified', 'user': proof['user'],
                'next': 'Re-run the identical apply command within ten minutes.'}


def validate_effective(platform):
    ssh = _sshd_settings()
    for key, value in (('permitrootlogin', 'no'), ('passwordauthentication', 'no'),
                       ('kbdinteractiveauthentication', 'no'), ('pubkeyauthentication', 'yes'),
                       ('authenticationmethods', 'publickey'), ('kexalgorithms', SSH_KEX),
                       ('ciphers', SSH_CIPHERS), ('macs', SSH_MACS)):
        if ssh.get(key) != [value]:
            raise Refusal(f'Effective SSH setting did not take effect: {key}')
    if is_dnf(platform):
        config = configparser.ConfigParser(interpolation=None)
        try:
            config.read_string(DNF_AUTOMATIC.read_text())
        except configparser.Error as exc:
            raise Refusal('Effective dnf-automatic configuration cannot be parsed.') from exc
        for key, value in DNF_SETTINGS.items():
            if config.get('commands', key, fallback=None) != value:
                raise Refusal(f'Effective dnf-automatic setting did not take effect: {key}')
        return
    apt = run('apt-config', 'dump').stdout
    expected = {'APT::Periodic::Enable': '1', 'APT::Periodic::Update-Package-Lists': '1',
                'APT::Periodic::Unattended-Upgrade': '1',
                'Unattended-Upgrade::Automatic-Reboot': 'false',
                'Unattended-Upgrade::Automatic-Reboot-WithUsers': 'false'}
    for key, value in expected.items():
        if f'{key} "{value}";' not in apt.splitlines():
            raise Refusal(f'Effective APT setting did not take effect: {key}')
    key, value = PLATFORMS[tuple(platform)]
    sources = [line for line in apt.splitlines() if line.startswith(('Unattended-Upgrade::Allowed-Origins::',
                                                                      'Unattended-Upgrade::Origins-Pattern::'))]
    if sources != [f'Unattended-Upgrade::{key}:: "{value}";']:
        raise Refusal('Effective unattended-upgrade origins are not security-only.')


def ssh_kex_offer(address, port):
    """Key exchanges a running SSH daemon offers, read from its unencrypted KEXINIT."""
    deadline = time.monotonic() + 5
    reply = b''
    with socket.create_connection((address, port), timeout=5) as connection:
        connection.sendall(b'SSH-2.0-vpsguard\r\n')
        while True:
            banner, _, packet = reply.partition(b'\n')
            size = int.from_bytes(packet[22:26], 'big')
            if len(packet) >= 26:
                if not banner.startswith(b'SSH-2.0-') or packet[5] != 20 or size > 4096:
                    raise ValueError('No SSH key exchange offer')
                if len(packet) >= 26 + size:
                    break
            elif len(reply) > 512:
                raise ValueError('No SSH key exchange offer')
            connection.settimeout(max(deadline - time.monotonic(), 0.001))
            chunk = connection.recv(4096)
            if not chunk:
                raise ValueError('No SSH key exchange offer')
            reply += chunk
    # The server's extension and strict-KEX markers are not key exchanges.
    return [name for name in packet[26:26 + size].decode('ascii').split(',')
            if name not in ('ext-info-s', 'kex-strict-s-v00@openssh.com')]


def validate_running(wait=10, exact=True):
    """sshd -T reads files; ask the running daemon what it offers on each listen address."""
    addresses = _sshd_settings().get('listenaddress', [])
    deadline = time.monotonic() + wait
    while True:
        offers = []
        for value in addresses:
            host, _, port = value.rpartition(':')
            host = {'0.0.0.0': '127.0.0.1', '[::]': '::1'}.get(host, host.strip('[]'))
            try:
                offers.append(ssh_kex_offer(host, int(port)))
            except ConnectionRefusedError:
                continue  # Nothing listens there (IPv6 disabled, or mid-reload), so nothing to enforce.
            except (OSError, ValueError):
                offers.append(None)
        if offers and all(offer == [SSH_KEX] if exact else offer and SSH_KEX in offer for offer in offers):
            return
        # A reload returns before the new daemon answers; the old one may still reply briefly.
        if time.monotonic() >= deadline:
            raise Refusal('The running SSH daemon does not offer ML-KEM-768 alone.' if exact else
                          'The running SSH daemon does not offer ML-KEM-768, unlike its files. Review pending '
                          'SSH changes, reload the SSH service with console access, then re-plan.')
        time.sleep(0.25)


def change_configuration(state):
    def apply_command(*args):
        if time.time() >= state['deadline']:
            raise Refusal('Rollback deadline elapsed during apply.')
        run(*args)

    plan = state['plan']
    platform = plan['platform']
    atomic_write(SSH_DROP, SSH_TEXT, 0o644)
    if is_dnf(platform):
        atomic_write(DNF_AUTOMATIC, dnf_automatic_text(DNF_AUTOMATIC.read_text()),
                     plan['files'][str(DNF_AUTOMATIC)]['mode'])
    else:
        atomic_write(APT_DROP, apt_text(platform), 0o644)
    validate_effective(platform)
    # Add all service rules before changing policy or enabling the firewall; never reset it.
    if is_dnf(platform):
        zone = plan['firewall']['zone']
        for item in plan['allow']:
            if item not in plan['firewall']['open']:
                protocol, port = item.split(':')
                apply_command('firewall-cmd', '--permanent', f'--zone={zone}', f'--add-port={port}/{protocol}')
        apply_command('firewall-cmd', '--reload')
    else:
        for item in plan['allow']:
            protocol, port = item.split(':')
            apply_command('ufw', 'allow', f'{port}/{protocol}')
        apply_command('ufw', 'default', 'deny', 'incoming')
        apply_command('ufw', 'default', 'allow', 'outgoing')
        apply_command('ufw', '--force', 'enable')
        if not run('ufw', 'status').stdout.startswith('Status: active\n'):
            raise Refusal('UFW did not become active.')
    apply_command('systemctl', 'reload', ssh_unit(platform))
    run('systemctl', 'is-active', '--quiet', ssh_unit(platform))
    validate_running()


def firewalld_fields(text):
    """Parse firewall-cmd --list-all/--info-service; the first line names the zone or service."""
    fields = {}
    for line in text.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        if line.startswith('rule '):
            fields.setdefault('rules', []).append(line)
            continue
        key, separator, value = line.partition(':')
        if not separator:
            raise Refusal('Unrecognized firewalld output: [REDACTED].')
        fields[key] = value.split()
    return fields


def firewalld_open(fields):
    """Ports a zone opens, with services expanded; anything subtler needs manual review."""
    ports = list(fields.get('ports', []))
    for service in fields.get('services', []):
        if not re.fullmatch(r'[A-Za-z0-9_.+-]{1,64}', service):
            raise Refusal('Unrecognized firewalld service name: [REDACTED].')
        info = firewalld_fields(run('firewall-cmd', f'--info-service={service}').stdout)
        if any(info.get(key) for key in ('protocols', 'source-ports', 'modules', 'includes', 'helpers')):
            raise Refusal(f'firewalld service {service} needs manual review: it opens more than plain ports.')
        ports += info.get('ports', [])
    result = set()
    for port in ports:
        match = re.fullmatch(r'([0-9]{1,5})/(tcp|udp)', port)
        if not match or not 1 <= int(match[1]) <= 65535:
            raise Refusal('firewalld port ranges and non-TCP/UDP protocols need manual review.')
        result.add(f'{match[2]}:{int(match[1])}')
    return sorted(result)


def firewalld_snapshot():
    if run('firewall-cmd', '--state', ok=(0, 252)).stdout.strip() != 'running':
        raise Refusal('firewalld is not running.')
    zone = run('firewall-cmd', '--get-default-zone').stdout.strip()
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,17}', zone):
        raise Refusal('Unrecognized firewalld default zone.')
    runtime = run('firewall-cmd', f'--zone={zone}', '--list-all').stdout
    permanent = run('firewall-cmd', '--permanent', f'--zone={zone}', '--list-all').stdout
    fields = firewalld_fields(runtime)
    # A reload replaces runtime with permanent rules, so they must already agree. NetworkManager binds
    # interfaces at runtime only.
    if ({k: v for k, v in fields.items() if k != 'interfaces'}
            != {k: v for k, v in firewalld_fields(permanent).items() if k != 'interfaces'}):
        raise Refusal('firewalld runtime rules differ from permanent rules; reconcile them manually, then re-plan.')
    if fields.get('target') not in (['default'], ['%%REJECT%%'], ['DROP']):
        raise Refusal('The firewalld default zone must reject or drop unlisted incoming traffic.')
    if fields.get('masquerade', ['no']) != ['no'] or any(
            fields.get(key) for key in ('protocols', 'source-ports', 'forward-ports', 'rules')):
        raise Refusal('firewalld rich rules, forwarding, masquerading and protocol rules need manual review.')
    zones = run('firewall-cmd', '--get-active-zones').stdout.splitlines()
    if any(line.split()[0] != zone for line in zones if line.strip() and not line[0].isspace()):
        raise Refusal('Interfaces or sources bound to other firewalld zones need manual review.')
    policies = run('firewall-cmd', '--get-active-policies').stdout.splitlines()
    if any(line.split()[0] != 'allow-host-ipv6' for line in policies if line.strip() and not line[0].isspace()):
        raise Refusal('Custom firewalld policies need manual review.')
    return {'zone': zone, 'runtime': runtime.splitlines(), 'permanent': permanent.splitlines(),
            'active_zones': zones, 'policies': policies, 'open': firewalld_open(fields)}


def firewall_snapshot(platform):
    if is_dnf(platform):
        return firewalld_snapshot()
    result = {}
    for command, prefix in FIREWALL_PREFIXES.items():
        saved = run(command)
        if saved.stderr.strip():
            raise Refusal('Firewall inspection reported uncertainty: [REDACTED].')
        firewall_inventory(saved.stdout, prefix)
        result[command] = [' '.join(line.split()[:2]) if line.startswith(':') else line
                           for raw in saved.stdout.splitlines() for line in [raw.strip()]
                           if line and not line.startswith('#')]
    return result


def firewall_state(plan):
    """Check both live families and retain counter-independent rules for confirmation."""
    allow = plan['allow']
    if is_dnf(plan['platform']):
        result = firewall_snapshot(plan['platform'])
        if set(result['open']) != set(allow):
            raise Refusal('Live firewalld ports differ from the approved services.')
        return result
    if not run('ufw', 'status').stdout.startswith('Status: active\n'):
        raise Refusal('UFW is not active; rollback remains armed.')
    result = firewall_snapshot(plan['platform'])
    for command, lines in result.items():
        prefix = FIREWALL_PREFIXES[command]
        before = prefix + 'before-input'
        user = prefix + 'user-input'
        table = None
        filtering = []
        for line in lines:
            if line.startswith('*'):
                table = line
            elif table == '*filter':
                filtering.append(line)
        rules = [shlex.split(line) for line in filtering if line.startswith('-A ')]
        policies = {parts[0]: parts[1] for line in filtering if line.startswith(':')
                    for parts in [line.split()] if len(parts) >= 2}
        if policies.get(':INPUT') != 'DROP' or policies.get(':OUTPUT') != 'ACCEPT':
            raise Refusal('Live firewall default policies do not match the approved plan.')
        for source, target in (('INPUT', before), (before, user)):
            if ['-A', source, '-j', target] not in rules:
                raise Refusal('Live firewall is missing a required UFW input hook.')
        expected = {('-A', user, '-p', protocol, '-m', protocol, '--dport', port, '-j', 'ACCEPT')
                    for protocol, port in (item.split(':') for item in allow)}
        if {tuple(rule) for rule in rules if rule[1] == user} != expected:
            raise Refusal('Live UFW user input rules differ from the approved services.')
    return result


def validate_backup_plan(plan):
    if (not isinstance(plan, dict) or type(plan.get('firewall_active')) is not bool
            or not isinstance(plan.get('firewall'), dict)
            or not isinstance(plan.get('platform'), list) or tuple(plan['platform']) not in PLATFORMS
            or plan.get('digest') != digest({key: value for key, value in plan.items() if key != 'digest'})):
        raise Refusal('Corrupt backup plan; use provider console.')
    roots = targets(plan['platform'])
    files = plan.get('files')
    if not isinstance(files, dict) or any(str(root) not in files for root in roots):
        raise Refusal('Incomplete backup manifest; use provider console.')
    for name, item in files.items():
        path = Path(name)
        if (not path.is_absolute() or '..' in path.parts or str(path) != name
                or not any(path == root or root in path.parents for root in roots)
                or not isinstance(item, dict) or item.get('kind') not in ('absent', 'file', 'directory')):
            raise Refusal('Invalid backup manifest; use provider console.')
        if item['kind'] == 'absent':
            if path not in roots:
                raise Refusal('Invalid absent backup entry; use provider console.')
            continue
        if any(type(item.get(key)) is not int or item[key] < 0 for key in ('mode', 'uid', 'gid')):
            raise Refusal('Invalid backup metadata; use provider console.')
        if item['mode'] > 0o7777 or item['mode'] & 0o022:
            raise Refusal('Unsafe backup metadata; use provider console.')
        if item['kind'] == 'file' and (not isinstance(item.get('sha256'), str)
                                      or not re.fullmatch(r'[0-9a-f]{64}', item['sha256'])):
            raise Refusal('Invalid backup digest; use provider console.')
        if path not in roots and files.get(str(path.parent), {}).get('kind') != 'directory':
            raise Refusal('Incomplete backup directory manifest; use provider console.')


def validate_backups(state):
    files = state['plan']['files']
    validate_backup_plan(state['plan'])
    directory = transaction_path(state['id'])
    data = {}
    for name, item in files.items():
        if item['kind'] == 'file':
            path = directory / 'backup' / hashlib.sha256(name.encode()).hexdigest()
            if not trusted(path):
                raise Refusal(f'Missing backup for {name}')
            data[name] = path.read_bytes()
            if hashlib.sha256(data[name]).hexdigest() != item['sha256']:
                raise Refusal(f'Corrupt backup for {name}; rollback not attempted.')
    include = 'Include /etc/ssh/sshd_config.d/*.conf'
    snippets = '\n'.join(data[name].decode() for name in sorted(data)
                         if Path(name).parent == SSH_DIR and name.endswith('.conf'))
    original = data[str(SSH_MAIN)].decode()
    candidate = '\n'.join(snippets if line.strip() == include else line for line in original.splitlines()) + '\n'
    validation = directory / 'validate-sshd.conf'
    atomic_write(validation, candidate)
    run('sshd', '-t', '-f', str(validation))
    return data


def restore_configuration(state):
    data = validate_backups(state)
    files = state['plan']['files']
    platform = state['plan']['platform']
    # Validate every current target before changing anything; never follow a newly introduced link.
    current = snapshot(targets(platform))
    for name in sorted(current, key=lambda value: (len(Path(value).parts), value), reverse=True):
        if name not in files or files[name]['kind'] == 'absent':
            path = Path(name)
            if current[name]['kind'] == 'directory':
                path.rmdir()
            elif current[name]['kind'] == 'file':
                path.unlink()
            sync_dir(path.parent)
    for name, item in sorted(files.items(), key=lambda pair: (len(Path(pair[0]).parts), pair[0])):
        path = Path(name)
        if item['kind'] == 'absent':
            continue
        if item['kind'] == 'directory':
            path.mkdir(mode=item['mode'], exist_ok=True)
        else:
            atomic_write(path, data[name], item['mode'])
        os.chown(path, item['uid'], item['gid'])
        os.chmod(path, item['mode'])
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        sync_dir(path.parent)
    run('sshd', '-t')
    if is_dnf(platform):
        run('firewall-cmd', '--check-config')
        run('firewall-cmd', '--reload')
    else:
        run('ufw', '--dry-run', 'enable' if state['plan']['firewall_active'] else 'disable')
        if state['plan']['firewall_active']:
            run('ufw', '--force', 'enable')
            run('ufw', 'reload')
        else:
            run('ufw', '--force', 'disable')
    run('systemctl', 'reload', ssh_unit(platform))
    run('systemctl', 'is-active', '--quiet', ssh_unit(platform))
    if not is_dnf(platform):
        status = run('ufw', 'status').stdout
        active = status.startswith('Status: active\n')
        if (active if state['plan']['firewall_active'] else status.strip() == 'Status: inactive') is not True:
            raise Refusal('Restored UFW state could not be verified.')
    if snapshot(targets(platform)) != files:
        raise Refusal('Restored configuration differs from its backup; use provider console.')
    if firewall_snapshot(platform) != state['plan'].get('firewall'):
        raise Refusal('Restored live firewall differs from its backup; use provider console.')


def rollback_locked(state):
    if state['status'] in TERMINAL:
        disarm_rollback(state)
        return {'id': state['id'], 'status': state['status']}
    if state['status'] in ('awaiting_access', 'arming'):
        state['status'] = 'rolled_back'
        save_state(state)
        disarm_rollback(state)
        return {'id': state['id'], 'status': 'rolled_back', 'changed': False}
    state['status'] = 'rolling_back'
    save_state(state)
    try:
        restore_configuration(state)
    except (Exception, KeyboardInterrupt) as exc:
        state['status'] = 'rollback_failed'
        state['error'] = str(exc)
        save_state(state)
        raise Refusal(f'Rollback failed; timer/service retained for retry. Use provider console. {exc}') from exc
    state['status'] = 'rolled_back'
    save_state(state)
    disarm_rollback(state)
    return {'id': state['id'], 'status': 'rolled_back'}


def rollback(identifier):
    with locked():
        return rollback_locked(load_state(identifier))


def apply_plan(allow, approval, rollback_minutes):
    with locked():
        plan = preflight(allow)
        if approval != plan['digest']:
            raise Refusal(f'Approval must match the current plan digest: {plan["digest"]}. Re-plan and review.')
        state = load_state()
        if state and state['status'] not in TERMINAL:
            if state['status'] != 'awaiting_access':
                raise Refusal(f'Transaction {state["id"]} is {state["status"]}; confirm or rollback it first.')
            if state['plan']['digest'] != approval:
                raise Refusal('An outstanding prepared transaction has a different plan; rollback it first.')
        else:
            identifier = secrets.token_hex(12)
            backup(plan, identifier)
            state = {'version': 1, 'id': identifier, 'created_at': time.time(),
                     'status': 'awaiting_access', 'plan': plan}
            save_state(state)
            atomic_write(STATE / 'active', identifier + '\n')
        if not state.get('proof'):
            return {'id': state['id'], 'status': 'awaiting_access', 'changed': False,
                    'next': f'Open a NEW external public-key SSH connection with -o KexAlgorithms={SSH_KEX} '
                            f'-o Ciphers={SSH_CIPHERS} -o ControlMaster=no -o ControlPath=none. '
                            'If it fails, do not proceed. '
                            f'Run: sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 {transaction_path(state["id"]) / "runner.py"} verify-access {state["id"]}'}
        if not 0 <= time.time() - state['proof']['verified_at'] <= 600:
            state.pop('proof')
            state['created_at'] = time.time()
            save_state(state)
            raise Refusal('Access proof expired. Open a new SSH connection and run verify-access again.')
        validate_backups(state)
        platform = plan['platform']
        if snapshot(targets(platform)) != plan['files']:
            raise Refusal('Configuration changed since preflight; re-plan before applying.')
        state['deadline'] = time.time() + rollback_minutes * 60
        state['status'] = 'arming'
        save_state(state)
        try:
            arm_rollback(state)
            if (snapshot(targets(platform)) != plan['files'] or firewall_snapshot(platform) != plan['firewall']
                    or snapshot(update_inputs(platform)) != plan['update_inputs']
                    or exposed_ports(run('ss', '-H', '-lntu').stdout) != plan['listeners']):
                raise Refusal('Configuration, firewall or listeners changed while arming; re-plan.')
            now = time.time()
            if now >= state['deadline']:
                raise Refusal('Rollback deadline elapsed while arming; no hardening changes were started.')
            if not 0 <= now - state['proof']['verified_at'] <= 600:
                raise Refusal('Access proof expired while arming; prepare a new transaction.')
        except (Exception, KeyboardInterrupt) as exc:
            rollback_locked(state)
            raise Refusal(f'Apply aborted before hardening changes: {exc}') from exc
        try:
            state['status'] = 'applying'
            save_state(state)
            change_configuration(state)
            state['changed_at'] = time.time()
            state['applied_files'] = snapshot(targets(platform))
            state['applied_firewall'] = firewall_state(plan)
            if time.time() >= state['deadline']:
                raise Refusal('Rollback deadline elapsed during apply.')
            state['status'] = 'applied'
            save_state(state)
        except (Exception, KeyboardInterrupt) as exc:
            rollback_locked(state)
            raise Refusal(f'Apply failed and configuration was rolled back: {exc}') from exc
        return {'id': state['id'], 'status': 'applied', 'rollback_at': state['deadline'],
                'next': f'Open another NEW external SSH connection and run: sudo --preserve-env=SSH_CONNECTION /usr/bin/python3 {transaction_path(state["id"]) / "runner.py"} confirm {state["id"]}'}


def confirm(identifier):
    with locked():
        state = load_state(identifier)
        if state['status'] != 'applied':
            raise Refusal('Only an applied, unexpired transaction can be confirmed.')
        if time.time() >= state['deadline']:
            rollback_locked(state)
            raise Refusal('The confirmation deadline elapsed; rollback completed.')
        proof = prove_access(state['changed_at'], ssh_unit(state['plan']['platform']))
        if proof['uid'] != state['proof']['uid'] or proof['server_port'] != state['plan']['ssh_port']:
            raise Refusal('Confirm using the same non-root account and SSH port that were verified before apply.')
        validate_effective(state['plan']['platform'])
        validate_running()
        if snapshot(targets(state['plan']['platform'])) != state['applied_files']:
            raise Refusal('Managed configuration changed since apply; refusing confirmation. Rollback remains armed.')
        if firewall_state(state['plan']) != state.get('applied_firewall'):
            raise Refusal('Live firewall changed since apply; refusing confirmation. Rollback remains armed.')
        if time.time() >= state['deadline']:
            rollback_locked(state)
            raise Refusal('The confirmation deadline elapsed during verification; rollback completed.')
        state['status'] = 'confirmed'
        state['confirmation'] = proof
        save_state(state)
        disarm_rollback(state)
        return {'id': identifier, 'status': 'confirmed', 'backups': str(transaction_path(identifier) / 'backup')}


def parser():
    result = argparse.ArgumentParser(description=__doc__, epilog='No command means audit. Keep provider-console access. Plan is read-only; apply requires exact digest approval and a fresh independent key+sudo SSH proof. No packages are installed.')
    sub = result.add_subparsers(dest='command')
    sub.add_parser('audit', help='Read-only host observations, returned as JSON')
    scan = sub.add_parser('scan', help='Evaluate local package vulnerabilities with OpenSCAP')
    scan.add_argument('--output', required=True, metavar='DIR', help='New private directory for scan evidence and reports')
    for name in ('plan', 'apply'):
        command = sub.add_parser(name, help='Inspect and print a read-only plan' if name == 'plan' else 'Prepare/resume an explicitly approved transaction')
        command.add_argument('--allow', type=allow_port, action='append', required=True, metavar='tcp:PORT', help='Repeat for EVERY externally bound TCP/UDP service, including SSH')
        if name == 'apply':
            command.add_argument('--approve', required=True, metavar='SHA256', help='Exact digest from the reviewed plan')
            command.add_argument('--rollback-minutes', type=int, default=5, choices=range(2, 31), metavar='2..30', help='Confirmation window (default: 5 minutes)')
    for name in ('verify-access', 'confirm', 'rollback'):
        command = sub.add_parser(name, help={'verify-access': 'Prove a fresh public-key SSH login and non-root sudo access', 'confirm': 'Keep changes after another fresh SSH+sudo login', 'rollback': 'Restore a transaction from verified backups'}[name])
        command.add_argument('transaction', metavar='ID')
        if name == 'rollback':
            command.add_argument('--scheduled', action='store_true', help=argparse.SUPPRESS)
    sub.add_parser('status', help='Read the latest durable transaction state (root only)')
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command in (None, 'audit'):
            from audit import run_audit
            output = run_audit()
        elif args.command == 'scan':
            from scanner import main as scan_main
            return scan_main(['--output', args.output])
        elif args.command == 'plan':
            output = preflight(args.allow)
        elif args.command == 'apply':
            output = apply_plan(args.allow, args.approve, args.rollback_minutes)
        elif args.command == 'verify-access':
            output = verify_access(args.transaction)
        elif args.command == 'confirm':
            output = confirm(args.transaction)
        elif args.command == 'rollback':
            require_root()
            require_platform()
            output = rollback(args.transaction)
        else:
            require_root()
            output = load_state() or {'status': 'none'}
        print(json.dumps(output, indent=2, sort_keys=True))
        return 0
    except (Refusal, OSError, ValueError, KeyError) as exc:
        print(json.dumps({'error': str(exc)}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
