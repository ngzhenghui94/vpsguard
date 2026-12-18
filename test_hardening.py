"""Behavior tests: no host commands or host configuration changes are executed."""
import argparse
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import vpsguard as guard


def success(stdout=''):
    return SimpleNamespace(returncode=0, stdout=stdout, stderr='')


UBUNTU = ['ubuntu', '24.04']
ORACLE = ['ol', '10']


class CommandSafetyTests(unittest.TestCase):
    def test_command_failures_never_echo_arguments_or_output(self):
        payload = 'private-command-fixture'
        errors = [subprocess.TimeoutExpired(['tool', payload], 60, output=payload, stderr=payload),
                  OSError(5, payload), UnicodeDecodeError('utf-8', b'\xff', 0, 1, payload)]
        for error in errors:
            with self.subTest(error=type(error).__name__), patch.object(
                    guard.subprocess, 'run', side_effect=error), self.assertRaises(guard.Refusal) as caught:
                guard.run('tool', payload)
            self.assertNotIn(payload, str(caught.exception))
            self.assertIn('[REDACTED]', str(caught.exception))
        result = SimpleNamespace(returncode=1, stdout=payload, stderr=payload)
        with patch.object(guard.subprocess, 'run', return_value=result), self.assertRaises(guard.Refusal) as caught:
            guard.run('tool', payload)
        self.assertNotIn(payload, str(caught.exception))
        self.assertIn('[REDACTED]', str(caught.exception))


class FirewallRuntimeTests(unittest.TestCase):
    rules = ('*filter\n:INPUT DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n'
             ':ufw-before-input - [0:0]\n:ufw-user-input - [0:0]\n'
             '-A INPUT -j ufw-before-input\n'
             '-A ufw-before-input -j ufw-user-input\n'
             '-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n')
    rules6 = rules.replace('ufw-', 'ufw6-')

    def test_both_families_are_checked_and_counters_do_not_cause_drift(self):
        with patch.object(guard, 'run', side_effect=[
                success('Status: active\n'), success(self.rules), success(self.rules6)]) as command:
            before = guard.firewall_state({'platform': UBUNTU, 'allow': ['tcp:22']})
        self.assertEqual([call.args[0] for call in command.call_args_list],
                         ['ufw', 'iptables-save', 'ip6tables-save'])
        with patch.object(guard, 'run', side_effect=[
                success('Status: active\n'), success(self.rules.replace('[0:0]', '[40:2000]')),
                success(self.rules6)]):
            self.assertEqual(guard.firewall_state({'platform': UBUNTU, 'allow': ['tcp:22']}), before)

    def test_active_ufw_cannot_hide_missing_ipv6_rule_policy_or_hook(self):
        invalid = [self.rules, self.rules6.replace(':INPUT DROP', ':INPUT ACCEPT'),
                   self.rules6.replace('-A ufw6-before-input -j ufw6-user-input\n', ''),
                   self.rules6.replace('-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n', ''),
                   self.rules6.replace('COMMIT', '-A ufw6-user-input -j ACCEPT\nCOMMIT'),
                   self.rules6.replace('COMMIT', ''), self.rules6.replace('[0:0]', '[broken]')]
        for rules in invalid:
            with self.subTest(rules=rules), patch.object(guard, 'run', side_effect=[
                    success('Status: active\n'), success(self.rules), success(rules)]), self.assertRaises(guard.Refusal):
                guard.firewall_state({'platform': UBUNTU, 'allow': ['tcp:22']})


class PlatformTests(unittest.TestCase):
    def platform(self, release):
        with patch.object(Path, 'read_text', return_value=release), patch.object(Path, 'is_dir', return_value=True):
            return guard.require_platform()

    def test_exact_supported_releases_and_oracle_major_version(self):
        for release, expected in (('ID=ubuntu\nVERSION_ID="24.04"\n', ('ubuntu', '24.04')),
                                  ('ID=ubuntu\nVERSION_ID="26.04"\n', ('ubuntu', '26.04')),
                                  ('ID=debian\nVERSION_ID="13"\n', ('debian', '13')),
                                  ('ID="ol"\nVERSION_ID="9.5"\n', ('ol', '9'))):
            with self.subTest(release=release):
                self.assertEqual(self.platform(release), expected)
        for release in ('ID=ubuntu\nVERSION_ID="22.04"\n', 'ID=debian\nVERSION_ID="12.1"\n',
                        'ID="rhel"\nVERSION_ID="9.5"\n', 'ID="ol"\nVERSION_ID="8.10"\n',
                        'ID=linuxmint\nID_LIKE=ubuntu\nVERSION_ID="24.04"\n'):
            with self.subTest(release=release), self.assertRaisesRegex(guard.Refusal, 'supported'):
                self.platform(release)

    @staticmethod
    def effective_ssh():
        return {key.lower(): [value] for key, value in (line.split(' ', 1) for line in guard.SSH_TEXT.splitlines())}

    def test_debian_updates_must_come_from_its_own_security_suite_only(self):
        dump = ('APT::Periodic::Enable "1";\nAPT::Periodic::Update-Package-Lists "1";\n'
                'APT::Periodic::Unattended-Upgrade "1";\nUnattended-Upgrade::Automatic-Reboot "false";\n'
                'Unattended-Upgrade::Automatic-Reboot-WithUsers "false";\nUnattended-Upgrade::Origins-Pattern "";\n')
        good = 'Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=trixie-security,label=Debian-Security";\n'
        with patch.object(guard, '_sshd_settings', return_value=self.effective_ssh()):
            with patch.object(guard, 'run', return_value=success(dump + good)):
                guard.validate_effective(['debian', '13'])
            for extra in ('', good + 'Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=trixie";\n',
                          'Unattended-Upgrade::Allowed-Origins:: "Ubuntu:noble-security";\n'):
                with self.subTest(extra=extra), patch.object(guard, 'run', return_value=success(dump + extra)), \
                        self.assertRaisesRegex(guard.Refusal, 'security-only'):
                    guard.validate_effective(['debian', '13'])

    def test_dnf_automatic_installs_security_updates_only_and_keeps_other_settings(self):
        text = guard.dnf_automatic_text('[commands]\nupgrade_type = default\napply_updates = no\n'
                                        '[emitters]\nemit_via = motd\n')
        self.assertIn('upgrade_type = security', text)
        self.assertIn('apply_updates = yes', text)
        self.assertIn('reboot = never', text)
        self.assertIn('emit_via = motd', text)
        with self.assertRaisesRegex(guard.Refusal, 'parsed'):
            guard.dnf_automatic_text('[commands]\napply_updates = no\napply_updates = yes\n')
        with patch.object(guard, '_sshd_settings', return_value=self.effective_ssh()), \
                patch.object(Path, 'read_text', return_value=text):
            guard.validate_effective(ORACLE)
        with patch.object(guard, '_sshd_settings', return_value=self.effective_ssh()), \
                patch.object(Path, 'read_text', return_value=text.replace('= security', '= default')), \
                self.assertRaisesRegex(guard.Refusal, 'upgrade_type'):
            guard.validate_effective(ORACLE)


class FirewalldTests(unittest.TestCase):
    """Oracle Linux's default zone: SSH, Cockpit and DHCPv6 client open; everything else rejected."""
    zone = ('target: default\nicmp-block-inversion: no\ninterfaces: {interfaces}\nsources: \n'
            'services: cockpit dhcpv6-client ssh\nports: {ports}\nprotocols: \nforward: yes\nmasquerade: no\n'
            'forward-ports: \nsource-ports: \nicmp-blocks: \nrich rules: \n')
    services = {'ssh': 'ports: 22/tcp\nprotocols: \nsource-ports: \nmodules: \ndestination: \nincludes: \nhelpers: \n',
                'cockpit': 'ports: 9090/tcp\nprotocols: \n',
                'dhcpv6-client': 'ports: 546/udp\ndestination: ipv6:fe80::/64\n'}

    def firewall(self, runtime=None, permanent=None, zones='public (default)\n  interfaces: eth0\n',
                 policies='allow-host-ipv6\n  ingress-zones: ANY\n  egress-zones: HOST\n', services=None):
        runtime = runtime or 'public (active)\n' + self.zone.format(interfaces='eth0', ports='')
        permanent = permanent or 'public\n' + self.zone.format(interfaces='', ports='')
        services = services or self.services
        outputs = {('--state',): 'running\n', ('--get-default-zone',): 'public\n',
                   ('--zone=public', '--list-all'): runtime, ('--permanent', '--zone=public', '--list-all'): permanent,
                   ('--get-active-zones',): zones, ('--get-active-policies',): policies}
        outputs.update({(f'--info-service={name}',): name + '\n' + text for name, text in services.items()})

        def command(*args, **kwargs):
            self.assertEqual(args[0], 'firewall-cmd')
            return success(outputs[args[1:]])
        return patch.object(guard, 'run', side_effect=command)

    def test_default_zone_services_expand_to_the_ports_they_open(self):
        with self.firewall():
            snapshot = guard.firewall_snapshot(ORACLE)
        self.assertEqual(snapshot['zone'], 'public')
        self.assertEqual(snapshot['open'], ['tcp:22', 'tcp:9090', 'udp:546'])

    def test_rules_firewalld_cannot_express_as_plain_ports_need_manual_review(self):
        runtime = 'public (active)\n' + self.zone.format(interfaces='eth0', ports='')
        permanent = 'public\n' + self.zone.format(interfaces='', ports='')
        cases = (
            dict(runtime=runtime + '\trule family="ipv4" source address="198.51.100.0/24" accept\n',
                 permanent=permanent + '\trule family="ipv4" source address="198.51.100.0/24" accept\n'),
            dict(runtime=runtime.replace('target: default', 'target: ACCEPT'),
                 permanent=permanent.replace('target: default', 'target: ACCEPT')),
            dict(runtime=runtime.replace('ports: \n', 'ports: 8080/tcp\n', 1)),
            dict(runtime=runtime.replace('masquerade: no', 'masquerade: yes'),
                 permanent=permanent.replace('masquerade: no', 'masquerade: yes')),
            dict(runtime=runtime.replace('ports: \n', 'ports: 6000-6010/tcp\n', 1),
                 permanent=permanent.replace('ports: \n', 'ports: 6000-6010/tcp\n', 1)),
            dict(zones='public (default)\n  interfaces: eth0\ntrusted\n  sources: 198.51.100.8\n'),
            dict(policies='allow-host-ipv6\n  ingress-zones: ANY\nopen-all\n  ingress-zones: ANY\n'),
            dict(services=dict(self.services, ssh='ports: 22/tcp\nprotocols: gre\n')),
        )
        for case in cases:
            with self.subTest(case=case), self.firewall(**case), self.assertRaises(guard.Refusal):
                guard.firewall_snapshot(ORACLE)

    def test_live_ports_must_match_the_approved_services(self):
        with self.firewall():
            self.assertEqual(guard.firewall_state({'platform': ORACLE, 'allow': ['tcp:22', 'tcp:9090', 'udp:546']})['zone'],
                             'public')
        for allow in (['tcp:22'], ['tcp:22', 'tcp:443', 'tcp:9090', 'udp:546']):
            with self.subTest(allow=allow), self.firewall(), self.assertRaisesRegex(guard.Refusal, 'differ'):
                guard.firewall_state({'platform': ORACLE, 'allow': allow})


class PolicyTests(unittest.TestCase):
    def test_port_validation_and_normalization(self):
        self.assertEqual(guard.allow_port('tcp:00022'), 'tcp:22')
        self.assertEqual(guard.allow_port('udp:65535'), 'udp:65535')
        for value in ('tcp:0', 'tcp:65536', 'tcp:22;id', '22', 'TCP:22', 'udp:-1'):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                guard.allow_port(value)

    def test_public_ipv4_ipv6_and_udp_preserved_but_loopback_excluded(self):
        text = ('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n'
                'tcp LISTEN 0 128 [::]:443 [::]:*\n'
                'udp UNCONN 0 0 192.0.2.1:53 0.0.0.0:*\n'
                'tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\n'
                'tcp LISTEN 0 128 [::1]:8080 [::]:*\n')
        self.assertEqual(guard.exposed_ports(text), ['tcp:22', 'tcp:443', 'udp:53'])

    def test_unknown_listener_format_is_not_silently_dropped(self):
        for text in ('mystery\n', 'tcp LISTEN 0 128 example.com:22 *:*', 'udp UNCONN 0 0 *:domain *:*'):
            with self.assertRaises(guard.Refusal):
                guard.exposed_ports(text)

    def test_ufw_rules_survive_inventory(self):
        guard.firewall_inventory('*filter\n:INPUT DROP [0:0]\n:ufw-user-input - [0:0]\n'
                                 '-A INPUT -j ufw-user-input\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\nCOMMIT\n', 'ufw-')

    def test_docker_and_unmanaged_filtering_refused(self):
        examples = ('*filter\n:DOCKER - [0:0]\nCOMMIT',
                    '*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT',
                    '*nat\n-A POSTROUTING -j MASQUERADE\nCOMMIT',
                    '*filter\n:KUBE-SERVICES - [0:0]\nCOMMIT')
        for text in examples:
            with self.subTest(text=text), self.assertRaises(guard.Refusal):
                guard.firewall_inventory(text, 'ufw-')

    def test_hash_independent_of_dictionary_order(self):
        self.assertEqual(guard.digest({'a': 1, 'b': 2}), guard.digest({'b': 2, 'a': 1}))
        self.assertNotEqual(guard.digest({'a': 1}), guard.digest({'a': 2}))

    def test_state_identifier_rejects_traversal(self):
        for value in ('../other', 'a' * 23, 'A' * 24, '/etc/passwd'):
            with self.assertRaises(guard.Refusal):
                guard.transaction_path(value)

    def test_trusted_path_rejects_symlink_writable_and_nonroot(self):
        good_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        bad = (SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0),
               SimpleNamespace(st_mode=stat.S_IFREG | 0o666, st_uid=0),
               SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000))
        for info in bad:
            with patch.object(Path, 'lstat', side_effect=[good_dir, good_dir, info]), self.assertRaises(guard.Refusal):
                guard.trusted(Path('/safe/file'))

    def test_automatic_updates_are_security_only_without_reboot(self):
        text = guard.apt_text(UBUNTU)
        self.assertIn('#clear Unattended-Upgrade::Origins-Pattern;', text)
        self.assertIn('Allowed-Origins { "Ubuntu:noble-security"; };', text)
        self.assertNotIn('"Ubuntu:noble-updates"', text)
        self.assertIn('Automatic-Reboot "false"', text)
        self.assertIn('Automatic-Reboot-WithUsers "false"', text)
        # Debian's security suite is renamed at each release ("stable-security"), so match its codename.
        self.assertIn('Origins-Pattern { "origin=Debian,codename=trixie-security,label=Debian-Security"; };',
                      guard.apt_text(['debian', '13']))

    def test_plan_cli_requires_explicit_service_allowlist(self):
        with patch('sys.stderr'), self.assertRaises(SystemExit):
            guard.parser().parse_args(['plan'])
        arguments = guard.parser().parse_args(['apply', '--allow', 'tcp:22', '--approve', 'abc'])
        self.assertEqual(arguments.rollback_minutes, 5)


class AccessProofTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(guard, 'require_root'))
        self.stack.enter_context(patch.dict(os.environ, {'SUDO_USER': 'alice', 'SUDO_UID': '1000',
                                                        'SSH_CONNECTION': '198.51.100.8 54321 192.0.2.8 22'}, clear=True))
        self.stack.enter_context(patch.object(guard.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=1000)))
        self.stack.enter_context(patch.object(guard.os, 'getppid', return_value=30))
        self.stack.enter_context(patch.object(guard.time, 'time', return_value=200.0))
        self.stack.enter_context(patch.object(Path, 'read_text', autospec=True, side_effect=self.process_text))
        self.command = Mock(return_value=success())
        self.stack.enter_context(patch.object(guard, 'run', side_effect=lambda *args, **kwargs:
                                             success('10\n') if args[0] == 'systemctl' else self.command(*args, **kwargs)))

    session_comm = 'sshd'

    def process_text(self, path):
        contents = {'/proc/30/comm': 'sudo\n', '/proc/30/status': 'PPid:\t20\n',
                    '/proc/20/comm': self.session_comm + '\n', '/proc/20/status': 'PPid:\t10\n',
                    '/proc/10/comm': 'sshd\n', '/proc/10/status': 'PPid:\t1\n'}
        return contents[str(path)]

    @staticmethod
    def event(message='Accepted publickey for alice from 198.51.100.8 port 54321 ssh2: ED25519 SHA256:test', timestamp=150):
        return json.dumps({'MESSAGE': message, '__REALTIME_TIMESTAMP': str(timestamp * 1_000_000)}) + '\n'

    def test_recent_public_key_event_bound_to_current_session(self):
        self.command.return_value = success(self.event())
        proof = guard.prove_access(100, 'ssh.service')
        self.assertEqual((proof['uid'], proof['server_port'], proof['login_at']), (1000, 22, 150))

    def test_split_openssh_session_requires_its_own_journal_event(self):
        def journal(*args):
            return success(self.event() if args[-2:] == ('_PID=20', '_COMM=sshd-session') else '')

        self.session_comm = 'sshd-session'
        self.command.side_effect = journal
        self.assertEqual(guard.prove_access(100, 'ssh.service')['login_at'], 150)

    def test_password_login_wrong_source_and_stale_log_cannot_prove_access(self):
        events = (self.event('Accepted password for alice from 198.51.100.8 port 54321 ssh2'),
                  self.event('Accepted publickey for alice from 198.51.100.9 port 54321 ssh2: ED25519 key'),
                  self.event(timestamp=99), self.event(timestamp=201), '')
        for event in events:
            self.command.return_value = success(event)
            with self.subTest(event=event), self.assertRaises(guard.Refusal):
                guard.prove_access(100, 'ssh.service')

    def test_missing_journal_is_not_success(self):
        self.command.side_effect = guard.Refusal('journal unavailable')
        with self.assertRaises(guard.Refusal):
            guard.prove_access(100, 'ssh.service')

    def test_root_or_loopback_session_is_not_accepted(self):
        with patch.dict(os.environ, {'SUDO_UID': '0'}), self.assertRaises(guard.Refusal):
            guard.prove_access(100, 'ssh.service')
        with patch.dict(os.environ, {'SSH_CONNECTION': '127.0.0.1 54321 127.0.0.1 22'}), self.assertRaises(guard.Refusal):
            guard.prove_access(100, 'ssh.service')

    def test_invalid_server_endpoint_cannot_prove_access_even_with_matching_journal(self):
        self.command.return_value = success(self.event())
        for endpoint in ('::ffff:127.0.0.1 22', ':: 22', '192.0.2.8 0', '192.0.2.8 65536'):
            with self.subTest(endpoint=endpoint), patch.dict(
                    os.environ, {'SSH_CONNECTION': '198.51.100.8 54321 ' + endpoint}), self.assertRaises(guard.Refusal):
                guard.prove_access(100, 'ssh.service')

    def test_no_sshd_ancestry_is_refused_even_with_a_matching_log(self):
        self.command.return_value = success(self.event())
        with patch.object(guard.os, 'getppid', return_value=1), self.assertRaises(guard.Refusal):
            guard.prove_access(100, 'ssh.service')

    def test_unmanaged_sshd_cannot_prove_managed_service_access(self):
        with patch.object(guard, 'run', return_value=success('999\n')), self.assertRaises(guard.Refusal):
            guard.prove_access(100, 'ssh.service')


class RunningDaemonTests(unittest.TestCase):
    only = [guard.SSH_KEX]

    @staticmethod
    def kexinit(names, kind=20, banner=b'SSH-2.0-OpenSSH_10.0\r\n'):
        payload = bytes([kind]) + bytes(16) + len(names).to_bytes(4, 'big') + names + bytes(40)
        return banner + (len(payload) + 5).to_bytes(4, 'big') + b'\x04' + payload + bytes(4)

    @staticmethod
    def offer(reply):
        client, server = socket.socketpair()
        with server:
            server.sendall(reply)
            server.shutdown(socket.SHUT_WR)
            with patch.object(guard.socket, 'create_connection', return_value=client):
                return guard.ssh_kex_offer('127.0.0.1', 22)

    def test_offer_lists_real_key_exchanges_without_protocol_markers(self):
        names = b'gss-group14-sha256-x,mlkem768x25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com'
        self.assertEqual(self.offer(self.kexinit(names)), ['gss-group14-sha256-x', guard.SSH_KEX])

    def test_offer_rejects_anything_but_a_complete_ssh2_kexinit(self):
        good = self.kexinit(b'mlkem768x25519-sha256')
        for reply in (b'', b'HTTP/1.1 400 Bad Request\r\n\r\n', good[:40], bytes(600),
                      self.kexinit(b'mlkem768x25519-sha256', kind=21),
                      self.kexinit(b'mlkem768x25519-sha256', banner=b'SSH-1.5-old\r\n'),
                      self.kexinit(b'mlkem768\xff')):
            with self.subTest(reply=reply[:12]), self.assertRaises(ValueError):
                self.offer(reply)

    def running(self, offers, addresses=('0.0.0.0:22', '[::]:22'), wait=0, exact=True):
        with patch.object(guard, '_sshd_settings', return_value={'listenaddress': list(addresses)}), \
                patch.object(guard, 'ssh_kex_offer', side_effect=offers) as probe, patch.object(guard.time, 'sleep'):
            guard.validate_running(wait, exact)
        return [call.args for call in probe.call_args_list]

    def test_every_listen_address_must_offer_only_mlkem768(self):
        self.assertEqual(self.running([self.only, self.only]), [('127.0.0.1', 22), ('::1', 22)])
        self.running([self.only, ConnectionRefusedError()])
        for offers in ([self.only, self.only + ['curve25519-sha256']], [self.only, TimeoutError()],
                       [self.only, ValueError()], [ConnectionRefusedError(), ConnectionRefusedError()]):
            with self.subTest(offers=offers), self.assertRaisesRegex(guard.Refusal, 'ML-KEM-768'):
                self.running(offers)
        with self.assertRaisesRegex(guard.Refusal, 'ML-KEM-768'):
            self.running([], addresses=('0.0.0.0:22 rdomain blue',))

    def test_before_hardening_the_running_daemon_must_already_offer_mlkem768(self):
        mixed = ['curve25519-sha256', guard.SSH_KEX]
        self.running([mixed, self.only], exact=False)
        for offers in ([mixed, ['curve25519-sha256']], [mixed, TimeoutError()]):
            with self.subTest(offers=offers), self.assertRaisesRegex(guard.Refusal, 're-plan'):
                self.running(offers, exact=False)

    def test_reload_in_progress_is_retried_until_the_new_daemon_answers(self):
        stale = self.only + ['curve25519-sha256']
        calls = self.running([stale, ConnectionRefusedError(), self.only], addresses=('203.0.113.5:22',), wait=10)
        self.assertEqual(calls, [('203.0.113.5', 22)] * 3)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.plan = {'digest': 'approved', 'platform': UBUNTU, 'allow': ['tcp:22'], 'ssh_port': 22, 'files': {},
                     'firewall_active': True, 'firewall': {}, 'update_inputs': {}, 'listeners': ['tcp:22']}
        self.state = {'version': 1, 'id': 'a' * 24, 'status': 'awaiting_access', 'created_at': 100,
                      'plan': self.plan, 'proof': {'verified_at': 190, 'uid': 1000},
                      'deadline': 500, 'changed_at': 180, 'applied_files': {}, 'applied_firewall': {}}
        self.stack.enter_context(patch.object(guard, 'locked', side_effect=contextlib.nullcontext))
        self.stack.enter_context(patch.object(guard, 'preflight', return_value=self.plan))
        self.stack.enter_context(patch.object(guard, 'load_state', side_effect=lambda *args: self.state))
        self.saved = []
        self.stack.enter_context(patch.object(guard, 'save_state', side_effect=lambda state: self.saved.append(copy.deepcopy(state))))
        self.stack.enter_context(patch.object(guard.time, 'time', return_value=200))
        self.stack.enter_context(patch.object(guard, 'snapshot', return_value={}))
        self.commands = self.stack.enter_context(patch.object(guard, 'run', return_value=success('tcp LISTEN 0 128 *:22 *:*')))
        self.live = self.stack.enter_context(patch.object(guard, 'firewall_snapshot', return_value={}))
        self.arm = self.stack.enter_context(patch.object(guard, 'arm_rollback'))
        self.change = self.stack.enter_context(patch.object(guard, 'change_configuration'))
        self.restore = self.stack.enter_context(patch.object(guard, 'restore_configuration'))
        self.disarm = self.stack.enter_context(patch.object(guard, 'disarm_rollback'))
        self.stack.enter_context(patch.object(guard, 'validate_effective'))
        self.stack.enter_context(patch.object(guard, 'validate_running'))
        self.backups = self.stack.enter_context(patch.object(guard, 'validate_backups'))
        self.firewall = self.stack.enter_context(patch.object(guard, 'firewall_state', return_value={}))
        self.prove = self.stack.enter_context(patch.object(guard, 'prove_access', return_value={'uid': 1000, 'server_port': 22}))

    def test_approval_mismatch_changes_nothing(self):
        with self.assertRaises(guard.Refusal):
            guard.apply_plan(['tcp:22'], 'stale', 5)
        self.assertEqual(self.saved, [])
        self.change.assert_not_called()
        self.arm.assert_not_called()

    def test_unproved_preparation_never_arms_or_changes_configuration(self):
        self.state.pop('proof')
        result = guard.apply_plan(['tcp:22'], 'approved', 5)
        self.assertEqual(result['status'], 'awaiting_access')
        self.assertFalse(result['changed'])
        self.change.assert_not_called()
        self.arm.assert_not_called()

    def test_expired_proof_requires_another_new_connection(self):
        self.state['proof']['verified_at'] = -1000
        with self.assertRaises(guard.Refusal):
            guard.apply_plan(['tcp:22'], 'approved', 5)
        self.assertNotIn('proof', self.state)
        self.assertEqual(self.state['created_at'], 200)
        self.change.assert_not_called()

    def test_rollback_is_armed_before_any_change(self):
        events = []
        self.arm.side_effect = lambda state: events.append(('armed', state['status']))
        self.change.side_effect = lambda state: events.append(('changed', state['status']))
        result = guard.apply_plan(['tcp:22'], 'approved', 5)
        self.assertEqual(events, [('armed', 'arming'), ('changed', 'applying')])
        self.assertEqual(result['status'], 'applied')
        self.assertEqual(result['rollback_at'], 500)
        self.disarm.assert_not_called()

    def test_timer_failure_prevents_changes(self):
        self.arm.side_effect = guard.Refusal('timer failed')
        with self.assertRaises(guard.Refusal):
            guard.apply_plan(['tcp:22'], 'approved', 5)
        self.change.assert_not_called()
        self.assertEqual(self.state['status'], 'rolled_back')
        self.restore.assert_not_called()
        self.disarm.assert_called_once()

    def test_change_failure_restores_before_disarming(self):
        events = []
        self.change.side_effect = guard.Refusal('ufw failed')
        self.restore.side_effect = lambda state: events.append('restored')
        self.disarm.side_effect = lambda state: events.append('disarmed')
        with self.assertRaisesRegex(guard.Refusal, 'rolled back'):
            guard.apply_plan(['tcp:22'], 'approved', 5)
        self.assertEqual(events, ['restored', 'disarmed'])
        self.assertEqual(self.state['status'], 'rolled_back')

    def test_restore_failure_retains_retry_and_does_not_claim_success(self):
        self.state['status'] = 'applied'
        self.restore.side_effect = guard.Refusal('bad backup')
        with self.assertRaisesRegex(guard.Refusal, 'console'):
            guard.rollback_locked(self.state)
        self.assertEqual(self.state['status'], 'rollback_failed')
        self.disarm.assert_not_called()

    def test_confirm_requires_post_change_proof(self):
        self.state['status'] = 'applied'
        self.prove.side_effect = guard.Refusal('old connection')
        with self.assertRaises(guard.Refusal):
            guard.confirm(self.state['id'])
        self.assertEqual(self.state['status'], 'applied')
        self.disarm.assert_not_called()

    def test_wrong_sudo_user_cannot_confirm(self):
        self.state['status'] = 'applied'
        self.prove.return_value = {'uid': 1001, 'server_port': 22}
        with self.assertRaises(guard.Refusal):
            guard.confirm(self.state['id'])
        self.disarm.assert_not_called()

    def test_expired_confirmation_restores_instead_of_committing(self):
        self.state['status'] = 'applied'
        self.state['deadline'] = 199
        with self.assertRaisesRegex(guard.Refusal, 'elapsed'):
            guard.confirm(self.state['id'])
        self.assertEqual(self.state['status'], 'rolled_back')
        self.restore.assert_called_once()
        self.prove.assert_not_called()

    def test_confirm_saves_terminal_state_before_disarming(self):
        self.state['status'] = 'applied'
        self.disarm.side_effect = lambda state: self.assertEqual(self.saved[-1]['status'], 'confirmed')
        self.assertEqual(guard.confirm(self.state['id'])['status'], 'confirmed')

    def test_external_edit_leaves_rollback_armed(self):
        self.state['status'] = 'applied'
        with patch.object(guard, 'snapshot', return_value={'changed': True}), self.assertRaises(guard.Refusal):
            guard.confirm(self.state['id'])
        self.disarm.assert_not_called()

    def test_terminal_transaction_never_restores_again(self):
        for status in ('confirmed', 'rolled_back'):
            self.state['status'] = status
            self.assertEqual(guard.rollback_locked(self.state)['status'], status)
        self.restore.assert_not_called()


    def test_backup_corruption_blocks_apply_before_timer_or_changes(self):
        self.backups.side_effect = guard.Refusal('Corrupt backup')
        with self.assertRaisesRegex(guard.Refusal, 'Corrupt backup'):
            guard.apply_plan(['tcp:22'], 'approved', 5)
        self.arm.assert_not_called()
        self.change.assert_not_called()
        self.restore.assert_not_called()

    def test_drift_before_and_during_arming_never_restores_or_overwrites(self):
        for snapshots in ([{'drift': True}], [{}, {'drift': True}]):
            self.state['status'] = 'awaiting_access'
            with patch.object(guard, 'snapshot', side_effect=snapshots), self.assertRaises(guard.Refusal):
                guard.apply_plan(['tcp:22'], 'approved', 5)
            self.change.assert_not_called()
            self.restore.assert_not_called()

    def test_runtime_drift_aborts_without_overwriting_external_changes(self):
        for key, changed in (('firewall', {'ip6tables-save': ['changed']}),
                             ('update_inputs', {'changed': True}), ('listeners', ['tcp:22', 'tcp:443'])):
            self.state['status'] = 'awaiting_access'
            with self.subTest(key=key), patch.dict(self.plan, {key: changed}), self.assertRaisesRegex(
                    guard.Refusal, 'changed while arming'):
                guard.apply_plan(['tcp:22'], 'approved', 5)
            self.assertEqual(self.state['status'], 'rolled_back')
            self.change.assert_not_called()
            self.restore.assert_not_called()

    def test_proof_expires_while_arming(self):
        self.state['proof']['verified_at'] = -399
        self.arm.side_effect = lambda state: setattr(guard.time.time, 'return_value', 202)
        with self.assertRaisesRegex(guard.Refusal, 'proof expired'):
            guard.apply_plan(['tcp:22'], 'approved', 5)
        self.change.assert_not_called()
        self.restore.assert_not_called()

    def test_deadline_during_final_checks_restores_instead_of_reporting_applied(self):
        self.firewall.side_effect = lambda plan: setattr(guard.time.time, 'return_value', 500)
        with self.assertRaisesRegex(guard.Refusal, 'deadline elapsed'):
            guard.apply_plan(['tcp:22'], 'approved', 5)
        self.restore.assert_called_once()
        self.assertEqual(self.saved[-1]['status'], 'rolled_back')

    def test_interrupt_during_apply_immediately_restores(self):
        self.change.side_effect = KeyboardInterrupt()
        with self.assertRaisesRegex(guard.Refusal, 'rolled back'):
            guard.apply_plan(['tcp:22'], 'approved', 5)
        self.restore.assert_called_once()
        self.assertEqual(self.state['status'], 'rolled_back')

    def test_interrupted_restore_retains_retry_and_reports_failure(self):
        self.state['status'] = 'applied'
        self.restore.side_effect = KeyboardInterrupt()
        with self.assertRaisesRegex(guard.Refusal, 'console'):
            guard.rollback_locked(self.state)
        self.assertEqual(self.state['status'], 'rollback_failed')
        self.disarm.assert_not_called()

    def test_scheduled_rollback_of_arming_never_restores(self):
        self.state['status'] = 'arming'
        result = guard.rollback_locked(self.state)
        self.assertFalse(result['changed'])
        self.restore.assert_not_called()

    def test_live_firewall_drift_prevents_confirmation(self):
        self.state['status'] = 'applied'
        self.firewall.return_value = {'ip6tables-save': ['changed']}
        with self.assertRaisesRegex(guard.Refusal, 'Live firewall changed'):
            guard.confirm(self.state['id'])
        self.disarm.assert_not_called()
        self.assertEqual(self.state['status'], 'applied')


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.state_dir = self.root / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.units = self.root / 'units'
        self.units.mkdir()
        self.ssh_dir = self.root / 'ssh.d'
        self.ssh_dir.mkdir()
        self.ssh = self.root / 'sshd_config'
        self.ssh.write_text('Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n')
        self.drop = self.ssh_dir / '00-vpsguard.conf'
        self.original = self.ssh_dir / '50-original.conf'
        self.original.write_text('PasswordAuthentication yes\n')
        self.apt = self.root / 'apt-drop'
        for name, value in (('STATE', self.state_dir), ('UNITS', self.units), ('SSH_MAIN', self.ssh),
                            ('SSH_DIR', self.ssh_dir), ('SSH_DROP', self.drop), ('APT_DROP', self.apt),
                            ('UFW_DIR', self.root / 'ufw'), ('UFW_DEFAULT', self.root / 'ufw-default')):
            self.stack.enter_context(patch.object(guard, name, value))
        # Ownership checks are covered independently; sandbox files belong to the test user.
        self.stack.enter_context(patch.object(guard, 'trusted', side_effect=lambda path, directory=False: Path(path).exists()))
        self.stack.enter_context(patch.object(guard, 'run', return_value=success('Status: active\n')))
        self.stack.enter_context(patch.object(guard, 'firewall_snapshot', return_value={}))
        self.state = {'id': 'b' * 24, 'version': 1, 'status': 'applied', 'deadline': 2_000_000_000,
                      'plan': {'platform': UBUNTU, 'files': self.snapshot(), 'firewall_active': True, 'firewall': {}}}
        self.state['plan']['digest'] = guard.digest(self.state['plan'])
        guard.backup(self.state['plan'], self.state['id'])

    @staticmethod
    def snapshot():
        return guard.snapshot(guard.targets(UBUNTU))

    def test_backup_refuses_changed_bytes_and_new_files(self):
        self.original.write_text('drift\n')
        with self.assertRaisesRegex(guard.Refusal, 'changed during backup'):
            guard.backup(self.state['plan'], 'c' * 24)
        self.original.write_text('PasswordAuthentication yes\n')
        self.drop.write_text('new configuration\n')
        with self.assertRaisesRegex(guard.Refusal, 'changed during backup'):
            guard.backup(self.state['plan'], 'd' * 24)

    def test_partial_manifest_cannot_delete_original_files(self):
        del self.state['plan']['files'][str(self.original)]
        self.original.write_text('live change\n')
        with self.assertRaisesRegex(guard.Refusal, 'Corrupt backup plan'):
            guard.restore_configuration(self.state)
        self.assertEqual(self.original.read_text(), 'live change\n')

    def test_manifest_path_traversal_refused_before_restore(self):
        name = str(self.ssh_dir) + '/../outside'
        self.state['plan']['files'][name] = {'kind': 'absent'}
        self.state['plan'].pop('digest')
        self.state['plan']['digest'] = guard.digest(self.state['plan'])
        with self.assertRaisesRegex(guard.Refusal, 'Invalid backup manifest'):
            guard.restore_configuration(self.state)

    def test_corrupt_state_is_refused_without_restoring(self):
        path = guard.transaction_path(self.state['id']) / 'state.json'
        malformed = ['[]', '{', json.dumps(dict(self.state, status='unknown'))]
        for value in malformed:
            path.write_text(value)
            with self.subTest(value=value), self.assertRaises(guard.Refusal):
                guard.load_state(self.state['id'])

    def test_recovery_drift_and_fsync_failure_never_report_success(self):
        with patch.object(guard.os, 'chown'), patch.object(guard, 'snapshot', side_effect=[
                self.state['plan']['files'], {}]), self.assertRaisesRegex(guard.Refusal, 'differs'):
            guard.restore_configuration(self.state)
        with patch.object(guard.os, 'fsync', side_effect=OSError('disk failure')), self.assertRaises(OSError):
            guard.restore_configuration(self.state)

    def test_recovery_runtime_drift_never_reports_success(self):
        with patch.object(guard.os, 'chown'), patch.object(guard, 'firewall_snapshot', return_value={
                'ip6tables-save': ['changed']}), self.assertRaisesRegex(guard.Refusal, 'Restored live firewall'):
            guard.restore_configuration(self.state)

    def test_backup_detects_corruption_before_any_restore_write(self):
        name = str(self.original)
        backup = guard.transaction_path(self.state['id']) / 'backup' / hashlib.sha256(name.encode()).hexdigest()
        backup.write_bytes(b'corrupt')
        self.original.write_text('live change\n')
        with self.assertRaisesRegex(guard.Refusal, 'Corrupt backup'):
            guard.restore_configuration(self.state)
        self.assertEqual(self.original.read_text(), 'live change\n')

    def test_restore_recovers_original_and_removes_new_dropins(self):
        self.original.write_text('changed\n')
        self.drop.write_text(guard.SSH_TEXT)
        self.apt.write_text(guard.apt_text(UBUNTU))
        with patch.object(guard.os, 'chown'):
            guard.restore_configuration(self.state)
        self.assertEqual(self.original.read_text(), 'PasswordAuthentication yes\n')
        self.assertFalse(self.drop.exists())
        self.assertFalse(self.apt.exists())
        self.assertEqual(self.snapshot(), self.state['plan']['files'])

    def test_durable_state_is_atomic_and_private(self):
        guard.save_state(self.state)
        loaded = guard.load_state(self.state['id'])
        self.assertEqual(loaded, self.state)
        path = guard.transaction_path(self.state['id']) / 'state.json'
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(list(path.parent.glob('.state.json.*')))

    def test_runner_is_a_private_independent_copy(self):
        runner = guard.transaction_path(self.state['id']) / 'runner.py'
        self.assertEqual(runner.read_bytes(), Path(guard.__file__).read_bytes())
        self.assertEqual(stat.S_IMODE(runner.stat().st_mode), 0o600)

    def test_altered_recovery_runner_blocks_timer_installation(self):
        (guard.transaction_path(self.state['id']) / 'runner.py').write_bytes(b'')
        with self.assertRaisesRegex(guard.Refusal, 'runner'):
            guard.arm_rollback(self.state)
        self.assertFalse(list(self.units.iterdir()))

    def test_unscheduled_timer_blocks_apply(self):
        for value in ('', 'n/a', '0', 'infinity'):
            with self.subTest(value=value), patch.object(guard, 'run', return_value=success(value)), self.assertRaisesRegex(
                    guard.Refusal, 'no scheduled deadline'):
                guard.arm_rollback(self.state)

    def test_equals_syntax_cannot_hide_ssh_overrides(self):
        for directive in ('Match=User alice', 'Include=/other.conf'):
            self.original.write_text(directive)
            with self.subTest(directive=directive), self.assertRaisesRegex(guard.Refusal, 'unsupported'):
                guard.ssh_configuration()

    def test_preflight_requires_mlkem768_to_be_available_for_access_test(self):
        auth = 'Port 22\nPubkeyAuthentication yes\nAuthenticationMethods any\n'
        for extra in ('', 'KexAlgorithms sntrup761x25519-sha512\n',
                      'KexAlgorithms mlkem768x25519-sha256-other\n',
                      'KexAlgorithms mlkem768x25519-sha256\nGSSAPIKeyExchange yes\n'):
            with self.subTest(extra=extra), patch.object(guard, 'run', return_value=success(auth + extra)), \
                    self.assertRaisesRegex(guard.Refusal, 'ML-KEM-768'):
                guard.ssh_configuration()
            self.assertFalse(self.drop.exists())
        mixed = auth + 'KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n'
        with patch.object(guard, 'run', return_value=success(mixed)):
            self.assertEqual(guard.ssh_configuration()['port'], ['22'])

    def test_apply_writes_only_mlkem768_and_refuses_effective_fallback_before_reload(self):
        self.state['plan']['allow'] = ['tcp:22']
        auth = ('PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
                'PubkeyAuthentication yes\nAuthenticationMethods publickey\n')
        for extra in ('', 'KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n',
                      'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n'):
            with self.subTest(extra=extra), patch.object(guard, 'run', return_value=success(auth + extra)) as run, \
                    self.assertRaisesRegex(guard.Refusal, 'kexalgorithms'):
                guard.change_configuration(self.state)
            self.assertIn('KexAlgorithms mlkem768x25519-sha256', self.drop.read_text().splitlines())
            self.assertFalse(any(call.args[0] in ('ufw', 'systemctl') for call in run.call_args_list))

    def test_apply_refuses_an_effective_cipher_or_mac_fallback_before_reload(self):
        self.state['plan']['allow'] = ['tcp:22']
        for key, weak in (('ciphers', 'aes128-ctr'), ('macs', 'hmac-sha1')):
            effective = ''.join(f'{line},{weak}\n' if line.startswith(key) else line + '\n'
                                for line in guard.SSH_TEXT.lower().splitlines())
            with self.subTest(key=key), patch.object(guard, 'run', return_value=success(effective)) as run, \
                    self.assertRaisesRegex(guard.Refusal, key):
                guard.change_configuration(self.state)
            self.assertIn('Ciphers aes256-gcm@openssh.com', self.drop.read_text().splitlines())
            self.assertFalse(any(call.args[0] in ('ufw', 'systemctl') for call in run.call_args_list))

    def test_oracle_apply_adds_only_missing_ports_and_reloads_sshd(self):
        automatic = self.root / 'automatic.conf'
        automatic.write_text('[commands]\napply_updates = no\n[emitters]\nemit_via = motd\n')
        self.state['plan'].update({'platform': ORACLE, 'allow': ['tcp:22', 'tcp:443'],
                                   'files': {str(automatic): {'kind': 'file', 'mode': 0o644}},
                                   'firewall': {'zone': 'public', 'open': ['tcp:22']}})
        effective = guard.SSH_TEXT.lower()
        with patch.object(guard, 'DNF_AUTOMATIC', automatic), patch.object(guard, 'validate_running'), \
                patch.object(guard, 'run', return_value=success(effective)) as run:
            guard.change_configuration(self.state)
        changes = [call.args for call in run.call_args_list if call.args[0] != 'sshd']
        self.assertEqual(changes, [('firewall-cmd', '--permanent', '--zone=public', '--add-port=443/tcp'),
                                   ('firewall-cmd', '--reload'), ('systemctl', 'reload', 'sshd.service'),
                                   ('systemctl', 'is-active', '--quiet', 'sshd.service')])
        self.assertIn('upgrade_type = security', automatic.read_text())
        self.assertIn('emit_via = motd', automatic.read_text())
        self.assertEqual(stat.S_IMODE(automatic.stat().st_mode), 0o644)

    def test_only_a_dropin_may_include_the_system_crypto_policy(self):
        auth = 'Port 22\nPubkeyAuthentication yes\nAuthenticationMethods any\nKexAlgorithms mlkem768x25519-sha256\n'
        self.original.write_text(guard.CRYPTO_INCLUDE + '\n')
        with patch.object(guard, 'run', return_value=success(auth)):
            guard.ssh_configuration()
        self.original.write_text('Include /etc/crypto-policies/back-ends/other.config\n')
        with self.assertRaisesRegex(guard.Refusal, 'unsupported'):
            guard.ssh_configuration()
        self.original.write_text('')
        self.ssh.write_text('Include /etc/ssh/sshd_config.d/*.conf\n' + guard.CRYPTO_INCLUDE + '\n')
        with self.assertRaisesRegex(guard.Refusal, 'unsupported'):
            guard.ssh_configuration()

    def test_expired_apply_stops_before_more_firewall_changes(self):
        self.state['plan']['allow'] = ['tcp:22', 'tcp:443']
        self.state['deadline'] = 500
        with patch.object(guard, 'validate_effective'), patch.object(guard.time, 'time', side_effect=[499, 500]), \
                patch.object(guard, 'run') as command, self.assertRaisesRegex(guard.Refusal, 'deadline elapsed'):
            guard.change_configuration(self.state)
        command.assert_called_once_with('ufw', 'allow', '22/tcp')

    def test_timer_persists_and_uses_backup_runner_not_original_source(self):
        with patch.object(guard, 'run', return_value=success('2033-05-18 03:33:20 UTC')):
            guard.arm_rollback(self.state)
        name = guard.unit_name(self.state)
        timer = (self.units / (name + '.timer')).read_text()
        service = (self.units / (name + '.service')).read_text()
        self.assertIn('Persistent=true', timer)
        self.assertIn('OnCalendar=', timer)
        self.assertIn(str(guard.transaction_path(self.state['id']) / 'runner.py'), service)
        self.assertNotIn(guard.__file__, service)
        self.assertIn('Restart=on-failure', service)

    def test_lock_excludes_concurrent_mutation(self):
        with patch.object(guard, 'require_root'):
            with guard.locked():
                with self.assertRaisesRegex(guard.Refusal, 'Another vpsguard'):
                    with guard.locked():
                        self.fail('second lock acquired')


if __name__ == '__main__':
    unittest.main()
