#!/usr/bin/env python3
"""Real signed gateway activation, confined to disposable routed namespaces."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time

from common import Error, write_json


def assert_probe(expected, code, body, address, before, after, denied_before=0, denied_after=0):
    if expected == 'allow':
        if code != 0 or body.strip() != address or after <= before:
            raise Error('approved gateway request did not reach its controlled endpoint')
    elif code not in (7, 28) or after != before or denied_after <= denied_before:
        raise Error('gateway denial requires connection failure, unchanged endpoint count, and increased drop counters')


def rules(text):
    return '\n'.join(line for line in text.splitlines() if line and not line.startswith('#'))


def drop_count(text):
    return sum(int(match.group(1)) for line in text.splitlines()
               if ('-j DROP' in line or '-j REJECT' in line)
               for match in [re.match(r'\[(\d+):\d+\]', line)] if match)


class Gateway:
    def __init__(self, repo, state, output, image, broken=False):
        self.repo, self.state, self.image = repo, state, image
        self.output = output / ('gateway-quarantine' if broken else 'gateway')
        self.output.mkdir(mode=0o700)
        self.id = 'nm' + secrets.token_hex(5)
        self.gateway, self.endpoint = self.id + 'g', self.id + 'e'
        self.client = self.id + '-client'
        self.root = '/var/lib/nosh-matrix-gateway/' + self.id
        self.unit = self.id + '-dns.service'
        self.policy = state / self.id
        self.policy.mkdir(mode=0o700)
        self.fixture = self.policy / 'fixture'
        self.fixture.mkdir(mode=0o700)
        self.harness = Path(__file__).resolve().parents[1]
        self.server = None
        self.server_log = None
        self.created_namespaces = []
        self.broken = broken
        self.sequence = 0
        self.checks = []

    def run(self, argv, allowed=(0,), root=False):
        command = ['sudo', '-n', *map(str, argv)] if root else list(map(str, argv))
        self.sequence += 1
        try:
            result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        except (OSError, subprocess.SubprocessError) as error:
            write_json(self.output / f'{self.sequence:03d}.json', {'command': command, 'error': str(error)})
            raise Error(f'gateway command could not finish: {command[0]}: {error}') from error
        write_json(self.output / f'{self.sequence:03d}.json',
                   {'command': command, 'exitCode': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr})
        if result.returncode not in allowed:
            raise Error(f'gateway command failed ({result.returncode}): {command[0]}: {result.stderr[-1500:]}')
        return result

    def ip(self, *args):
        return self.run(['ip', *args], root=True)

    def gw(self, *args, allowed=(0,)):
        return self.run(['ip', 'netns', 'exec', self.gateway, *args], allowed, root=True)

    def tooling(self, *args):
        return self.run(['docker', 'run', '--rm', '--pull', 'never', '--network', 'none',
                         '--user', f'{os.getuid()}:{os.getgid()}', '--read-only', '--cap-drop', 'ALL',
                         '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp',
                         '--mount', f'type=bind,src={self.harness},dst=/harness,readonly',
                         '--mount', f'type=bind,src={self.state}/policy,dst=/runtime,readonly',
                         '--mount', f'type=bind,src={self.policy},dst=/policy',
                         '--entrypoint', '/usr/local/bin/node', self.image, *args])

    def cli(self, *args):
        return self.tooling('/app/scripts/nosh-guard.mjs', *args)

    def actuator(self, action, allowed=(0,), tampered=False):
        args = ['/opt/notty/bin/nosh-gateway', action, '--trust', self.root + '/trust.json']
        if action != 'status':
            args += ['--policy', self.root + ('/tampered' if tampered else '/projected'),
                     '--approval', self.root + '/approval/approval-envelope.dsse.json',
                     '--grant', self.root + '/grant/gateway-grant.dsse.json']
        if action == 'apply':
            args.append('--yes')
        return self.gw(*args, allowed=allowed)

    def setup(self):
        self.run(['install', '-d', '-m', '0700', self.root], root=True)
        for namespace in (self.gateway, self.endpoint):
            self.ip('netns', 'add', namespace)
            self.created_namespaces.append(namespace)
            self.ip('-n', namespace, 'link', 'set', 'lo', 'up')
        self.run(['docker', 'run', '-d', '--network', 'none', '--cap-drop', 'ALL',
                  '--security-opt', 'no-new-privileges:true', '--name', self.client,
                  '--label', 'io.notty.profile-matrix.gateway=' + self.id,
                  self.image, '/bin/sh', '-c', 'while sleep 3600; do :; done'])
        pid = self.run(['docker', 'inspect', '--format', '{{.State.Pid}}', self.client]).stdout.strip()
        if not pid.isdigit() or int(pid) <= 1:
            raise Error('invalid gateway workload PID')
        # No host routes or firewall changes: create both veth pairs inside the gateway.
        self.ip('-n', self.gateway, 'link', 'add', 'inside0', 'type', 'veth', 'peer', 'name', 'client0')
        self.ip('-n', self.gateway, 'link', 'set', 'client0', 'netns', pid)
        self.ip('-n', self.gateway, 'addr', 'add', '10.231.0.1/30', 'dev', 'inside0')
        self.ip('-n', self.gateway, 'link', 'set', 'inside0', 'up')
        for args in [('link', 'set', 'client0', 'up'), ('addr', 'add', '10.231.0.2/30', 'dev', 'client0'),
                     ('route', 'add', 'default', 'via', '10.231.0.1')]:
            self.run(['nsenter', '-t', pid, '-n', 'ip', *args], root=True)
        self.run(['nsenter', '-t', pid, '-n', 'sysctl', '-w', 'net.ipv6.conf.all.disable_ipv6=1'], root=True)
        self.ip('-n', self.gateway, 'link', 'add', 'uplink0', 'type', 'veth', 'peer', 'name', 'server0')
        self.ip('-n', self.gateway, 'link', 'set', 'server0', 'netns', self.endpoint)
        for namespace, interface, address in [(self.gateway, 'uplink0', '198.18.0.254/24'),
                                               (self.endpoint, 'server0', '198.18.0.1/24'),
                                               (self.endpoint, 'server0', '198.18.0.2/32')]:
            self.ip('-n', namespace, 'addr', 'add', address, 'dev', interface)
            self.ip('-n', namespace, 'link', 'set', interface, 'up')
        self.ip('-n', self.endpoint, 'route', 'add', 'default', 'via', '198.18.0.254')
        self.gw('sysctl', '-w', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.disable_ipv6=1')
        # Verify actual kernel operations before claiming compiler capabilities.
        self.gw('/usr/sbin/iptables-nft', '-t', 'mangle', '-N', 'matrix_probe')
        self.gw('/usr/sbin/iptables-nft', '-t', 'mangle', '-A', 'matrix_probe', '-j', 'CONNMARK', '--save-mark')
        self.gw('/usr/sbin/iptables-nft', '-t', 'mangle', '-F', 'matrix_probe')
        self.gw('/usr/sbin/iptables-nft', '-t', 'mangle', '-X', 'matrix_probe')
        self.gw('/usr/sbin/ipset', 'create', 'matrix_probe', 'hash:ip', 'timeout', '60')
        self.gw('/usr/sbin/ipset', 'destroy', 'matrix_probe')
        self.gw('/usr/sbin/conntrack', '-L')
        features = self.gw('/usr/sbin/dnsmasq', '--version').stdout
        if not re.search(r'(?<!no-)\bipset\b', features) or not re.search(r'(?<!no-)\bconntrack\b', features):
            raise Error('dnsmasq lacks required ipset/conntrack support', 2)
        self.server_log = open(self.output / 'upstream.log', 'ab')
        self.server = subprocess.Popen(['sudo', '-n', 'ip', 'netns', 'exec', self.endpoint,
                                        'runuser', '-u', 'noshqemu', '--', 'python3',
                                        str(self.harness / 'profile-matrix/gateway-fixture.py'), str(self.fixture)],
                                       start_new_session=True, stdout=self.server_log, stderr=self.server_log)
        for _ in range(100):
            if (self.fixture / 'ready').exists():
                break
            if self.server.poll() is not None:
                raise Error('gateway upstream fixture exited')
            time.sleep(0.1)
        else:
            raise Error('gateway upstream fixture did not become ready')

    def prepare_policy(self):
        context = {'networkName': self.id, 'sourceIpv4': '10.231.0.2', 'gatewayIpv4': '10.231.0.1',
                   'uplinkInterface': 'uplink0', 'internalInterfaces': ['inside0'],
                   'upstreamServers': ['198.18.0.1'], 'iptablesVariant': 'nft',
                   'capabilities': dict.fromkeys(['connmarkAllowlist', 'conntrack', 'dnsmasqIpSet',
                       'exclusiveFirewallOwnership', 'ipset', 'iptablesRestore', 'managedDnsExclusive', 'strictSourceMarking'], True)}
        write_json(self.policy / 'context.json', context)
        projection = json.loads(self.cli('policy', 'project', '--bundle', '/runtime/review',
            '--decisions', '/runtime/decisions.json', '--target', 'gateway-iptables', '--context', '/policy/context.json',
            '--output', '/policy/projected').stdout)
        if projection.get('activationEligible') is not True:
            raise Error('gateway projection is not activation eligible')
        for role in ('review-key', 'deployment-key'):
            self.cli('review', 'keygen', '--output', '/policy/' + role)
        self.tooling('/harness/profile-matrix/gateway-trust.mjs', '/policy', self.root, self.unit, self.id)
        trust = json.loads((self.policy / 'trust.json').read_text())
        self.cli('review', 'approve', '--bundle', '/runtime/review', '--decisions', '/runtime/decisions.json',
                 '--policy', '/policy/projected', '--reviewer', 'profile-matrix', '--audience', self.id,
                 '--key', '/policy/review-key/private.pem', '--confirmation', projection['targetReviewSetDigest'],
                 '--output', '/policy/approval')
        self.cli('gateway', 'grant', '--policy', '/policy/projected', '--approval', '/policy/approval/approval-envelope.dsse.json',
                 '--review-key', '/policy/review-key/public.pem', '--deployment-key', '/policy/deployment-key/private.pem',
                 '--audience', self.id, '--target-binding-digest', trust['targetBindingDigest'],
                 '--active-grant-set-digest', trust['activeGrantSetDigest'], '--ttl-seconds', '3600', '--output', '/policy/grant')
        for entry in ('projected', 'approval', 'grant', 'trust.json'):
            self.run(['cp', '-r', self.policy / entry, self.root + '/' + entry], root=True)
        self.run(['chown', '-R', 'root:root', self.root], root=True)
        self.run(['find', self.root, '-type', 'd', '-exec', 'chmod', '0700', '{}', '+'], root=True)
        self.run(['find', self.root, '-type', 'f', '-exec', 'chmod', '0600', '{}', '+'], root=True)
        unit = ('[Unit]\nDescription=Disposable matrix DNS\n[Service]\nType=simple\n'
                f'NetworkNamespacePath=/run/netns/{self.gateway}\n'
                + ('ExecStartPre=/usr/bin/false\n' if self.broken else '')
                + f'ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file={self.root}/dnsmasq.conf --user=root --group=root\n')
        (self.policy / 'dns.service').write_text(unit)
        self.run(['install', '-m', '0644', self.policy / 'dns.service', '/run/systemd/system/' + self.unit], root=True)
        self.run(['systemctl', 'daemon-reload'], root=True)

    def probe(self, address, expected, port=18080, nat=False):
        before = json.loads((self.fixture / 'counts.json').read_text())[f'{address}:{port}']['count']
        denied_before = drop_count(self.gw('/usr/sbin/iptables-nft-save', '-c').stdout)
        result = self.run(['docker', 'exec', self.client, 'curl', '--noproxy', '*', '--silent', '--show-error',
                           '--fail', '--connect-timeout', '3', '--max-time', '5', f'http://{address}:{port}/'],
                          allowed=(0, 7, 28))
        after = json.loads((self.fixture / 'counts.json').read_text())[f'{address}:{port}']
        denied_after = drop_count(self.gw('/usr/sbin/iptables-nft-save', '-c').stdout)
        assert_probe(expected, result.returncode, result.stdout, address, before, after['count'], denied_before, denied_after)
        if nat and after['source'] != '198.18.0.254':
            raise Error('upstream did not observe gateway NAT source')
        self.checks.append({'endpoint': address, 'port': port, 'expected': expected, 'before': before,
                            'after': after, 'dropBefore': denied_before, 'dropAfter': denied_after})
        write_json(self.output / 'probes.json', self.checks)

    def exercise(self):
        self.setup()
        for address, port in [('198.18.0.1', 18080), ('198.18.0.2', 18080), ('198.18.0.1', 18081)]:
            self.probe(address, 'allow', port)
        self.prepare_policy()
        self.actuator('verify')
        self.actuator('diff', allowed=(2,))  # A verified initial diff reports changes.
        if self.broken:
            self.actuator('apply', allowed=(1, 2))
            status = json.loads(self.actuator('status', allowed=(2,)).stdout)
            if status.get('status') != 'quarantine-retained':
                raise Error('failed apply did not retain source quarantine')
            self.probe('198.18.0.1', 'deny')
            self.probe('198.18.0.2', 'deny')
        else:
            self.run(['cp', '-r', self.root + '/projected', self.root + '/tampered'], root=True)
            self.run(['truncate', '-s', '0', self.root + '/tampered/rendered/iptables-restore.v4'], root=True)
            before = rules(self.gw('/usr/sbin/iptables-nft-save').stdout)
            invalid = self.actuator('apply', allowed=(1, 2), tampered=True)
            if not re.search('hash|digest|match|size', invalid.stderr, re.I):
                raise Error('tampered leaf failed for an unrelated reason')
            if rules(self.gw('/usr/sbin/iptables-nft-save').stdout) != before:
                raise Error('tampered policy changed live rules')
            self.actuator('apply')
            status = json.loads(self.actuator('status').stdout)
            if status.get('status') != 'active' or status.get('live', {}).get('matchesExpected') is not True:
                raise Error('active gateway rules do not match signed policy')
            self.probe('198.18.0.1', 'allow', nat=True)
            self.probe('198.18.0.2', 'deny')
            self.probe('198.18.0.1', 'deny', 18081)
            before = rules(self.gw('/usr/sbin/iptables-nft-save').stdout)
            replay = self.actuator('apply', allowed=(1, 2))
            if not re.search('already|replay|activeGrantSetDigest', replay.stderr, re.I):
                raise Error('replayed grant failed for an unrelated reason')
            if rules(self.gw('/usr/sbin/iptables-nft-save').stdout) != before:
                raise Error('replayed grant changed live rules')
        write_json(self.output / 'status.json', status)

    def cleanup(self):
        errors = []
        # Capture public artifacts and diagnostics before destroying isolated namespaces.
        for entry in ('projected', 'approval', 'grant', 'trust.json'):
            source = self.policy / entry
            try:
                if source.is_dir():
                    shutil.copytree(source, self.output / entry)
                elif source.is_file():
                    shutil.copyfile(source, self.output / entry)
            except OSError as error:
                errors.append(str(error))
        try:
            exists = self.run(['test', '-d', self.root + '/state'], allowed=(0, 1), root=True)
            if exists.returncode == 0:
                self.run(['cp', '-r', self.root + '/state', self.output / 'activation-state'], root=True)
                self.run(['chown', '-R', f'{os.getuid()}:{os.getgid()}', self.output / 'activation-state'], root=True)
        except Error as error:
            errors.append(str(error))
        for command in [('/usr/sbin/iptables-nft-save', '-c'), ('/usr/sbin/ipset', 'save')]:
            if self.gateway in self.created_namespaces:
                try:
                    self.gw(*command)
                except Error as error:
                    errors.append(str(error))
        for command in [['journalctl', '--unit', self.unit, '--no-pager'], ['systemctl', 'stop', self.unit]]:
            try:
                self.run(command, allowed=(0, 5) if command[0] == 'systemctl' else (0,), root=True)
            except Error as error:
                errors.append(str(error))
        if self.server and self.server.poll() is None:
            try:
                os.killpg(self.server.pid, signal.SIGTERM)
                self.server.wait(timeout=10)
            except (PermissionError, ProcessLookupError, subprocess.TimeoutExpired):
                # The fixture runs as our user; root namespace helpers are separately disposed below.
                try:
                    self.run(['kill', '-KILL', '--', '-' + str(self.server.pid)], root=True)
                    self.server.wait(timeout=10)
                except (Error, OSError, subprocess.SubprocessError) as error:
                    errors.append(str(error))
        if self.server_log:
            self.server_log.close()
        for namespace in self.created_namespaces:
            try:
                if self.ip('netns', 'pids', namespace).stdout.strip():
                    errors.append('processes still hold namespace ' + namespace)
            except Error as error:
                errors.append(str(error))
        for command in [['docker', 'rm', '-f', self.client],
                        *[['ip', 'netns', 'del', namespace] for namespace in reversed(self.created_namespaces)],
                        ['rm', '-f', '/run/systemd/system/' + self.unit],
                        ['systemctl', 'daemon-reload'], ['rm', '-rf', '--', self.root]]:
            try:
                result = self.run(command, allowed=(0, 1), root=command[0] != 'docker')
                if result.returncode and 'No such container' not in result.stderr:
                    errors.append(result.stderr)
            except Error as error:
                errors.append(str(error))
        for role in ('review-key', 'deployment-key'):
            try:
                if (self.policy / role).exists():
                    shutil.rmtree(self.policy / role)
            except OSError as error:
                errors.append(str(error))
        write_json(self.output / 'cleanup.json', {'complete': not errors, 'errors': errors})
        if errors:
            raise Error('gateway cleanup failed: ' + '; '.join(errors))


def main():
    os.umask(0o077)
    repo, state, output = map(Path, sys.argv[1:4])
    if os.getuid() == 0 or not Path('/etc/nosh-profile-matrix/disposable').is_file():
        raise Error('gateway scenarios require the disposable test host', 2)
    for broken in (False, True):
        gateway = Gateway(repo, state, output, sys.argv[4], broken)
        try:
            gateway.exercise()
        finally:
            gateway.cleanup()
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        sys.exit(main())
    except Error as error:
        print(str(error), file=sys.stderr)
        sys.exit(error.status)
    except KeyboardInterrupt:
        sys.exit(130)
