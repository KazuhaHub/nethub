"""Own one signed, disposable OPNsense guest on a fresh Linux CI runner."""
import base64
import bz2
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import urllib.request
import uuid


IMAGE = 'OPNsense-26.7-nano-amd64.img'
IMAGE_SHA256 = '28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d'
KEY_SHA256 = '9f3b76ffef38fb6405595038b324b61043c9a2c375ae5c151d628508e9a845ce'
BASE = 'https://pkg.opnsense.org/releases/26.7/'
NATIVE_FIXTURE_PHASES = frozenset(('reconcile_failure_fixture', 'reconcile_failure_boundary', 'reconcile_failure_retained_events',
    'reconcile_failure_captured_batch', 'reconcile_failure_replay_intent_exists', 'reconcile_failure_delivery',
    'reconcile_failure_identity_revoked', 'reconcile_failure_boundary_route_table',
    'reconcile_failure_boundary_route_missing', 'reconcile_failure_boundary_route_mismatch', 'wan_route_table', 'wan_route_missing', 'wan_route_mismatch', 'wan_probe', 'native_package_probe',
    'native_package_boundary', 'native_package_model', 'native_package_gui', 'native_package_runtime',
    'native_package_boundary_host', 'native_package_boundary_nonce', 'native_package_boundary_marker',
    'native_package_boundary_interfaces', 'native_package_boundary_lan',
    'native_package_boundary_route', 'native_package_boundary_wan',
    'native_package_boundary_route_table', 'native_package_boundary_route_missing',
    'native_package_boundary_route_mismatch',
    'native_package_markers', 'native_package_manifest', 'native_package_process',
    'native_package_files', 'native_package_validation',
    'host_boundary', 'private_nonce', 'native_config_load',
    'host_arguments', 'host_php_cli', 'host_freebsd', 'host_effective_uid',
    'native_security_checks', 'trust_ca_validation', 'trust_native_save', 'trust_legacy_binding',
    'trust_legacy_functions', 'trust_store_regeneration', 'native_gui_identity', 'native_gui_csr',
    'native_gui_leaf_validation', 'native_gui_save', 'native_mutation_lock', 'native_bound_key',
    'console_dns_model', 'console_dns_save'))
ANNOUNCEMENT = ('https://raw.githubusercontent.com/opnsense/changelog/'
                'fd539a8f722f56354e117faa5ab1495a4ad14d5b/community/26.7/26.7')


class GuestError(Exception):
    """A fixed operation label; never expose private child output or arguments."""


def validate_ssh_failure_kind(value):
    """Accept only the fixed categories already produced by the owned SSH probe."""
    if not isinstance(value, str):
        raise ValueError('Closed native SSH failure kind required')
    if value in {'command_timeout', 'unclassified', 'disk_space', 'download_tls', 'missing_dependency',
                 'php_failure', 'compiler_mismatch', 'guest_dns', 'guest_network', 'guest_ssh_host_key',
                 'guest_ssh_authentication', 'guest_ssh_connection_refused', 'guest_ssh_connect_timeout',
                 'guest_ssh_banner_timeout', 'guest_ssh_connection_reset'}:
        return value
    for phase in NATIVE_FIXTURE_PHASES:
        prefix = 'fixture_' + phase
        if value == prefix:
            return value
        if value.startswith(prefix + '_'):
            parts = value[len(prefix) + 1:].split('_')
            if (len(parts) == 3 and parts[0] in
                    ('Error', 'ErrorException', 'TypeError', 'ValueError', 'RuntimeException', 'other')
                    and parts[1] in ('system', 'util', 'config', 'legacy', 'configuration', 'trust', 'fixture', 'other')
                    and re.fullmatch(r'0|[1-9][0-9]{0,4}', parts[2]) and int(parts[2]) <= 20000):
                return value
    raise ValueError('Closed native SSH failure kind required')


def ssh_transport_failure(stderr):
    text = stderr.decode('utf-8', errors='replace').lower()
    for token, code in [('host key verification failed', 'guest_ssh_host_key'),
                        ('remote host identification has changed', 'guest_ssh_host_key'),
                        ('permission denied', 'guest_ssh_authentication'),
                        ('authentication failed', 'guest_ssh_authentication'),
                        ('connection refused', 'guest_ssh_connection_refused'),
                        ('timed out during banner exchange', 'guest_ssh_banner_timeout'),
                        ('connection timed out', 'guest_ssh_connect_timeout'),
                        ('connection reset', 'guest_ssh_connection_reset')]:
        if token in text:
            return code
    return None


def validate_read_only_inspection_recoveries(value, *, require_completed=False):
    if not isinstance(value, list) or len(value) > 4 or type(require_completed) is not bool:
        raise ValueError('Unexpected read-only inspection recovery inventory')
    for item in value:
        if (not isinstance(item, dict) or set(item) != {
                'operation', 'first_transport_failure', 'phase', 'listener_recovery', 'read_completed', 'elapsed_ms'}
                or item['operation'] not in ('GUI_inspection', 'model_readback', 'inspection_preflight',
                                              'lock_snapshot', 'rotation_conditions', 'package_snapshot')
                or item['first_transport_failure'] not in (
                    'guest_ssh_connection_refused', 'guest_ssh_connect_timeout', 'guest_ssh_banner_timeout',
                    'guest_ssh_connection_reset')
                or item['phase'] not in ('listener_probe', 'readback', 'failed', 'completed')
                or item['listener_recovery'] not in ('unconfirmed', 'probe_only', 'started_and_verified')
                or type(item['read_completed']) is not bool or type(item['elapsed_ms']) is not int
                or not 0 <= item['elapsed_ms'] <= 180000
                or (item['phase'] == 'completed') != item['read_completed']
                or item['read_completed'] and item['listener_recovery'] == 'unconfirmed'
                or require_completed and not item['read_completed']):
            raise ValueError('Unexpected read-only inspection recovery outcome')


def wan_network(console_port=None):
    network = 'user,id=wan,net=10.0.2.0/24'
    if console_port is None:
        return network
    if type(console_port) is not int or not 1 <= console_port <= 65535:
        raise GuestError('Owned console forwarding port required')
    return (network + ',guestfwd=tcp:10.0.2.100:443-cmd:nc -N 127.0.0.1 ' + str(console_port)
            + ',guestfwd=tcp:10.0.2.100:7000-cmd:nc -N 127.0.0.1 7000')


def invoke(arguments, label, *, timeout=60, input=None, combine_output=False):
    try:
        result = subprocess.run(arguments, input=input, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT if combine_output else subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise GuestError(label + ' timed out') from None
    if result.returncode:
        raise GuestError(label + ' failed')
    return result.stdout


def download(url, target, maximum):
    total = 0
    with urllib.request.urlopen(url, timeout=60) as source, target.open('xb') as output:
        while part := source.read(1024 * 1024):
            total += len(part)
            if total > maximum:
                raise GuestError('Pinned download exceeds its limit')
            output.write(part)


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def supported_platform(version):
    # OPNsense marks hotfixes as _N up to 26.7.9 and as pN from 26.7.10p1.
    match = re.fullmatch(r'26\.7\.([1-9][0-9]*)(?:[_p]([1-9][0-9]*))?', version)
    return match is not None and (int(match[1]) > 1 or match[2] is not None)


def verified_image(directory):
    compressed, raw = directory / (IMAGE + '.bz2'), directory / IMAGE
    key, signature = directory / 'release.pub', directory / 'image.sig'
    download(BASE + compressed.name, compressed, 2 * 1024**3)
    download(BASE + 'OPNsense-26.7.pub', key, 16384)
    if digest(compressed) != IMAGE_SHA256 or digest(key) != KEY_SHA256:
        raise GuestError('Pinned image or release key changed')
    with urllib.request.urlopen(ANNOUNCEMENT, timeout=30) as response:
        announcement = response.read(131073).decode('utf-8')
    match = re.search(r'# -----BEGIN PUBLIC KEY-----.*?# -----END PUBLIC KEY-----', announcement, re.S)
    if match is None or '# SHA256 (' + compressed.name + ') = ' + IMAGE_SHA256 not in announcement:
        raise GuestError('Independent upstream image announcement differs')
    published = '\n'.join(line.removeprefix('# ') for line in match.group().splitlines())
    if published.strip() != key.read_text(encoding='ascii').strip():
        raise GuestError('Independent upstream release key differs')
    # Preserve sparse zero extents without changing any byte covered by the signature.
    size = 0
    with bz2.open(compressed, 'rb') as source, raw.open('xb') as output:
        while part := source.read(1024 * 1024):
            size += len(part)
            if size > 16 * 1024**3:
                raise GuestError('Release disk exceeds its limit')
            if part.strip(b'\0'):
                output.write(part)
            else:
                output.seek(len(part), os.SEEK_CUR)
        output.truncate(size)
    with urllib.request.urlopen(BASE + IMAGE + '.sig', timeout=30) as response:
        encoded = response.read(16385)
        if len(encoded) > 16384:
            raise GuestError('Release signature exceeds its limit')
        signature.write_bytes(base64.b64decode(b''.join(encoded.split()), validate=True))
    invoke(['openssl', 'dgst', '-sha256', '-verify', str(key), '-signature', str(signature), str(raw)],
           'release signature verification')
    checked = {'compressed_sha256': IMAGE_SHA256, 'raw_sha256': digest(raw), 'signature_verified': True}
    disk = directory / 'guest.qcow2'
    invoke(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2', str(raw), str(disk)], 'disk conversion', timeout=120)
    invoke(['qemu-img', 'resize', str(disk), '16G'], 'owned disk expansion')
    invoke(['qemu-img', 'check', str(disk)], 'owned disk verification')
    raw.unlink()
    compressed.unlink()
    return disk, checked


SSHD_RESTART_SCRIPT = ("set -eu\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                       "export PATH\nssh_daemon=$(command -v sshd)\n"
                       "case \"$ssh_daemon\" in /usr/local/sbin/sshd|/usr/sbin/sshd) ;; *) exit 127 ;; esac\n"
                       "\"$ssh_daemon\" -f /root/nethub-ci/sshd.conf -E /root/nethub-ci/sshd-private.log\n")
SSHD_OBSERVE_SCRIPT = (
    "pid=$(cat /root/nethub-ci/sshd.pid 2>/dev/null || true)\n"
    "state=dead\n"
    "case \"$pid\" in ''|*[!0-9]*) ;; *) if kill -0 \"$pid\" 2>/dev/null; then state=alive; fi ;; esac\n"
    "last=$(tail -n 1 /root/nethub-ci/sshd-private.log 2>/dev/null || true)\n"
    "category=other\n"
    "case \"$last\" in '') category=none ;; *'signal 15'*) category=sigterm ;; esac\n"
    "printf '\\nNH_SSHD_STATE=%s\\nNH_SSHD_LOG=%s\\n' \"$state\" \"$category\"\n")
SETTLE_OBSERVER_TRANSPORT_KINDS = ('guest_ssh_connection_refused', 'guest_ssh_connect_timeout',
                                   'guest_ssh_banner_timeout', 'guest_ssh_connection_reset')


CONSOLE_MIN_BUDGET = 10


class Console:
    def __init__(self, path, log):
        self.connection = socket.socket(socket.AF_UNIX)
        self.connection.settimeout(1)
        deadline = time.monotonic() + 30
        while True:
            try:
                self.connection.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    self.connection.close()
                    raise GuestError('Owned guest serial socket unavailable') from None
                time.sleep(.2)
        self.buffer = ''
        self.unusable = False
        self.log = log.open('xb')

    def close(self):
        self.connection.close()
        self.log.close()

    def send(self, value):
        self.connection.sendall(value.encode('ascii'))

    def expect(self, expression, timeout, phase='serial_command'):
        self.phase = phase
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            clean = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', self.buffer)
            match = re.search(expression, clean, re.I | re.S)
            if match:
                self.buffer = clean[match.end():]
                return clean[:match.end()]
            try:
                part = self.connection.recv(65536)
            except socket.timeout:
                continue
            if not part:
                raise GuestError('Owned guest serial socket closed')
            self.log.write(part)
            self.log.flush()
            self.buffer = (self.buffer + part.decode('utf-8', errors='replace'))[-4 * 1024**2:]
        category = 'unclassified'
        for token, code in [('mountroot>', 'mountroot'), ('panic:', 'kernel_panic'),
                            ('configure VLANs', 'interface_assignment'),
                            ('WAN interface name', 'interface_assignment'),
                            ('Enter an option:', 'console_menu'), ('login:', 'login_prompt')]:
            if token.lower() in self.buffer.lower():
                category = code
        raise GuestError('Owned guest serial deadline exceeded: ' + phase + '/' + category)

    def login(self):
        self.expect(r'login:\s*$', 360, 'login_prompt')
        self.send('root\n')
        self.expect(r'Password:\s*$', 30, 'password_prompt')
        # Factory credentials exist only in the fresh, privately forwarded guest.
        self.send('opnsense\n')
        self.expect(r'Enter an option:', 120, 'console_menu')
        self.send('8\n')
        self.expect(r'[^\r\n]* #\s*$', 30, 'root_shell_prompt')
        self.send('/bin/sh\n')
        self.expect(r'#\s*$', 30, 'posix_shell_prompt')
        self.send("stty -echo; PS1='NH_SHELL> '; PS2='NH_MORE> '; export PS1 PS2; "
                  "printf '\\nNH_%s_READY\\n' SHELL\n")
        self.expect(r'NH_SHELL_READY\r?\n', 10, 'private_shell_marker')

    def command(self, script, timeout=60):
        marker = 'NH_' + uuid.uuid4().hex
        payload = base64.b64encode(script.encode('utf-8')).decode('ascii')
        # FreeBSD canonical terminal input has a short per-line bound. A quoted
        # heredoc keeps every encoded payload line and control line below it.
        delimiter = marker + '_DATA'
        deadline = time.monotonic() + timeout
        self.send("/usr/bin/base64 -d <<'" + delimiter + "' | /bin/sh\n")
        self.expect(r'NH_MORE> ', min(10, deadline - time.monotonic()), 'heredoc_header')
        for offset in range(0, len(payload), 96):
            self.send(payload[offset:offset + 96] + '\n')
            # A prompt acknowledges consumption before the next line enters the
            # finite serial input queue; a whole-script burst can overflow it.
            self.expect(r'NH_MORE> ', min(10, deadline - time.monotonic()), 'heredoc_payload')
        self.send(delimiter + "\nnh_exit=$?; printf '\\n" + marker + ":%s\\n' \"$nh_exit\"\n")
        value = self.expect(re.escape(marker) + r':([0-9]+)\r?\n',
                            deadline - time.monotonic(), 'bootstrap_exit')
        match = re.search(re.escape(marker) + r':([0-9]+)\r?\n', value)
        self.last_command_exit = int(match.group(1))
        if self.last_command_exit != 0:
            raise GuestError('Owned guest bootstrap command failed')
        return value[:match.start()]


class Guest:
    """Close only this process; the caller owns disposal of its private directory."""
    def __init__(self, directory, *, console_port=None):
        if (os.name != 'posix' or os.uname().sysname != 'Linux'
                or os.environ.get('GITHUB_ACTIONS') != 'true'
                or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
                or not Path('/dev/kvm').is_char_device()):
            raise GuestError('Fresh Linux CI with KVM is required')
        self.wan_network = wan_network(console_port)
        self.directory = Path(directory).absolute()
        if self.directory != self.directory.resolve():
            raise GuestError('Aliased guest storage refused')
        self.directory.mkdir(mode=0o700)
        self.process = None
        self.console = None
        self.qemu_log = None
        self.read_only_inspection_recoveries = []

    def __enter__(self):
        try:
            disk, self.image_receipt = verified_image(self.directory)
            invoke(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'nethub-ci-client',
                    '-f', str(self.directory / 'client-key')], 'ephemeral SSH client key')
            listeners = [socket.socket(), socket.socket()]
            try:
                for listener in listeners:
                    listener.bind(('127.0.0.1', 0))
                self.ssh_port, self.gui_port = [listener.getsockname()[1] for listener in listeners]
            finally:
                for listener in listeners:
                    listener.close()
            self.qemu_log = (self.directory / 'qemu-private.log').open('xb')
            self.process = subprocess.Popen([
                'qemu-system-x86_64', '-accel', 'kvm', '-cpu', 'host', '-m', '3072', '-smp', '2',
                '-drive', f'file={disk},format=qcow2,if=virtio', '-display', 'none', '-monitor', 'none',
                '-serial', f'unix:{self.directory / "serial.sock"},server=on,wait=off',
                '-netdev', f'user,id=lan,net=192.168.1.0/24,host=192.168.1.2,restrict=on,'
                           f'hostfwd=tcp:127.0.0.1:{self.ssh_port}-192.168.1.1:2222,'
                           f'hostfwd=tcp:127.0.0.1:{self.gui_port}-192.168.1.1:443',
                '-device', 'e1000,netdev=lan',
                '-netdev', self.wan_network, '-device', 'e1000,netdev=wan',
            ], stdin=subprocess.DEVNULL, stdout=self.qemu_log, stderr=self.qemu_log)
            self.console = Console(self.directory / 'serial.sock', self.directory / 'serial-private.log')
            self.console.login()
            public = (self.directory / 'client-key.pub').read_text(encoding='ascii').strip()
            script = """set -eu
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
install -d -m 0700 /root/nethub-ci
printf '\\nNH_%s_PHASE\\n' OWNED_DIRECTORY
ssh-keygen -q -t ed25519 -N '' -C nethub-ci-host -f /root/nethub-ci/host-key
printf '\\nNH_%s_PHASE\\n' HOST_KEY_CREATED
printf '%s\\n' '""" + public + """' > /root/nethub-ci/authorized_keys
cat > /root/nethub-ci/sshd.conf <<'CONFIG'
ListenAddress 192.168.1.1
Port 2222
HostKey /root/nethub-ci/host-key
PidFile /root/nethub-ci/sshd.pid
AuthorizedKeysFile /root/nethub-ci/authorized_keys
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
UseDNS no
Subsystem sftp internal-sftp
CONFIG
test -d /var/empty || install -d -m 0755 /var/empty
ssh_daemon=$(command -v sshd)
case "$ssh_daemon" in /usr/local/sbin/sshd|/usr/sbin/sshd) ;; *) exit 127 ;; esac
"$ssh_daemon" -f /root/nethub-ci/sshd.conf -E /root/nethub-ci/sshd-private.log
printf '\\nNH_%s_PHASE\\n' SSHD_STARTED
cat /root/nethub-ci/host-key.pub
"""
            response = self.console.command(script)
            host = re.findall(r'ssh-ed25519 [A-Za-z0-9+/=]+', response)
            if len(host) != 1:
                raise GuestError('Guest SSH host key was not confirmed over the signed-image console')
            (self.directory / 'known_hosts').write_text(f'[127.0.0.1]:{self.ssh_port} {host[0]}\n', encoding='ascii')
            self.ssh('test "$(id -u)" = 0\n', 'native root boundary')
            return self
        except Exception:
            self.bootstrap_failure_codes = []
            self.bootstrap_failure_wait_phase = getattr(self.console, 'phase', None)
            self.bootstrap_failure_exit = getattr(self.console, 'last_command_exit', None)
            if self.bootstrap_failure_exit == 127:
                self.bootstrap_failure_codes.append('bootstrap_missing_command')
            if self.console is not None and hasattr(self.console, 'last_command_exit'):
                try:
                    diagnostic = self.console.command(
                        "if test -f /root/nethub-ci/sshd-private.log; then tail -n 15 /root/nethub-ci/sshd-private.log; fi\n"
                        "if /sbin/ifconfig -a | grep -q 'inet 192.168.1.1 '; then printf '\\nNH_LAN_ADDRESS_PRESENT\\n'; fi\n"
                        "for interface in em0 em1; do if /sbin/ifconfig \"$interface\" inet | grep -q 'inet 192.168.1.1 '; then printf '\\nNH_LAN_ON_%s\\n' \"$interface\"; fi; done\n"
                        "true\n", timeout=15)
                    for needle, code in [('already in use', 'sshd_port_in_use'),
                                         ('Cannot assign requested address', 'sshd_listen_address_unavailable'),
                                         ('Missing privilege separation directory', 'sshd_privsep_directory'),
                                         ('Bad configuration option', 'sshd_configuration'),
                                         ('no hostkeys available', 'sshd_host_keys'),
                                         ('Failed publickey', 'sshd_public_key_refused'),
                                         ('Authentication refused', 'sshd_key_permissions'),
                                         ('not allowed', 'sshd_account_refused'),
                                         ('NH_LAN_ON_em0', 'factory_lan_on_em0'),
                                         ('NH_LAN_ON_em1', 'factory_lan_on_em1'),
                                         ('NH_LAN_ADDRESS_PRESENT', 'configured_lan_address_present')]:
                        if needle.lower() in diagnostic.lower():
                            self.bootstrap_failure_codes.append(code)
                except Exception:
                    self.bootstrap_failure_codes.append('private_probe_unavailable')
            self.__exit__(None, None, None)
            raise

    def ssh_options(self):
        return ['-i', str(self.directory / 'client-key'), '-o', 'BatchMode=yes',
                '-o', 'StrictHostKeyChecking=yes', '-o', 'IdentitiesOnly=yes',
                '-o', 'UserKnownHostsFile=' + str(self.directory / 'known_hosts'),
                '-o', 'ConnectTimeout=10']

    def ssh(self, script, label, timeout=60):
        args = ['ssh', *self.ssh_options(), '-p', str(self.ssh_port), 'root@127.0.0.1', '/bin/sh', '-s']
        try:
            result = subprocess.run(args, input=script.encode('utf-8'), capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            error = GuestError(label + ' timed out')
            error.ssh_failure_kind = 'command_timeout'
            raise error from None
        log = self.directory / ('ssh-' + uuid.uuid4().hex + '-private.log')
        log.write_bytes(result.stdout + result.stderr)
        if result.returncode:
            category = 'unclassified'
            text = (result.stdout + result.stderr).decode('utf-8', errors='replace').lower()
            for token, code in [('no space left', 'disk_space'), ('certificate verify failed', 'download_tls'),
                                ('not found', 'missing_dependency'), ('fatal error', 'php_failure'),
                                ('differs from server/.go-version', 'compiler_mismatch'),
                                ('no address record', 'guest_dns'), ('operation timed out', 'guest_network')]:
                if token in text:
                    category = code
            if len(result.stdout) <= 4096:
                try:
                    value = json.loads(result.stdout)
                    if (isinstance(value, dict) and set(value) in
                            ({'success', 'fixture_phase'}, {'success', 'fixture_phase', 'fixture_context'})
                            and value['success'] is False and isinstance(value['fixture_phase'], str)
                            and value['fixture_phase'] in NATIVE_FIXTURE_PHASES):
                        context = value.get('fixture_context')
                        if context is None and 'fixture_context' not in value:
                            category = 'fixture_' + value['fixture_phase']
                        elif (isinstance(context, dict) and set(context) == {'kind', 'source', 'line'}
                                and isinstance(context['kind'], str) and context['kind'] in
                                    ('Error', 'ErrorException', 'TypeError', 'ValueError', 'RuntimeException', 'other')
                                and isinstance(context['source'], str) and context['source'] in
                                    ('system', 'util', 'config', 'legacy', 'configuration', 'trust', 'fixture', 'other')
                                and type(context['line']) is int and 0 <= context['line'] <= 20000):
                            category = ('fixture_' + value['fixture_phase'] + '_' + context['kind']
                                        + '_' + context['source'] + '_' + str(context['line']))
                except (ValueError, TypeError):
                    pass
            kind = validate_ssh_failure_kind(ssh_transport_failure(result.stderr) or category)
            error = GuestError(label + ' failed: ' + kind)
            error.ssh_failure_kind = kind
            raise error
        return result.stdout

    def ensure_ssh(self):
        try:
            self.ssh('test "$(id -u)" = 0\n', 'existing owned SSH probe', timeout=15)
            return False
        except GuestError as error:
            if (str(error) not in {'existing owned SSH probe failed: ' + code for code in (
                    'guest_ssh_connection_refused', 'guest_ssh_connect_timeout', 'guest_ssh_banner_timeout',
                    'guest_ssh_connection_reset')}
                    or self.process is None or self.process.poll() is not None or self.console is None):
                raise
            # OPNsense service regeneration can stop all openssh listener
            # processes. Restart only our private configuration through serial;
            # retain its original host key and never accept a replacement key.
            self.console.command(SSHD_RESTART_SCRIPT)
            self.ssh('test "$(id -u)" = 0\n', 'restored owned SSH boundary', timeout=15)
            return True

    def recover_settle_observer(self, deadline, restart=True):
        """Restart only the fixture's private sshd after stock service regeneration killed it.

        Serial console only. A live private sshd pid is never touched (the caller keeps
        the original transport failure); every wait is capped by the absolute deadline.
        With restart=False the pid is only observed. A console call needs at least
        CONSOLE_MIN_BUDGET seconds, so no command is sent that could time out mid-heredoc;
        a console command that still fails marks the console unusable for later diagnostics.
        """
        if self.process is None or self.process.poll() is not None or self.console is None:
            raise GuestError('Owned guest console unavailable for observer recovery')
        console = self.console
        phase = getattr(console, 'phase', None)

        def remaining():
            return deadline - time.monotonic()

        def command(script):
            try:
                return console.command(script, timeout=remaining())
            except BaseException:
                try:
                    console.unusable = True
                except Exception:
                    pass
                raise

        try:
            if remaining() < CONSOLE_MIN_BUDGET:
                return {'sshd_pid_state': 'unknown', 'sshd_log_category': 'none',
                        'listener_recovery': 'not_attempted', 'reason': 'insufficient_budget'}
            observed = command(SSHD_OBSERVE_SCRIPT)
            state = re.search(r'NH_SSHD_STATE=(alive|dead)\r?\n', observed)
            category = re.search(r'NH_SSHD_LOG=(sigterm|none|other)\r?\n', observed)
            if state is None or category is None:
                raise GuestError('Unexpected private sshd observation')
            result = {'sshd_pid_state': state.group(1), 'sshd_log_category': category.group(1),
                      'listener_recovery': 'not_attempted'}
            if result['sshd_pid_state'] == 'alive' or not restart:
                return result
            if remaining() < CONSOLE_MIN_BUDGET:
                result['reason'] = 'insufficient_budget'
                return result
            result['listener_recovery'] = 'failed'
            try:
                command(SSHD_RESTART_SCRIPT)
                self.ssh('test "$(id -u)" = 0\n', 'restored owned SSH boundary',
                         timeout=max(1, min(15, remaining())))
                result['listener_recovery'] = 'started_and_verified'
            except GuestError:
                pass
            return result
        finally:
            try:
                console.phase = phase
            except Exception:
                pass

    def ssh_read_only_inspection(self, script):
        expected = ('/usr/local/bin/php -d register_argc_argv=1 /root/nethub-ci/native-fixture.php '
                    '< /root/nethub-ci/native-fixture-input.json\n')
        commands = {
            expected: ('native fixture inspect', 'GUI_inspection'),
            '/usr/local/bin/python3.13 /root/nethub-ci/native_model_probe.py\n':
                ('native model readback', 'model_readback'),
            'test "$(id -u)" = 0\n': ('native inspection boundary', 'inspection_preflight'),
            '/usr/local/bin/python3.13 /root/nethub-ci/native_lock_probe.py\n':
                ('native lock snapshot', 'lock_snapshot'),
            '/usr/local/bin/python3.13 /root/nethub-ci/native_model_probe.py rotation\n':
                ('native rotation conditions', 'rotation_conditions'),
        }
        if isinstance(script, str) and re.fullmatch(
                r'/usr/local/bin/python3\.13 /root/nethub-ci/package_probe\.py [a-f0-9]{32}\n', script):
            commands[script] = ('native package snapshot', 'package_snapshot')
        if not isinstance(script, str) or script not in commands:
            raise GuestError('Only the fixed read-only native inspection may recover transport')
        label, operation = commands[script]
        try:
            return self.ssh(script, label)
        except GuestError as error:
            failures = ('guest_ssh_connection_refused', 'guest_ssh_connect_timeout', 'guest_ssh_banner_timeout',
                    'guest_ssh_connection_reset')
            code = next((code for code in failures if str(error) == label + ' failed: ' + code), None)
            if code is None or len(self.read_only_inspection_recoveries) >= 4:
                raise
            item = {'operation': operation, 'first_transport_failure': code, 'phase': 'listener_probe',
                    'listener_recovery': 'unconfirmed', 'read_completed': False, 'elapsed_ms': 0}
            self.read_only_inspection_recoveries.append(item)
            started = time.monotonic()
            try:
                restarted = self.ensure_ssh()
                if type(restarted) is not bool:
                    raise GuestError('Owned SSH recovery status unavailable')
                item['listener_recovery'] = 'started_and_verified' if restarted else 'probe_only'
                item['phase'] = 'readback'
                raw = self.ssh(script, label)
                item.update(phase='completed', read_completed=True)
                return raw
            except Exception:
                item['phase'] = 'failed'
                raise
            finally:
                item['elapsed_ms'] = round((time.monotonic() - started) * 1000)
                validate_read_only_inspection_recoveries(self.read_only_inspection_recoveries)

    def put(self, path, name):
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}', name):
            raise GuestError('Invalid private guest staging name')
        self.ssh_read_only_inspection('test "$(id -u)" = 0\n')
        try:
            result = subprocess.run(['scp', '-O', *self.ssh_options(), '-P', str(self.ssh_port), str(path),
                'root@127.0.0.1:/root/nethub-ci/' + name], capture_output=True, timeout=60)
        except subprocess.TimeoutExpired as error:
            (self.directory / ('scp-' + uuid.uuid4().hex + '-private.log')).write_bytes(
                (error.stdout or b'') + (error.stderr or b''))
            raise GuestError('private guest input transfer timed out') from None
        (self.directory / ('scp-' + uuid.uuid4().hex + '-private.log')).write_bytes(result.stdout + result.stderr)
        if result.returncode:
            raise GuestError('private guest input transfer failed: ' +
                             (ssh_transport_failure(result.stderr) or 'unclassified'))

    def __exit__(self, *_):
        self.exit_status_before_cleanup = self.process.poll() if self.process is not None else None
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self.console is not None:
            self.console.close()
        if self.qemu_log is not None:
            self.qemu_log.close()

    def diagnostics(self):
        value = {'image': getattr(self, 'image_receipt', None),
                 'serial_wait_phase': getattr(self, 'bootstrap_failure_wait_phase', getattr(self.console, 'phase', None)),
                 'bootstrap_command_exit': getattr(self, 'bootstrap_failure_exit', None),
                 'guest_exit_status_before_cleanup': getattr(self, 'exit_status_before_cleanup', None),
                 'guest_exit_status_after_cleanup': self.process.poll() if self.process is not None else None,
                 'bootstrap_failure_codes': getattr(self, 'bootstrap_failure_codes', [])}
        path = self.directory / 'serial-private.log'
        if path.exists():
            value['serial_bytes'] = path.stat().st_size
            with path.open('rb') as source:
                source.seek(max(0, value['serial_bytes'] - 131072))
                text = source.read(131072).decode('utf-8', errors='replace')
            value['serial_markers'] = {name: needle in text for name, needle in {
                'product_banner': 'OPNsense', 'login_prompt': 'login:', 'password_prompt': 'Password:',
                'console_menu': 'Enter an option:', 'private_shell_ready': 'NH_SHELL_READY',
                'private_shell_prompt': 'NH_SHELL>', 'rejected_login': 'Login incorrect',
                'heredoc_prompt': 'NH_MORE>', 'owned_directory': 'NH_OWNED_DIRECTORY_PHASE',
                'host_key_created': 'NH_HOST_KEY_CREATED_PHASE', 'sshd_started': 'NH_SSHD_STARTED_PHASE',
            }.items()}
        return value
