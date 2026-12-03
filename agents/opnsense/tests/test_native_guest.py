"""Keep hosted appliance preparation behind its host and signed-image boundaries."""
import importlib.util
import ast
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


SOURCE = Path(__file__).resolve().parents[1] / 'acceptance/guest.py'
SPEC = importlib.util.spec_from_file_location('nethub_native_guest', SOURCE)
GUEST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GUEST)


def test_combined_log_capture_includes_real_stderr_decisions():
    output = GUEST.invoke([sys.executable, '-c',
        'import sys; print("startup", flush=True); '
        'print(\'{"msg":"Relay hook decision","operation":"Login","decision":"device_denied"}\', file=sys.stderr, flush=True)'],
        'private log capture', combine_output=True)
    assert output.splitlines()[0] == b'startup'
    assert json.loads(output.splitlines()[1]) == {
        'msg': 'Relay hook decision', 'operation': 'Login', 'decision': 'device_denied'}


def test_normal_command_capture_keeps_stderr_separate():
    output = GUEST.invoke([sys.executable, '-c',
        'import sys; print("public result"); print("private diagnostic", file=sys.stderr)'], 'private command')
    assert output.strip() == b'public result'


def test_failed_combined_capture_does_not_disclose_child_output():
    with pytest.raises(GUEST.GuestError, match='^private log capture failed$'):
        GUEST.invoke([sys.executable, '-c',
            'import sys; print("private value"); print("private diagnostic", file=sys.stderr); sys.exit(7)'],
            'private log capture', combine_output=True)


def test_default_guest_does_not_forward_a_console():
    assert GUEST.wan_network() == 'user,id=wan,net=10.0.2.0/24'


@pytest.mark.parametrize('port', [0, 65536, True, '443', '443;private-command'])
def test_console_forwarding_refuses_nonliteral_ports(port):
    with pytest.raises(GUEST.GuestError, match='Owned console forwarding port required'):
        GUEST.wan_network(port)


def test_console_forwarding_keeps_standard_guest_origin_and_local_targets():
    value = GUEST.wan_network(34567)
    assert value == ('user,id=wan,net=10.0.2.0/24,'
        'guestfwd=tcp:10.0.2.100:443-cmd:nc -N 127.0.0.1 34567,'
        'guestfwd=tcp:10.0.2.100:7000-cmd:nc -N 127.0.0.1 7000')


@pytest.mark.parametrize('version,accepted', [
    ('26.7', False), ('26.7.1', False), ('26.7.1_0', False), ('26.7.01_1', False),
    ('26.7.1_1', True), ('26.7.2', True), ('26.7.7_1', True), ('27.1.1', False),
    ('26.7.1p1', True), ('26.7.10p1', True), ('26.7.1p0', False), ('26.7.10p', False),
    ('26.7.10P1', False), ('26.7.10_1p1', False),
])
def test_platform_minimum_requires_the_first_patch_hotfix(version, accepted):
    assert GUEST.supported_platform(version) is accepted


def test_guest_refuses_nonhosted_execution_before_creating_storage(tmp_path, monkeypatch):
    monkeypatch.setenv('GITHUB_ACTIONS', 'false')
    monkeypatch.setenv('RUNNER_ENVIRONMENT', 'github-hosted')
    target = tmp_path / 'must-not-exist'
    with pytest.raises(GUEST.GuestError, match='Fresh Linux CI with KVM is required'):
        GUEST.Guest(target)
    assert not target.exists()


def test_bad_image_bytes_never_reach_signature_command_or_vm(tmp_path, monkeypatch):
    monkeypatch.setattr(GUEST, 'download', lambda url, path, maximum: path.write_bytes(b'invalid release'))
    monkeypatch.setattr(GUEST, 'invoke', lambda *args, **kwargs: pytest.fail('untrusted image reached execution'))
    with pytest.raises(GUEST.GuestError, match='Pinned image or release key changed'):
        GUEST.verified_image(tmp_path)
    assert not (tmp_path / 'guest.qcow2').exists()


def test_serial_command_echo_cannot_hide_a_failed_exit(monkeypatch):
    nonce = 'a' * 32
    monkeypatch.setattr(GUEST.uuid, 'uuid4', lambda: SimpleNamespace(hex=nonce))

    class Connection:
        sent = b''

        def sendall(self, value):
            self.sent += value
            if value.startswith(('NH_' + nonce + '_DATA').encode()):
                reply = ('\nNH_' + nonce + ':19\r\n').encode()
            else:
                reply = b'NH_MORE> '
            self.queue = [value, reply]

        def recv(self, _maximum):
            return self.queue.pop(0)

    console = GUEST.Console.__new__(GUEST.Console)
    console.connection = Connection()
    console.log = io.BytesIO()
    console.buffer = ''
    with pytest.raises(GUEST.GuestError, match='^Owned guest bootstrap command failed$'):
        console.command('printf private-child-diagnostic\n' * 200 + 'exit 19\n')
    assert max(len(line) for line in console.connection.sent.splitlines()) <= 200


@pytest.mark.parametrize('value,category', [
    ({'success': False, 'fixture_phase': 'console_dns_model'}, 'fixture_console_dns_model'),
    ({'success': False, 'fixture_phase': 'console_dns_save'}, 'fixture_console_dns_save'),
    ({'success': False, 'fixture_phase': 'wan_route_missing'}, 'fixture_wan_route_missing'),
    ({'success': False, 'fixture_phase': 'wan_route_mismatch'}, 'fixture_wan_route_mismatch'),
    ({'success': False, 'fixture_phase': 'wan_route_table'}, 'fixture_wan_route_table'),
    ({'success': False, 'fixture_phase': 'wan_probe'}, 'fixture_wan_probe'),
    ({'success': False, 'fixture_phase': 'trust_store_regeneration'}, 'fixture_trust_store_regeneration'),
    ({'success': False, 'fixture_phase': 'host_effective_uid'}, 'fixture_host_effective_uid'),
    ({'success': False, 'fixture_phase': 'trust_store_regeneration',
      'fixture_context': {'kind': 'Error', 'source': 'system', 'line': 819}},
     'fixture_trust_store_regeneration_Error_system_819'),
    ({'success': False, 'fixture_phase': 'trust_store_regeneration',
      'fixture_context': {'kind': 'ErrorException', 'source': 'system', 'line': 917}},
     'fixture_trust_store_regeneration_ErrorException_system_917'),
    ({'success': False, 'fixture_phase': 'trust_store_regeneration',
      'fixture_context': {'kind': 'Error', 'source': 'private-value-must-not-escape', 'line': 1}}, 'unclassified'),
    ({'success': False, 'fixture_phase': 'trust_store_regeneration',
      'fixture_context': {'kind': [], 'source': 'system', 'line': 1}}, 'unclassified'),
    ({'success': False, 'fixture_phase': 'trust_store_regeneration',
      'fixture_context': {'kind': 'Error', 'source': 'system', 'line': True}}, 'unclassified'),
    ({'success': False, 'fixture_phase': 'trust_store_regeneration',
      'fixture_context': {'kind': 'Error', 'source': 'system', 'line': 1,
                          'message': 'private-value-must-not-escape'}}, 'unclassified'),
    ({'success': False, 'fixture_phase': {'private_value': 'private-value-must-not-escape'}}, 'unclassified'),
    ({'success': False, 'fixture_phase': 'private-value-must-not-escape'}, 'unclassified'),
    ({'success': False, 'fixture_phase': 'trust_native_save', 'private_message': 'private-value-must-not-escape'}, 'unclassified'),
    ({'success': True, 'fixture_phase': 'trust_native_save'}, 'unclassified'),
])
def test_failed_ssh_exposes_only_closed_fixture_phases(tmp_path, monkeypatch, value, category):
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.directory, guest.ssh_port = tmp_path, 2222
    monkeypatch.setattr(GUEST.subprocess, 'run', lambda *args, **kwargs:
        SimpleNamespace(returncode=1, stdout=json.dumps(value).encode(), stderr=b''))
    with pytest.raises(GUEST.GuestError) as caught:
        guest.ssh('false\n', 'native fixture trust')
    assert str(caught.value) == 'native fixture trust failed: ' + category
    assert GUEST.validate_ssh_failure_kind(caught.value.ssh_failure_kind) == category
    assert 'private-value' not in str(caught.value)


INSPECT = ('/usr/local/bin/php -d register_argc_argv=1 /root/nethub-ci/native-fixture.php '
           '< /root/nethub-ci/native-fixture-input.json\n')


def inspection_guest():
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.read_only_inspection_recoveries = []
    guest.ensure_ssh = Mock(return_value=False)
    return guest


def test_healthy_read_only_inspection_never_recovers_or_replays():
    guest = inspection_guest()
    guest.ssh = Mock(return_value=b'original result')
    assert guest.ssh_read_only_inspection(INSPECT) == b'original result'
    guest.ssh.assert_called_once_with(INSPECT, 'native fixture inspect')
    guest.ensure_ssh.assert_not_called()
    assert guest.read_only_inspection_recoveries == []


@pytest.mark.parametrize('category', ['guest_ssh_connection_refused', 'guest_ssh_connect_timeout', 'guest_ssh_connection_reset'])
@pytest.mark.parametrize('listener_started', [False, True])
def test_transport_failure_recovers_only_one_identical_read(category, listener_started):
    guest = inspection_guest()
    guest.ssh = Mock(side_effect=[GUEST.GuestError('native fixture inspect failed: ' + category), b'verified read'])
    guest.ensure_ssh.return_value = listener_started
    assert guest.ssh_read_only_inspection(INSPECT) == b'verified read'
    assert guest.ssh.call_count == 2 and all(call.args == (INSPECT, 'native fixture inspect') for call in guest.ssh.call_args_list)
    guest.ensure_ssh.assert_called_once_with()
    result = guest.read_only_inspection_recoveries
    GUEST.validate_read_only_inspection_recoveries(result, require_completed=True)
    assert result[0]['first_transport_failure'] == category
    assert result[0]['listener_recovery'] == ('started_and_verified' if listener_started else 'probe_only')


@pytest.mark.parametrize('failure', ['guest_ssh_authentication', 'guest_ssh_host_key', 'fixture_native_gui_identity', 'unclassified'])
def test_identity_or_command_failures_are_not_repaired(failure):
    guest = inspection_guest()
    guest.ssh = Mock(side_effect=GUEST.GuestError('native fixture inspect failed: ' + failure))
    with pytest.raises(GUEST.GuestError):
        guest.ssh_read_only_inspection(INSPECT)
    assert guest.ssh.call_count == 1 and guest.read_only_inspection_recoveries == []
    guest.ensure_ssh.assert_not_called()


def test_mutation_cannot_use_the_read_only_recovery_entry_point():
    guest = inspection_guest()
    guest.ssh = Mock()
    with pytest.raises(GUEST.GuestError, match='Only the fixed read-only'):
        guest.ssh_read_only_inspection('/usr/local/sbin/configctl nethub-agent rotate\n')
    guest.ssh.assert_not_called()
    guest.ensure_ssh.assert_not_called()


@pytest.mark.parametrize('fail_listener', [False, True])
def test_failed_recovery_remains_failed_and_does_not_loop(fail_listener):
    guest = inspection_guest()
    initial = GUEST.GuestError('native fixture inspect failed: guest_ssh_connect_timeout')
    final = GUEST.GuestError('read boundary unavailable')
    guest.ssh = Mock(side_effect=[initial, final])
    if fail_listener:
        guest.ensure_ssh.side_effect = final
    with pytest.raises(GUEST.GuestError, match='read boundary unavailable'):
        guest.ssh_read_only_inspection(INSPECT)
    guest.ensure_ssh.assert_called_once_with()
    assert guest.ssh.call_count == (1 if fail_listener else 2)
    result = guest.read_only_inspection_recoveries
    GUEST.validate_read_only_inspection_recoveries(result)
    assert result[0]['phase'] == 'failed' and not result[0]['read_completed']
    with pytest.raises(ValueError):
        GUEST.validate_read_only_inspection_recoveries(result, require_completed=True)


def test_read_only_recovery_budget_is_not_reset_after_success():
    guest = inspection_guest()
    item = {'operation': 'GUI_inspection', 'first_transport_failure': 'guest_ssh_connect_timeout', 'phase': 'completed',
            'listener_recovery': 'probe_only', 'read_completed': True, 'elapsed_ms': 1}
    guest.read_only_inspection_recoveries = [dict(item) for _ in range(4)]
    guest.ssh = Mock(side_effect=GUEST.GuestError('native fixture inspect failed: guest_ssh_connect_timeout'))
    with pytest.raises(GUEST.GuestError):
        guest.ssh_read_only_inspection(INSPECT)
    assert guest.ssh.call_count == 1 and len(guest.read_only_inspection_recoveries) == 4
    guest.ensure_ssh.assert_not_called()


@pytest.mark.parametrize('category', ['guest_ssh_authentication', 'guest_ssh_host_key', 'unclassified'])
def test_listener_recovery_never_bypasses_credential_or_host_key_refusal(category):
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.ssh = Mock(side_effect=GUEST.GuestError('existing owned SSH probe failed: ' + category))
    guest.console = Mock()
    with pytest.raises(GUEST.GuestError):
        guest.ensure_ssh()
    guest.console.command.assert_not_called()


def test_listener_recovery_uses_only_the_original_private_configuration():
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.process = SimpleNamespace(poll=lambda: None)
    guest.console = Mock()
    guest.ssh = Mock(side_effect=[GUEST.GuestError('existing owned SSH probe failed: guest_ssh_connect_timeout'), b''])
    assert guest.ensure_ssh() is True
    guest.console.command.assert_called_once()
    command = guest.console.command.call_args.args[0]
    assert '-f /root/nethub-ci/sshd.conf' in command
    assert all(token not in command for token in ('configctl', 'agentctl', 'frpc', 'sshd_config'))


def test_read_only_recovery_projection_rejects_private_or_inconsistent_fields():
    item = {'operation': 'GUI_inspection', 'first_transport_failure': 'guest_ssh_connect_timeout', 'phase': 'completed',
            'listener_recovery': 'probe_only', 'read_completed': True, 'elapsed_ms': 1}
    for change in ({'private_message': 'private-peer'}, {'elapsed_ms': True}, {'elapsed_ms': -1},
                   {'first_transport_failure': 'private-peer'}, {'listener_recovery': 'unconfirmed'},
                   {'read_completed': False}, {'operation': 'private-peer'}):
        with pytest.raises(ValueError):
            GUEST.validate_read_only_inspection_recoveries([dict(item, **change)])


@pytest.mark.parametrize('script,label,operation', [
    ('test "$(id -u)" = 0\n', 'native inspection boundary', 'inspection_preflight'),
    ('/usr/local/bin/python3.13 /root/nethub-ci/native_model_probe.py\n', 'native model readback', 'model_readback'),
    ('/usr/local/bin/python3.13 /root/nethub-ci/native_lock_probe.py\n', 'native lock snapshot', 'lock_snapshot'),
    ('/usr/local/bin/python3.13 /root/nethub-ci/native_model_probe.py rotation\n', 'native rotation conditions', 'rotation_conditions'),
    ('/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'a' * 32 + '\n', 'native package snapshot', 'package_snapshot'),
])
def test_readback_and_preflight_share_the_bounded_recovery_inventory(script, label, operation):
    guest = inspection_guest()
    guest.ssh = Mock(side_effect=[GUEST.GuestError(label + ' failed: guest_ssh_connection_refused'), b'read'])
    assert guest.ssh_read_only_inspection(script) == b'read'
    assert guest.ssh.call_count == 2
    assert guest.read_only_inspection_recoveries[0]['operation'] == operation
    GUEST.validate_read_only_inspection_recoveries(guest.read_only_inspection_recoveries, require_completed=True)


@pytest.mark.parametrize('script', [
    '/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'a' * 31 + '\n',
    '/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'a' * 33 + '\n',
    '/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'A' * 32 + '\n',
    '/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'a' * 32,
    '/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'a' * 32 + '\ntouch /tmp/foreign\n',
    '/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'a' * 32 + ' extra\n',
    '/usr/local/bin/python3.13 /root/nethub-ci/../package_probe.py ' + 'a' * 32 + '\n',
])
def test_package_snapshot_boundary_rejects_extra_input_without_transport(script):
    guest = inspection_guest()
    guest.ssh = Mock()
    with pytest.raises(GUEST.GuestError, match='Only the fixed read-only'):
        guest.ssh_read_only_inspection(script)
    guest.ssh.assert_not_called()
    guest.ensure_ssh.assert_not_called()
    assert guest.read_only_inspection_recoveries == []


def test_package_snapshot_host_key_failure_never_recovers_or_replays():
    guest = inspection_guest()
    guest.ssh = Mock(side_effect=GUEST.GuestError('native package snapshot failed: guest_ssh_host_key'))
    with pytest.raises(GUEST.GuestError, match='guest_ssh_host_key'):
        guest.ssh_read_only_inspection('/usr/local/bin/python3.13 /root/nethub-ci/package_probe.py ' + 'a' * 32 + '\n')
    assert guest.ssh.call_count == 1
    guest.ensure_ssh.assert_not_called()
    assert guest.read_only_inspection_recoveries == []


@pytest.mark.parametrize('stderr,category', [
    (b'Host key verification failed\nConnection reset', 'guest_ssh_host_key'),
    (b'REMOTE HOST IDENTIFICATION HAS CHANGED\nConnection reset', 'guest_ssh_host_key'),
    (b'Permission denied (publickey)\nConnection reset', 'guest_ssh_authentication'),
    (b'Authentication failed\nConnection timed out', 'guest_ssh_authentication'),
    (b'Connection refused', 'guest_ssh_connection_refused'),
    (b'Connection timed out', 'guest_ssh_connect_timeout'),
    (b'Connection timed out during banner exchange', 'guest_ssh_banner_timeout'),
    (b'Connection to 127.0.0.1 port 2222 TIMED OUT DURING BANNER EXCHANGE', 'guest_ssh_banner_timeout'),
    (b'Connection refused\nConnection timed out during banner exchange', 'guest_ssh_connection_refused'),
    (b'Connection reset', 'guest_ssh_connection_reset'),
])
@pytest.mark.parametrize('transfer', [False, True])
def test_identity_refusals_take_priority_and_transfer_errors_stay_closed(tmp_path, monkeypatch, stderr, category, transfer):
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.directory, guest.ssh_port = tmp_path, 2222
    guest.ssh_read_only_inspection = Mock(return_value=b'')
    invoked = Mock(return_value=SimpleNamespace(returncode=1, stdout=b'private-child-value',
                                                stderr=stderr + b' private-peer-value'))
    monkeypatch.setattr(GUEST.subprocess, 'run', invoked)
    with pytest.raises(GUEST.GuestError) as caught:
        if transfer:
            guest.put(tmp_path / 'input.json', 'native-fixture-input.json')
        else:
            guest.ssh('false\n', 'fixed read')
    assert str(caught.value) == ('private guest input transfer' if transfer else 'fixed read') + ' failed: ' + category
    assert 'private-' not in str(caught.value)
    assert invoked.call_count == 1
    arguments = invoked.call_args.args[0]
    assert 'StrictHostKeyChecking=yes' in arguments and 'IdentitiesOnly=yes' in arguments
    logs = list(tmp_path.glob('*-private.log'))
    assert len(logs) == 1 and b'private-child-value' in logs[0].read_bytes()


def test_child_stdout_cannot_claim_an_ssh_transport_failure(tmp_path, monkeypatch):
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.directory, guest.ssh_port = tmp_path, 2222
    monkeypatch.setattr(GUEST.subprocess, 'run', lambda *args, **kwargs:
        SimpleNamespace(returncode=1, stdout=b'Connection timed out', stderr=b''))
    with pytest.raises(GUEST.GuestError, match='fixed read failed: unclassified'):
        guest.ssh('false\n', 'fixed read')


def enrolled_function(name, scope):
    source = SOURCE.with_name('enrolled.py')
    functions = [node for node in ast.walk(ast.parse(source.read_text()))
                 if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(functions) == 1
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(source), 'exec'), scope)
    return scope[name]


@pytest.mark.parametrize('action', ['inspect', 'trust', 'csr', 'install'])
def test_only_inspection_probes_the_pinned_boundary_before_upload(tmp_path, action):
    events = []
    reply = json.dumps({'success': True, 'result': {'read': True}}).encode()
    guest = SimpleNamespace(
        ssh_read_only_inspection=lambda script: events.append('read:' + script) or reply,
        put=lambda *args: events.append('put'),
        ssh=lambda *args: events.append('mutation'))
    if action != 'inspect':
        guest.ssh = lambda *args: events.append('mutation') or reply
    function = enrolled_function('fixture', {'work': tmp_path, 'private_json': lambda *args: None,
        'nonce': 'owned', 'guest': guest, 'json': json, 'GuestError': GUEST.GuestError})
    assert function(action) == {'read': True}
    if action == 'inspect':
        assert events[0] == 'read:test "$(id -u)" = 0\n'
        assert events[1] == 'put' and len(events) == 3
    else:
        assert events == ['put', 'mutation']


def test_native_model_read_uses_its_already_staged_read_only_probe(tmp_path):
    guest = SimpleNamespace(put=Mock(), ssh_read_only_inspection=Mock(return_value=b'{"device":"fixture"}'))
    writes = Mock()
    function = enrolled_function('native_read', {'guest': guest, 'json': json, 'work': tmp_path,
                                                'private_json': writes})
    assert function('readback.json') == {'device': 'fixture'}
    guest.put.assert_not_called()
    guest.ssh_read_only_inspection.assert_called_once_with('/usr/local/bin/python3.13 /root/nethub-ci/native_model_probe.py\n')
    writes.assert_called_once_with(tmp_path / 'readback.json', {'device': 'fixture'})


@pytest.mark.parametrize('script', [None, {}, []])
def test_read_only_boundary_refuses_nonliteral_commands(script):
    guest = inspection_guest()
    guest.ssh = Mock()
    with pytest.raises(GUEST.GuestError, match='Only the fixed read-only'):
        guest.ssh_read_only_inspection(script)
    guest.ssh.assert_not_called()


@pytest.mark.parametrize('timeout', [False, True])
def test_unknown_or_timed_out_transfer_is_not_retried(tmp_path, monkeypatch, timeout):
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.directory, guest.ssh_port = tmp_path, 2222
    guest.ssh_read_only_inspection = Mock(return_value=b'')
    failure = GUEST.subprocess.TimeoutExpired(['private-argument'], 60,
        output=b'private-child', stderr=b'private-stderr')
    invoked = Mock(side_effect=failure) if timeout else Mock(return_value=
        SimpleNamespace(returncode=1, stdout=b'private-child', stderr=b'private-stderr'))
    monkeypatch.setattr(GUEST.subprocess, 'run', invoked)
    with pytest.raises(GUEST.GuestError) as caught:
        guest.put(tmp_path / 'input.json', 'native-fixture-input.json')
    assert str(caught.value) == ('private guest input transfer timed out' if timeout else
                                 'private guest input transfer failed: unclassified')
    assert invoked.call_count == 1
    assert list(tmp_path.glob('scp-*-private.log'))[0].read_bytes() == b'private-childprivate-stderr'


def test_staging_checks_the_owned_boundary_before_one_transfer(tmp_path, monkeypatch):
    guest = inspection_guest()
    guest.directory, guest.ssh_port = tmp_path, 2222
    guest.ssh = Mock(side_effect=[
        GUEST.GuestError('native inspection boundary failed: guest_ssh_connect_timeout'), b''])
    guest.ensure_ssh.return_value = True
    transferred = Mock(return_value=SimpleNamespace(returncode=0, stdout=b'', stderr=b''))
    monkeypatch.setattr(GUEST.subprocess, 'run', transferred)
    guest.put(tmp_path / 'input.json', 'native-fixture-input.json')
    assert guest.ssh.call_count == 2
    assert all(call.args == ('test "$(id -u)" = 0\n', 'native inspection boundary')
               for call in guest.ssh.call_args_list)
    guest.ensure_ssh.assert_called_once_with()
    assert transferred.call_count == 1
    assert transferred.call_args.args[0][0] == 'scp'
    assert guest.read_only_inspection_recoveries[0]['operation'] == 'inspection_preflight'
    GUEST.validate_read_only_inspection_recoveries(guest.read_only_inspection_recoveries, require_completed=True)


@pytest.mark.parametrize('kind', ['guest_ssh_host_key', 'guest_ssh_authentication'])
def test_staging_refuses_identity_failure_before_upload(tmp_path, monkeypatch, kind):
    guest = inspection_guest()
    guest.directory, guest.ssh_port = tmp_path, 2222
    guest.ssh = Mock(side_effect=GUEST.GuestError('native inspection boundary failed: ' + kind))
    transferred = Mock()
    monkeypatch.setattr(GUEST.subprocess, 'run', transferred)
    with pytest.raises(GUEST.GuestError):
        guest.put(tmp_path / 'input.json', 'native-fixture-input.json')
    transferred.assert_not_called()
    guest.ensure_ssh.assert_not_called()
    assert guest.read_only_inspection_recoveries == []


def test_invalid_staging_name_is_refused_before_boundary_probe(tmp_path):
    guest = inspection_guest()
    guest.ssh = Mock()
    with pytest.raises(GUEST.GuestError, match='Invalid private guest staging name'):
        guest.put(tmp_path / 'input.json', '../foreign-input.json')
    guest.ssh.assert_not_called()


def test_banner_timeout_is_distinct_but_keeps_the_connect_timeout_recovery_behaviour():
    assert GUEST.ssh_transport_failure(b'ssh: Connection timed out during banner exchange') == 'guest_ssh_banner_timeout'
    assert GUEST.ssh_transport_failure(b'ssh: connect to host 127.0.0.1 port 2222: Connection timed out') == 'guest_ssh_connect_timeout'
    assert GUEST.validate_ssh_failure_kind('guest_ssh_banner_timeout') == 'guest_ssh_banner_timeout'
    item = {'operation': 'GUI_inspection', 'first_transport_failure': 'guest_ssh_banner_timeout', 'phase': 'completed',
            'listener_recovery': 'probe_only', 'read_completed': True, 'elapsed_ms': 1}
    GUEST.validate_read_only_inspection_recoveries([item], require_completed=True)
    guest = inspection_guest()
    guest.ssh = Mock(side_effect=[GUEST.GuestError('native fixture inspect failed: guest_ssh_banner_timeout'), b'verified read'])
    assert guest.ssh_read_only_inspection(INSPECT) == b'verified read'
    guest.ensure_ssh.assert_called_once_with()
    assert guest.read_only_inspection_recoveries[0]['first_transport_failure'] == 'guest_ssh_banner_timeout'


# ---- settle observer recovery ----------------------------------------------------------------

def observer_guest(outputs, ssh=None, now=100.0, monkeypatch=None):
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.process = SimpleNamespace(poll=lambda: None)
    guest.console = Mock()
    guest.console.command = Mock(side_effect=outputs)
    guest.ssh = ssh or Mock(return_value=b'')
    monkeypatch.setattr(GUEST.time, 'monotonic', lambda: now)
    return guest


def observation(state, category):
    return 'noise\r\nNH_SSHD_STATE=%s\r\nNH_SSHD_LOG=%s\r\n' % (state, category)


@pytest.mark.parametrize('broken', ['process', 'exited', 'console'])
def test_observer_recovery_sends_nothing_without_a_live_console(monkeypatch, broken):
    guest = observer_guest([], monkeypatch=monkeypatch)
    if broken == 'process':
        guest.process = None
    elif broken == 'exited':
        guest.process = SimpleNamespace(poll=lambda: 1)
    else:
        guest.console = None
    with pytest.raises(GUEST.GuestError):
        guest.recover_settle_observer(deadline=160)
    guest.ssh.assert_not_called()


@pytest.mark.parametrize('deadline', [90.0, 100.0, 109.9])
def test_observer_recovery_below_the_console_budget_sends_nothing(monkeypatch, deadline):
    guest = observer_guest([], monkeypatch=monkeypatch)
    result = guest.recover_settle_observer(deadline=deadline)
    assert result == {'sshd_pid_state': 'unknown', 'sshd_log_category': 'none',
                      'listener_recovery': 'not_attempted', 'reason': 'insufficient_budget'}
    guest.console.command.assert_not_called()
    guest.ssh.assert_not_called()
    assert not getattr(guest.console, 'unusable', False) is True


def test_restart_is_skipped_when_the_budget_ran_out_after_observation(monkeypatch):
    clock = [100.0]
    guest = observer_guest([observation('dead', 'none')], monkeypatch=monkeypatch)
    monkeypatch.setattr(GUEST.time, 'monotonic', lambda: clock[0])
    def observe(script, timeout):
        clock[0] += 5
        return observation('dead', 'none')
    guest.console.command = Mock(side_effect=observe)
    result = guest.recover_settle_observer(deadline=112)
    assert result['listener_recovery'] == 'not_attempted' and result['reason'] == 'insufficient_budget'
    guest.console.command.assert_called_once()
    guest.ssh.assert_not_called()


def test_observe_only_mode_never_restarts_a_dead_pid(monkeypatch):
    guest = observer_guest([observation('dead', 'sigterm')], monkeypatch=monkeypatch)
    result = guest.recover_settle_observer(deadline=160, restart=False)
    assert result == {'sshd_pid_state': 'dead', 'sshd_log_category': 'sigterm',
                      'listener_recovery': 'not_attempted'}
    guest.console.command.assert_called_once()
    guest.ssh.assert_not_called()


@pytest.mark.parametrize('which', [0, 1])
def test_console_command_failure_marks_the_console_unusable_and_restores_phase(monkeypatch, which):
    outputs = [observation('dead', 'none'), GUEST.GuestError('serial deadline')]
    if which == 0:
        outputs = [GUEST.GuestError('serial deadline')]
    guest = observer_guest(outputs, monkeypatch=monkeypatch)
    guest.console.phase = 'before'
    def run(script, timeout):
        guest.console.phase = 'serial_command'
        item = outputs.pop(0)
        if isinstance(item, Exception):
            raise item
        return item
    guest.console.command = Mock(side_effect=run)
    try:
        result = guest.recover_settle_observer(deadline=160)
    except GUEST.GuestError:
        result = None
    assert (result is None) == (which == 0)
    if result is not None:
        assert result['listener_recovery'] == 'failed'
    assert guest.console.unusable is True and guest.console.phase == 'before'
    guest.ssh.assert_not_called()


def test_successful_recovery_leaves_console_usable_and_restores_phase(monkeypatch):
    guest = observer_guest([observation('dead', 'none'), ''], monkeypatch=monkeypatch)
    guest.console.phase = 'before'
    guest.console.unusable = False
    guest.recover_settle_observer(deadline=160)
    assert guest.console.unusable is False and guest.console.phase == 'before'


@pytest.mark.parametrize('category', ['sigterm', 'none', 'other'])
def test_live_private_sshd_is_never_restarted(monkeypatch, category):
    guest = observer_guest([observation('alive', category)], monkeypatch=monkeypatch)
    result = guest.recover_settle_observer(deadline=160)
    assert result == {'sshd_pid_state': 'alive', 'sshd_log_category': category,
                      'listener_recovery': 'not_attempted'}
    guest.console.command.assert_called_once()
    guest.ssh.assert_not_called()
    script = guest.console.command.call_args.args[0]
    assert 'kill -0' in script and 'sshd.pid' in script and 'sshd-private.log' in script
    assert '"$ssh_daemon"' not in script and 'kill -' not in script.replace('kill -0', '')


def test_dead_private_sshd_restarts_with_the_ensure_ssh_command_and_verifies(monkeypatch):
    guest = observer_guest([observation('dead', 'sigterm'), ''], monkeypatch=monkeypatch)
    result = guest.recover_settle_observer(deadline=160)
    assert result == {'sshd_pid_state': 'dead', 'sshd_log_category': 'sigterm',
                      'listener_recovery': 'started_and_verified'}
    restart = guest.console.command.call_args_list[1]
    assert restart.args[0] == GUEST.SSHD_RESTART_SCRIPT
    guest.ssh.assert_called_once_with('test "$(id -u)" = 0\n', 'restored owned SSH boundary', timeout=15)
    assert all(token not in restart.args[0] for token in ('configctl', 'agentctl', 'frpc', 'ssh-keygen', 'known_hosts'))


def test_restart_command_is_the_one_ensure_ssh_sends():
    guest = GUEST.Guest.__new__(GUEST.Guest)
    guest.process = SimpleNamespace(poll=lambda: None)
    guest.console = Mock()
    guest.ssh = Mock(side_effect=[GUEST.GuestError('existing owned SSH probe failed: guest_ssh_connect_timeout'), b''])
    guest.ensure_ssh()
    assert guest.console.command.call_args.args == (GUEST.SSHD_RESTART_SCRIPT,)


def test_observer_recovery_timeouts_are_capped_by_the_deadline(monkeypatch):
    guest = observer_guest([observation('dead', 'none'), ''], monkeypatch=monkeypatch)
    guest.recover_settle_observer(deadline=112.5)
    assert [call.kwargs['timeout'] for call in guest.console.command.call_args_list] == [12.5, 12.5]
    assert guest.ssh.call_args.kwargs['timeout'] == 12.5


@pytest.mark.parametrize('fail', ['restart', 'verify'])
def test_failed_restart_or_verification_is_reported_closed(monkeypatch, fail):
    error = GUEST.GuestError('private detail')
    outputs = [observation('dead', 'other'), error if fail == 'restart' else '']
    guest = observer_guest(outputs, ssh=Mock(side_effect=error), monkeypatch=monkeypatch)
    result = guest.recover_settle_observer(deadline=160)
    assert result['listener_recovery'] == 'failed' and result['sshd_pid_state'] == 'dead'
    assert 'private' not in repr(result)


@pytest.mark.parametrize('output', ['', 'NH_SSHD_STATE=maybe\nNH_SSHD_LOG=other\n',
                                    'NH_SSHD_STATE=dead\nNH_SSHD_LOG=private\n'])
def test_unrecognised_observation_refuses_without_restart(monkeypatch, output):
    guest = observer_guest([output], monkeypatch=monkeypatch)
    with pytest.raises(GUEST.GuestError):
        guest.recover_settle_observer(deadline=160)
    guest.console.command.assert_called_once()
    guest.ssh.assert_not_called()


def test_observer_recovery_never_replaces_the_pinned_host_key(monkeypatch):
    guest = observer_guest([observation('dead', 'sigterm'), ''], monkeypatch=monkeypatch)
    guest.recover_settle_observer(deadline=160)
    scripts = ' '.join(call.args[0] for call in guest.console.command.call_args_list)
    assert 'host-key' not in scripts and 'ssh-keygen' not in scripts and 'known_hosts' not in scripts
