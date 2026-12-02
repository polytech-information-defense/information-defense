"""Run the firewall's systemd units under a disposable private Linux manager."""

import contextlib
import errno
import json
import os
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


BOOTSTRAP = '''
set -eu
printf '%s\n' "$$" > "$1/cgroup.procs"
shift
exec unshare --mount --pid --fork --mount-proc --cgroup --kill-child=SIGKILL \
  /bin/sh -eu -c '
    mount --bind "$1" "$2"
    mount -t tmpfs -o mode=0755 tmpfs /run
    umount /sys/fs/cgroup
    mount -t cgroup2 none /sys/fs/cgroup
    export container=fw-lab SYSTEMD_UNIT_PATH="$3"
    exec /usr/lib/systemd/systemd --system --unit=fw-lab-manager.target --log-target=console
  ' sh "$@"
'''


def unit_argument(value):
    value = str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')
    return '"' + value.replace('%', '%%').replace('$', '$$') + '"'


def unit_command(command):
    return ' '.join(map(unit_argument, command))


class LabManager:
    def __init__(self, pid):
        self.pid = pid

    def run(self, *args, check=True):
        command = ['nsenter', '--target', str(self.pid), '--mount', '--pid', '--',
                   '/usr/bin/systemctl', '--no-pager', *args]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        if check and result.returncode:
            raise RuntimeError(f"Private systemctl {' '.join(args)} failed: {result.stderr.strip()}")
        return result

    def active(self, unit):
        return self.run('is-active', '--quiet', unit, check=False).returncode == 0

    def get(self, unit, field):
        return self.run('show', '--value', '--property', field, unit).stdout.strip()


@contextlib.contextmanager
def isolated_systemd(temp, namespace, units):
    """Use the named data namespace only for services that request it."""
    if os.geteuid() != 0:
        raise RuntimeError('The private systemd bench needs Linux root')
    source_netns = Path('/run/netns') / namespace
    if source_netns.parent != Path('/run/netns') or os.path.samestat(
        source_netns.stat(), Path('/proc/1/ns/net').stat(),
    ):
        raise RuntimeError('The bench requires a distinct named Linux network namespace')
    if temp.stat().st_uid != 0 or temp.stat().st_mode & 0o022:
        raise RuntimeError('The private systemd bench must use a root-owned working directory')
    unit_dir = temp / 'systemd-units'
    unit_dir.mkdir(mode=0o700)
    (unit_dir / 'fw-lab-manager.target').write_text('[Unit]\nDefaultDependencies=no\n', encoding='utf-8')
    for name, contents in units.items():
        if Path(name).name != name or not name.startswith('fw-lab-'):
            raise RuntimeError(f'Unexpected private unit name: {name}')
        (unit_dir / name).write_text(contents, encoding='utf-8')
    mount_target = temp / 'firewall.netns'
    mount_target.touch(mode=0o600, exist_ok=False)
    syntax = subprocess.run(['/usr/bin/systemd-analyze', 'verify', '--man=no', *(unit_dir / name for name in units)],
                            capture_output=True, text=True, timeout=15, env=dict(os.environ, SYSTEMD_UNIT_PATH=str(unit_dir)))
    if syntax.returncode:
        raise RuntimeError(f'Invalid private systemd units: {syntax.stderr.strip()}')
    group = Path('/sys/fs/cgroup') / f'fw-lab-{os.getpid()}-{temp.name}'
    group.mkdir()
    manager = None
    log_path = temp / 'systemd.log'
    try:
        with log_path.open('wb') as log:
            process = subprocess.Popen(['/bin/sh', '-c', BOOTSTRAP, 'sh', group, source_netns,
                                        mount_target, unit_dir], stdout=log, stderr=subprocess.STDOUT)
            try:
                until = time.monotonic() + 8
                while process.poll() is None and time.monotonic() < until:
                    children = Path(f'/proc/{process.pid}/task/{process.pid}/children')
                    pids = children.read_text().split() if children.exists() else []
                    if len(pids) == 1:
                        pid = int(pids[0])
                        control = Path(f'/proc/{pid}/root/run/systemd/private')
                        if control.exists() and stat.S_ISSOCK(control.stat().st_mode):
                            manager = LabManager(pid)
                            if manager.active('fw-lab-manager.target'):
                                break
                    time.sleep(0.05)
                else:
                    raise RuntimeError(f'Private systemd did not start: {log_path.read_text(errors="replace")}')
                environment = [f'{key}={os.environ[key]}' for key in ('PATH', 'PYTHONPATH', 'LD_LIBRARY_PATH')
                               if key in os.environ]
                manager.run('set-environment', 'LANG=C.UTF-8', *environment)
                yield manager
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
    finally:
        until = time.monotonic() + 3
        while (group / 'cgroup.events').read_text().splitlines()[0] != 'populated 0' and time.monotonic() < until:
            time.sleep(0.05)
        for directory in sorted((path for path in group.rglob('*') if path.is_dir()), reverse=True):
            directory.rmdir()
        group.rmdir()


def wait_socket(paths):
    deadline = time.monotonic() + 8
    for path in paths:
        while True:
            try:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.settimeout(0.2)
                    probe.connect(path)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise SystemExit(f'Socket failed to become ready: {path}') from None
                time.sleep(0.05)


def prepare_sockets(paths):
    for path in map(Path, paths):
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.geteuid():
            raise SystemExit(f'Unexpected socket path: {path}')
        try:
            with socket.socket(socket.AF_UNIX) as probe:
                probe.settimeout(0.2)
                probe.connect(str(path))
        except OSError as error:
            if error.errno == errno.ECONNREFUSED and os.path.samestat(metadata, path.lstat()):
                path.unlink()
                continue
            raise
        raise SystemExit(f'Socket already has a listener: {path}')


def report_exit(path, unit, result):
    if result == 'success':
        return
    event = {'code': 213, 'description': 'Аварийное завершение подсистемы',
             'time': datetime.now(timezone.utc).isoformat(), 'success': False,
             'subsystem': 'system', 'details': {'unit': unit, 'result': result}}
    request = {'id': 'systemd-exit', 'command': 'log_event', 'params': event, 'ctx': {'subsystem': 'system'}}
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(1)
            connection.connect(path)
            connection.sendall((json.dumps(request) + '\n').encode())
            with connection.makefile('rb') as reply:
                acknowledged = json.loads(reply.readline(4096)).get('status') == 'ok'
    except (OSError, ValueError):
        acknowledged = False
    if not acknowledged:
        print(json.dumps(event, ensure_ascii=False), file=sys.stderr, flush=True)


if __name__ == '__main__':
    operation, *params = sys.argv[1:]
    if operation == 'prepare':
        prepare_sockets(params)
    elif operation == 'ready':
        wait_socket(params)
    elif operation == 'exit':
        report_exit(*params)
    else:
        raise SystemExit(f'Unknown private service hook: {operation}')
