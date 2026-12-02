#!/usr/bin/env python3
"""Run the team rehearsal using a fresh copy of the current Linux sources."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_DIRS = ('demo', 'deploy', 'traffic-firewall', 'fw-integrity', 'fw-log', 'fw-management')
UNIT_SUITES = ('traffic-firewall', 'fw-integrity', 'fw-log', 'fw-management')
SCENARIOS = {
    'filtering': 'smoke.py',
    'integrity': 'integrity_smoke.py',
    'nat': 'nat_smoke.py',
    'conntrack': 'state_smoke.py',
    'stateful-nat': 'stateful_nat_smoke.py',
    'management': 'management_smoke.py',
    'operations': 'operations_smoke.py',
    'configuration': 'configuration_smoke.py',
    'network': 'network_smoke.py',
    'deployment': 'deployment_smoke.py',
}
REQUIRED_TOOLS = ('ip', 'tcpdump', 'ethtool', 'openssl', 'setpriv', 'ssh', 'ssh-keygen', 'nft', 'unshare',
                  'nsenter', 'systemctl', 'systemd-analyze')


def copy_sources(destination):
    ignore = shutil.ignore_patterns('docs', '*.pdf', '*.log', '__pycache__', '*.pyc',
                                    '.pytest_cache', '.git', '.venv', 'venv')
    for folder in SOURCE_DIRS:
        shutil.copytree(ROOT / folder, destination / folder, ignore=ignore)
    digest = hashlib.sha256()
    files = sorted(path for path in destination.rglob('*') if path.is_file())
    for path in files:
        digest.update(path.relative_to(destination).as_posix().encode('utf-8'))
        digest.update(b'\0' + hashlib.sha256(path.read_bytes()).digest())
    return {'files': len(files), 'sha256': digest.hexdigest()}


def run_case(name, command, cwd, evidence_dir, env, evidence=None):
    log_path = evidence_dir / f'{name}.log'
    with log_path.open('wb') as log:
        try:
            process = subprocess.run(command, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                                     timeout=180 if evidence is None else None)
            exit_code = process.returncode
        except subprocess.TimeoutExpired:
            exit_code = 124
    passed = exit_code == 0 and (evidence is None or evidence.is_file())
    print(f'{name} {"PASS" if passed else "FAIL"}', flush=True)
    if not passed:
        print(log_path.read_text(encoding='utf-8', errors='replace')[-3000:], file=sys.stderr, flush=True)
    result = {'passed': passed, 'exit_code': exit_code, 'log': log_path.name}
    if evidence is not None and evidence.is_file():
        result['evidence'] = evidence.name
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-dir', required=True, type=Path, help='New or empty output directory')
    args = parser.parse_args(argv)
    if sys.platform != 'linux' or sys.version_info < (3, 13) or os.geteuid() != 0:
        parser.error('Run on the isolated Linux bench with Python 3.13 or newer and root access')
    missing = [command for command in REQUIRED_TOOLS if shutil.which(command) is None]
    if not Path('/usr/sbin/sshd').is_file() and shutil.which('sshd') is None:
        missing.append('sshd')
    if missing:
        parser.error('Missing commands: ' + ', '.join(missing))
    evidence_dir = args.evidence_dir.resolve()
    evidence_dir.mkdir(parents=True, exist_ok=True)
    if any(evidence_dir.iterdir()):
        parser.error('Use a new or empty evidence directory')
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTEST_DISABLE_PLUGIN_AUTOLOAD='1', LC_ALL='C.UTF-8')
    for name in ('PYTEST_ADDOPTS', 'PYTEST_PLUGINS'):
        env.pop(name, None)

    with tempfile.TemporaryDirectory(prefix='fw-rehearsal-src-') as name:
        stage = Path(name)
        stage.chmod(0o755)
        summary = {'python': sys.version.split()[0], 'source_snapshot': copy_sources(stage), 'cases': {}}
        cases = summary['cases']
        for component in UNIT_SUITES:
            suite_args = ('pytest', '-q', '-p', 'no:cacheprovider', 'tests') if component == 'fw-management' else (
                'unittest', 'discover', '-s', 'tests',
            )
            cases[f'unit-{component}'] = run_case(f'unit-{component}', [sys.executable, '-B', '-m', *suite_args],
                                                  stage / component, evidence_dir, env)
        for scenario, script in SCENARIOS.items():
            evidence = evidence_dir / f'{scenario}.json'
            command = [sys.executable, '-B', stage / 'demo' / script, '--evidence', evidence]
            cases[scenario] = run_case(scenario, command, stage, evidence_dir, env, evidence)

    summary['passed'] = all(result['passed'] for result in cases.values())
    report = evidence_dir / 'summary.json'
    report.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f'Rehearsal report {report}', flush=True)
    return 0 if summary['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
