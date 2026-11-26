"""Host-side summaries of exported evidence; never change the test outcome."""
import json
import re


def display_text(value):
    text = str(value)
    text = re.sub(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)', '', text)
    text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]', '', text)
    return re.sub(r'[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', '', text)


def local_path(root, name):
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError('log reference escapes the exported evidence directory')
    return path


def log_excerpt(path):
    try:
        if not path.is_file():
            return {'logError': 'log unavailable: missing or not a regular file'}
        with path.open('rb') as source:
            size = source.seek(0, 2)
            source.seek(max(0, size - 4096))
            raw = source.read(4096)
        text = display_text(raw.decode('utf-8', errors='replace'))
        encoded = text.encode('utf-8')
        lines = encoded[-4096:].decode('utf-8', errors='ignore').splitlines()
        return {'excerpt': '\n'.join(lines[-20:]),
                'truncated': size > 4096 or len(encoded) > 4096 or len(lines) > 20,
                **({'logError': 'log is empty'} if not raw else {})}
    except OSError as error:
        return {'logError': f'log unavailable: {error}'}


def failure_detail(record, root, default_log=None):
    result = {key: record[key] for key in ('name', 'status', 'error', 'exitCode') if key in record}
    name = record.get('log', default_log)
    if name:
        try:
            path = local_path(root, name)
            result.update(log=str(path), **log_excerpt(path))
        except (OSError, ValueError, TypeError) as error:
            result['logError'] = f'log unavailable: {error}'
    else:
        result['logError'] = 'no local log was recorded'
    return result


def read_report(path):
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError('report must be an object')
    return value


def collect(entry, manifest, directory):
    """Enrich a backend entry after disposal, including unsuccessful exports."""
    backend = entry['backend']
    backend_dir = directory / backend
    notes, references, failures = list(entry.get('diagnosticErrors', [])), [], []
    worker_roots = [backend_dir / 'guest']
    stages = []
    qemu_dir = None
    if backend == 'qemu':
        reports = sorted(backend_dir.glob('*/report.json'))
        worker_roots = []
        if len(reports) == 1:
            qemu_dir = reports[0].parent
            references.append(str(reports[0]))
            worker_roots = [qemu_dir / 'guest-failure', qemu_dir / 'guest']
            try:
                report = read_report(reports[0])
                stages = report.get('stages', [])
                if not isinstance(stages, list) or any(
                        not isinstance(s, dict) or not isinstance(s.get('name'), str)
                        or not isinstance(s.get('status'), str) for s in stages):
                    raise ValueError('invalid QEMU stages')
                for field in ('exportError', 'diagnosticError', 'cleanupError'):
                    if report.get(field):
                        notes.append(f'{field}: {report[field]}')
            except (OSError, ValueError) as error:
                stages = []
                notes.append(f'QEMU report unavailable: {error}')
        elif len(reports) > 1:
            notes.append('QEMU evidence is ambiguous: more than one run report')
    else:
        receipt = backend_dir / 'cleanup.json'
        if receipt.is_file():
            try:
                cleanup = read_report(receipt)
                notes.extend(f'cleanup: {error}' for error in cleanup.get('errors', []))
                notes.extend(f'export: {error}' for error in cleanup.get('exportErrors', []))
            except (OSError, ValueError, TypeError) as error:
                notes.append(f'cleanup receipt unavailable: {error}')

    expected = {case['id'] + '-' + suffix for case in manifest['cases']
                for suffix in ('build', *manifest['toolModes'], 'gateway')}
    allowed = expected | {case['id'] + '-' + suffix for case in manifest['cases']
                          for suffix in ('cleanup', 'gateway-cleanup')}
    checks = {}
    matched = False
    for root in worker_roots:
        path = root / manifest['commit'] / 'matrix/report.json'
        if not path.is_file():
            continue
        references.append(str(path))
        try:
            report = read_report(path)
            records = report.get('checks')
            if (report.get('manifest') != manifest or not isinstance(records, list)
                    or any(not isinstance(r, dict) or not isinstance(r.get('name'), str)
                           or r['name'] not in allowed
                           or r.get('status') not in ('passed', 'failed', 'blocked', 'running', 'interrupted')
                           for r in records)):
                raise ValueError('worker report does not match the selected manifest/checks')
            matched = True
            for record in records:
                name = record['name']
                if name in checks:
                    continue
                checks[name] = record['status']
                if record['status'] != 'passed':
                    failures.append(failure_detail(record, path.parent, name + '.log'))
        except (OSError, ValueError, TypeError) as error:
            notes.append(f'worker report unavailable ({path}): {error}')

    if matched:
        entry['counts'] = {status: sum(checks.get(name) == status for name in expected)
                           for status in ('passed', 'failed', 'blocked', 'running', 'interrupted')}
        entry['counts']['notRun'] = len(expected - checks.keys())
    elif entry.get('prerequisites', {}).get('status') == 'ready':
        notes.append('Worker report unavailable; showing backend diagnostics instead.')

    for stage in stages:
        if stage.get('status') == 'passed' or (stage.get('name') == 'matrix' and failures):
            continue
        # Compatibility with reports written before explicit log metadata.
        default_log = {'matrix': 'matrix-candidate.log', 'smoke': 'smoke-candidate.log',
                       'candidate-install': 'install-candidate.log', 'boot': 'serial.log'}.get(stage.get('name'))
        failures.append(failure_detail(stage, directory,
                                       str(qemu_dir / default_log) if default_log else 'qemu.log'))
    if not failures and entry.get('status') != 'passed':
        record = {'name': entry.get('stage', backend), 'status': entry['status'],
                  'error': entry.get('error', 'backend did not complete')}
        for key in ('log', 'exitCode'):
            if key in entry:
                record[key] = entry[key]
        failures.append(failure_detail(record, directory,
                                       'qemu.log' if backend == 'qemu' else None))
    entry.update(failures=failures, evidenceReports=references, diagnosticErrors=notes)


def summary(report, directory):
    manifest = report['manifest']
    lines = [f'Profile matrix: {report["status"]}', f'Seed: {manifest["seed"]}',
             f'Commit: {manifest["commit"]}', f'Report: {directory / "report.json"}',
             f'Summary: {directory / "summary.txt"}']
    for entry in report['backends']:
        lines.extend(['', f'{entry["backend"]}: {entry["status"]}'])
        if not entry.get('failures') and entry.get('error'):
            lines.append(f'  {entry["error"]}')
        if 'counts' in entry:
            lines.append('  ' + ', '.join(f'{count} {"not run" if status == "notRun" else status}'
                                         for status, count in entry['counts'].items() if count))
        for failure in entry.get('failures', []):
            code = f' (exit {failure["exitCode"]})' if 'exitCode' in failure else ''
            lines.append(f'  {failure.get("name", "backend")}: {failure["status"]}{code}')
            if failure.get('error'):
                lines.append(f'    {failure["error"]}')
            if failure.get('excerpt'):
                lines.append('    Log excerpt' + (' (truncated)' if failure.get('truncated') else '') + ':')
                lines.extend('      ' + line for line in failure['excerpt'].splitlines())
            if failure.get('log'):
                lines.append(f'    Log: {failure["log"]}')
            if failure.get('logError'):
                lines.append(f'    {failure["logError"]}')
        for note in entry.get('diagnosticErrors', []):
            lines.append(f'  Diagnostic: {note}')
    return display_text('\n'.join(lines)) + '\n'
