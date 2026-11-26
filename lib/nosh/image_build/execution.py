"""Deadline-aware owned process groups and bounded binary/log streaming."""
import codecs
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import threading
import time

from .contract import BuildError

PACKAGED_NODE = Path('/opt/notty/lib/notty/nosh-guard/current/payload/runtime/node')


class Cancelled(BuildError):
    pass


class DeadlineExceeded(BuildError):
    pass


def clean_environment():
    allowed = ('HOME', 'USER', 'LOGNAME', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS',
               'XDG_STATE_HOME', 'XDG_CONFIG_HOME')
    return {**{key: os.environ[key] for key in allowed if key in os.environ},
            'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}


def _trusted_executable(candidate):
    candidate = Path(candidate)
    try:
        resolved = candidate.resolve(strict=True)
        info = resolved.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or not os.access(resolved, os.X_OK)):
            return None
        # Check the original chain as well as the resolved chain: a writable
        # directory containing a symlink can redirect an otherwise trusted file.
        for ancestor in {*candidate.parents, *resolved.parents}:
            info = ancestor.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return None
        return str(resolved)
    except (OSError, RuntimeError):
        return None


def node_binary():
    for directory in clean_environment()['PATH'].split(os.pathsep):
        candidate = _trusted_executable(Path(directory) / 'node')
        if candidate:
            return candidate
    candidate = _trusted_executable(PACKAGED_NODE)
    if candidate:
        return candidate
    raise BuildError('install a root-owned Node executable on the system path or in the Nosh Guard host bundle')


def resource_doctor(*, probe=True):
    reasons = []
    if os.getuid() == 0:
        reasons.append('run image builds as an unprivileged operator, not root')
    for name in ('systemd-run', 'systemctl'):
        if not shutil.which(name, path=clean_environment()['PATH']):
            reasons.append(f'install {name} for resource isolation and audit logging')
    try:
        node_binary()
    except BuildError as error:
        reasons.append(str(error))
    controllers = Path('/sys/fs/cgroup/cgroup.controllers')
    if not controllers.is_file():
        reasons.append('cgroup v2 is required')
    elif not {'cpu', 'memory', 'pids'} <= set(controllers.read_text().split()):
        reasons.append('cgroup v2 CPU, memory, and pids controllers are required')
    if not reasons and probe:
        try:
            result = subprocess.run(['systemctl', '--user', 'show', '--property=Version'],
                                    env=clean_environment(), capture_output=True, timeout=5)
            if result.returncode:
                reasons.append('a working user systemd manager with delegated controllers is required')
        except (OSError, subprocess.TimeoutExpired):
            reasons.append('cannot contact the user systemd manager')
    return {'available': not reasons, 'reasons': reasons}


def scope_argv(unit, limits, command):
    return ['systemd-run', '--user', '--scope', '--quiet', '--collect', '--unit', unit,
            '--property', f"CPUQuota={limits['cpus'] * 100}%",
            '--property', f"MemoryMax={limits['memoryBytes']}",
            '--property', 'MemorySwapMax=0', '--property', f"TasksMax={limits['pids']}",
            '--', *map(str, command)]


def verify_scope(limits):
    """Check effective kernel ceilings before any untrusted build is started."""
    membership = next((line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                       if line.startswith('0::')), None)
    if not membership or membership == '/' or '..' in Path(membership).parts:
        raise BuildError('image-build worker has no private cgroup v2 scope')
    directory = Path('/sys/fs/cgroup') / membership.lstrip('/')
    if not directory.name.startswith('nosh-image-') or not directory.name.endswith('.scope'):
        raise BuildError('image-build worker is outside its authorized resource scope')
    for name, ceiling in [('memory.max', limits['memoryBytes']), ('pids.max', limits['pids']), ('memory.swap.max', 0)]:
        value = (directory / name).read_text().strip()
        if value == 'max' or int(value) > ceiling:
            raise BuildError(f'kernel did not enforce {name}')
    quota, period = (directory / 'cpu.max').read_text().split()
    if quota == 'max' or int(quota) > int(period) * limits['cpus']:
        raise BuildError('kernel did not enforce the CPU ceiling')


class _LogSanitizer:
    """Keep decoder/control/redaction state per stream, never per read chunk."""

    assignment = re.compile(r'''["']?\b(?P<key>[A-Za-z_][A-Za-z0-9_-]*)["']?[ \t]*[:=][ \t]*''')
    sensitive = re.compile(r'password|passwd|token|secret|authorization|api[_-]?key', re.I)

    def __init__(self, write, maximum):
        self.write = write
        self.maximum = min(maximum, 65536)
        self.decoder = codecs.getincrementaldecoder('utf-8')('replace')
        self.control = 'text'
        self.line = []
        self.line_bytes = 0
        self.awaiting_value = False

    def _line(self, newline=False):
        text = ''.join(self.line)
        self.line.clear()
        self.line_bytes = 0
        if self.awaiting_value and text.strip():
            text = '[redacted]'
            self.awaiting_value = False
        else:
            for match in self.assignment.finditer(text):
                if self.sensitive.search(match.group('key')):
                    self.awaiting_value = not text[match.end():].strip()
                    # Redact the full value, including multiword Authorization
                    # values and quoted secrets, without ambiguous nested regexes.
                    text = text[:match.end()] + '[redacted]'
                    break
        if text or newline:
            self.write((text + ('\n' if newline else '')).encode())

    def feed(self, data, final=False):
        for char in self.decoder.decode(data, final=final):
            value = ord(char)
            if self.control == 'csi':
                if 0x40 <= value <= 0x7e:
                    self.control = 'text'
                continue
            if self.control in ('string', 'string-escape'):
                if char == '\x07' or value == 0x9c or (self.control == 'string-escape' and char == '\\'):
                    self.control = 'text'
                else:
                    self.control = 'string-escape' if char == '\x1b' else 'string'
                continue
            if self.control == 'escape':
                if char == '[':
                    self.control = 'csi'
                elif char in ']PX^_':
                    self.control = 'string'
                elif 0x20 <= value <= 0x2f:
                    self.control = 'escape-intermediate'
                else:
                    self.control = 'text'
                continue
            if self.control == 'escape-intermediate':
                if not 0x20 <= value <= 0x2f:
                    self.control = 'text'
                continue
            if char == '\x1b':
                self.control = 'escape'
                continue
            if value == 0x9b:
                self.control = 'csi'
                continue
            if value in (0x90, 0x98, 0x9d, 0x9e, 0x9f):
                self.control = 'string'
                continue
            if char in '\r\n':
                self._line(newline=True)
            elif char == '\t' or (value >= 32 and not 0x7f <= value <= 0x9f):
                self.line.append(char)
                self.line_bytes += len(char.encode())
                if self.line_bytes > self.maximum:
                    raise BuildError('build log quota exceeded (unterminated line)')
        if final:
            self._line()


def _process_identity(process):
    try:
        # The start-time token prevents a retained Popen from signaling a reused
        # process-group ID after its original group has completely disappeared.
        return Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
    except FileNotFoundError:
        return None


class Execution:
    def __init__(self, run_dir, request, deadline=None):
        self.run_dir = Path(run_dir)
        self.request = request
        self.deadline = deadline or time.monotonic() + request['maxSeconds']
        self.log_path = self.run_dir / 'build.log'
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.getuid() or info.st_mode & 0o077):
            os.close(fd)
            raise BuildError('unsafe build log')
        self.log = os.fdopen(fd, 'ab', buffering=0)
        self.log_size = info.st_size
        self.lock = threading.Lock()
        self.error = None
        self.reported_error = None
        self.processes = []
        self.threads = []
        self.pump_stops = {}
        self.closed = False
        self.cleanup_complete = False
        if self.log_size > request['limits']['logBytes']:
            self.log.close()
            self.closed = True
            raise BuildError('existing build log exceeds quota')

    def remaining(self):
        self.check_cancelled()
        return max(0.01, self.deadline - time.monotonic())

    def check_cancelled(self):
        if self.error:
            self.reported_error = self.error
            raise self.error
        if self.closed:
            raise BuildError('build execution is closed')
        if (self.run_dir / 'cancel').exists():
            self._set_error(Cancelled('image build cancelled by operator'))
            self.reported_error = self.error
            raise self.error
        if time.monotonic() >= self.deadline:
            self._set_error(DeadlineExceeded('image build deadline exceeded'))
            self.reported_error = self.error
            raise self.error

    def message(self, text):
        self.check_cancelled()
        try:
            self._log((str(text) + '\n').encode())
        except BuildError as error:
            self._set_error(error)
        self.check_cancelled()

    def _set_error(self, error):
        with self.lock:
            if self.error is None:
                self.error = error

    def _log(self, data):
        _LogSanitizer(self._write_log, self.request['limits']['logBytes']).feed(data, final=True)

    def _write_log(self, payload):
        with self.lock:
            if self.error:
                raise self.error
            if self.log_size + len(payload) > self.request['limits']['logBytes']:
                self.error = BuildError('build log quota exceeded')
                raise self.error
            try:
                self.log.write(payload)
                self.log_size += len(payload)
            except OSError as error:
                self.error = BuildError(f'cannot retain build log: {error}')
                raise self.error from error

    def _pump(self, source, stop, output=None):
        total = 0
        sanitizer = _LogSanitizer(self._write_log, self.request['limits']['logBytes']) if output is None else None
        try:
            descriptor = source.fileno()
            os.set_blocking(descriptor, False)
            with selectors.DefaultSelector() as selector:
                selector.register(descriptor, selectors.EVENT_READ)
                while not stop.is_set():
                    if not selector.select(0.05):
                        continue
                    try:
                        chunk = os.read(descriptor, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        break
                    if sanitizer:
                        sanitizer.feed(chunk)
                    else:
                        total += len(chunk)
                        if total > self.request['limits']['artifactBytes']:
                            raise BuildError('output transfer exceeds artifact quota')
                        output.write(chunk)
            if sanitizer:
                sanitizer.feed(b'', final=True)
        except BuildError as error:
            self._set_error(error)
        except (OSError, ValueError) as error:
            self._set_error(BuildError(f'build output transfer failed: {error}'))
        finally:
            source.close()

    def _start_pump(self, pipe, sink=None):
        stop = threading.Event()
        thread = threading.Thread(target=self._pump, args=(pipe, stop, sink), daemon=True)
        self.threads.append(thread)
        self.pump_stops[thread] = stop
        thread.start()
        return thread

    def _join_pumps(self, threads):
        deadline = time.monotonic() + 1
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        lingering = [thread for thread in threads if thread.is_alive()]
        if lingering:
            for thread in lingering:
                self.pump_stops[thread].set()
            for thread in lingering:
                thread.join(timeout=1)
            if any(thread.is_alive() for thread in lingering):
                raise BuildError('build output reader could not be stopped')
            raise BuildError('build output pipe remained open after its process group stopped')

    def _register(self, process):
        process._nosh_image_identity = _process_identity(process)
        self.processes.append(process)

    def start(self, argv, cwd=None, env=None, stdin=None, stdout=None, stderr=None):
        self.check_cancelled()
        process = subprocess.Popen([str(item) for item in argv], cwd=cwd,
                                   env={**clean_environment(), **(env or {})},
                                   stdin=stdin if stdin is not None else subprocess.DEVNULL,
                                   stdout=stdout if stdout is not None else subprocess.PIPE,
                                   stderr=stderr if stderr is not None else subprocess.PIPE,
                                   start_new_session=True)
        self._register(process)
        for pipe in (process.stdout, process.stderr):
            if pipe is not None:
                self._start_pump(pipe)
        return process

    def stop(self, process):
        if process not in self.processes:
            raise BuildError('refusing to stop an unowned process')
        if getattr(process, '_nosh_image_stopped', False):
            return
        for signum in (signal.SIGTERM, signal.SIGKILL):
            current = _process_identity(process)
            if current is not None and current != process._nosh_image_identity:
                raise BuildError('refusing to signal a reused process identity')
            try:
                os.killpg(process.pid, signum)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        process.wait(timeout=3)
        process._nosh_image_stopped = True

    def run(self, argv, cwd=None, env=None, input_path=None, output_path=None):
        self.check_cancelled()
        source = None
        output = None
        local_threads = []
        process = None
        try:
            if input_path is not None:
                fd = os.open(input_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                source = os.fdopen(fd, 'rb')
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise BuildError('build transfer input must be a regular file')
            if output_path is not None:
                fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                output = os.fdopen(fd, 'wb')
            process = subprocess.Popen([str(item) for item in argv], cwd=cwd,
                                       env={**clean_environment(), **(env or {})},
                                       stdin=source or subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       start_new_session=True)
            self._register(process)
            for pipe, sink in ((process.stdout, output), (process.stderr, None)):
                local_threads.append(self._start_pump(pipe, sink))
            while process.poll() is None:
                self.check_cancelled()
                time.sleep(min(0.05, self.remaining()))
            for thread in local_threads:
                while thread.is_alive():
                    self.check_cancelled()
                    thread.join(0.05)
            self.check_cancelled()
            if process.returncode:
                raise BuildError(f'{Path(str(argv[0])).name} exited with status {process.returncode}; see build.log')
        finally:
            try:
                if process is not None:
                    self.stop(process)
            finally:
                try:
                    self._join_pumps(local_threads)
                finally:
                    if source:
                        source.close()
                    if output and not any(thread.is_alive() for thread in local_threads):
                        output.close()

    def close(self):
        if self.closed:
            return
        failures = []
        for process in reversed(self.processes):
            try:
                self.stop(process)
            except (BuildError, OSError, subprocess.SubprocessError) as error:
                failures.append(str(error))
        try:
            self._join_pumps(self.threads)
        except BuildError as error:
            failures.append(str(error))
        if not any(thread.is_alive() for thread in self.threads):
            self.log.close()
            self.closed = True
        if failures:
            raise BuildError('process cleanup failed: ' + '; '.join(failures))
        self.cleanup_complete = True
        if self.error is None:
            if (self.run_dir / 'cancel').exists():
                self._set_error(Cancelled('image build cancelled by operator'))
            elif time.monotonic() >= self.deadline:
                self._set_error(DeadlineExceeded('image build deadline exceeded'))
        if self.error is not None and self.error is not self.reported_error:
            self.reported_error = self.error
            raise self.error
