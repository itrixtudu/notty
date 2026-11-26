"""Bounded, session-only setup messages and streaming terminal-text filtering."""

from collections import deque
import re


class MessageHistory:
    def __init__(self, *, max_lines=5000, max_bytes=1024 * 1024):
        self.max_lines = max_lines
        self.max_bytes = max_bytes
        self.lines = deque()
        self.pending = ''
        self.byte_count = 0
        self.revision = 0
        self.generation = 0
        self.dropped = 0
        self._state = 'text'
        self._escape = ''
        self._cr = False

    def clear(self):
        self.lines.clear()
        self.pending = ''
        self.byte_count = 0
        self.dropped = 0
        # A producer may be halfway through a suppressed escape sequence.
        # Clearing visible history must not expose its remaining payload.
        self.revision += 1
        self.generation += 1

    def _filter(self, text):
        output = []
        for char in text:
            if self._state == 'text':
                if char == '\x1b':
                    self._state = 'escape'
                elif char == '\x9b':
                    self._state, self._escape = 'csi', ''
                elif char in ('\x90', '\x98', '\x9d', '\x9e', '\x9f'):
                    self._state = 'string'
                elif char in ('\r', '\n'):
                    if char != '\n' or not self._cr:
                        output.append('\n')
                    self._cr = char == '\r'
                elif char == '\t':
                    output.append('    ')
                    self._cr = False
                elif ord(char) >= 32 and not 127 <= ord(char) <= 159:
                    output.append(char)
                    self._cr = False
            elif self._state == 'escape':
                self._escape = ''
                if char == '[':
                    self._state = 'csi'
                elif char in (']', 'P', 'X', '^', '_'):
                    self._state = 'string'
                elif ' ' <= char <= '/':
                    self._state = 'intermediate'
                else:
                    self._state = 'text'
            elif self._state == 'csi':
                if '@' <= char <= '~':
                    if (char == 'm' and re.fullmatch(r'[0-9;]*', self._escape)
                            and all(int(value or '0') <= 255 for value in self._escape.split(';'))):
                        output.append('\x1b[' + self._escape + 'm')
                    self._state = 'text'
                    self._escape = ''
                elif len(self._escape) < 128:
                    self._escape += char
                else:
                    self._state = 'discard-csi'
            elif self._state == 'discard-csi':
                if '@' <= char <= '~':
                    self._state = 'text'
                    self._escape = ''
            elif self._state == 'intermediate':
                if '0' <= char <= '~':
                    self._state = 'text'
            elif self._state == 'string':
                if char in ('\x07', '\x9c'):
                    self._state = 'text'
                elif char == '\x1b':
                    self._state = 'string-end'
            elif self._state == 'string-end':
                self._state = 'text' if char == '\\' else 'string'
        return ''.join(output)

    def feed(self, text):
        clean = self._filter(text)
        if not clean:
            return
        parts = (self.pending + clean).split('\n')
        self.pending = parts.pop()
        for line in parts:
            line = self._bounded_line(line)
            self.lines.append(line)
            self.byte_count += len(line.encode('utf-8')) + 1
        self.pending = self._bounded_line(self.pending)
        pending_bytes = len(self.pending.encode('utf-8'))
        while self.lines and (len(self.lines) + bool(self.pending) > self.max_lines
                              or self.byte_count + pending_bytes > self.max_bytes):
            self.byte_count -= len(self.lines.popleft().encode('utf-8')) + 1
            self.dropped += 1
        self.revision += 1

    def _bounded_line(self, line):
        # Bound a newline-free producer as well as ordinary lines. UTF-8 is never
        # cut inside a character, and the truncation marker is literal text.
        limit = min(16384, max(1, self.max_bytes - 1))
        encoded = line.encode('utf-8')
        if len(encoded) <= limit:
            return line
        return encoded[:max(0, limit - 3)].decode('utf-8', errors='ignore') + '.' * min(3, limit)

    def finish_stream(self):
        self._state = 'text'
        self._escape = ''
        self._cr = False
        if self.pending:
            self.feed('\n')

    def append(self, message, *, error=False):
        stream_state = (self._state, self._escape, self._cr)
        self.finish_stream()
        self.feed(('\x1b[0;31mError: ' if error else '\x1b[0m') + str(message) + '\x1b[0m\n')
        self.finish_stream()
        self._state, self._escape, self._cr = stream_state

    @property
    def text(self):
        return '\n'.join((*self.lines, self.pending)) if self.pending else '\n'.join(self.lines)
