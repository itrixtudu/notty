#!/usr/bin/env python3
"""Bounded setup history preserves text while filtering streamed terminal controls."""

from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
from nosh.setup.message_history import MessageHistory


def visible(history):
    return re.sub(r'\x1b\[[0-9;:]*m', '', history.text)


class MessageHistoryTests(unittest.TestCase):
    def test_history_evicts_oldest_lines_and_counts_pending_line(self):
        history = MessageHistory(max_lines=3)
        history.feed('first\nsecond\nthird\nfourth')
        self.assertEqual(history.text, 'second\nthird\nfourth')
        self.assertEqual(history.dropped, 1)
        history.feed('\nfifth\n')
        self.assertEqual(history.text, 'third\nfourth\nfifth')
        self.assertEqual(history.dropped, 2)

    def test_byte_limit_includes_multibyte_text_and_partial_output(self):
        history = MessageHistory(max_bytes=20)
        history.feed('alpha\nββ\n漢字\n')
        history.feed('zzzzzzz')
        self.assertEqual(history.text, 'ββ\n漢字\nzzzzzzz')
        self.assertEqual(history.dropped, 1)
        self.assertLessEqual(history.byte_count + len(history.pending.encode('utf-8')), 20)

    def test_long_unterminated_stream_is_bounded_without_broken_unicode(self):
        history = MessageHistory(max_bytes=64)
        for _ in range(20):
            history.feed('雪' * 1000)
            self.assertLessEqual(len(history.text.encode('utf-8')), 64)
        self.assertNotIn('\ufffd', history.text)
        self.assertTrue(history.text.endswith('...'))
        history.feed('\nnormal\n')
        self.assertIn('normal', history.text)
        self.assertLessEqual(history.byte_count, 64)

    def test_default_history_line_and_byte_caps_apply_together(self):
        history = MessageHistory()
        history.feed('line\n' * 6000)
        self.assertEqual(len(history.lines), 5000)
        self.assertEqual(history.dropped, 1000)
        for _ in range(100):
            history.feed('x' * 16000 + '\n')
        self.assertLessEqual(len(history.lines) + bool(history.pending), 5000)
        self.assertLessEqual(history.byte_count + len(history.pending.encode('utf-8')), 1024 * 1024)

    def test_fragmented_sgr_colors_are_preserved(self):
        history = MessageHistory()
        for chunk in ('before ', '\x1b', '[3', '1', 'mred', '\x1b[', '0m after\n'):
            history.feed(chunk)
        self.assertEqual(history.text, 'before \x1b[31mred\x1b[0m after')

    def test_cursor_screen_and_mode_sequences_are_not_exposed(self):
        history = MessageHistory()
        history.feed('a\x1b[2Jb\x1b[1;1Hc\x1b[?25ld\x1b[?25he')
        history.feed('\x1b7f\x1b8g\x1b(0h')
        history.finish_stream()
        self.assertEqual(history.text, 'abcdefgh')

    def test_fragmented_osc_and_string_controls_drop_payloads(self):
        history = MessageHistory()
        for chunk in ('before\x1b]52;c;', 'private clipboard', '\x1b', '\\after',
                      '\x1b]0;window title\x07', '\x1bPdevice payload\x1b\\',
                      '\x1b_hidden APC\x1b\\', '\x1b^private message\x1b\\',
                      '\x1bXignored string\x1b\\end\n'):
            history.feed(chunk)
        self.assertEqual(history.text, 'beforeafterend')

    def test_c1_control_sequences_suppress_their_payloads(self):
        history = MessageHistory()
        history.feed('a\x9d52;c;clipboard\x9cb\x902;device\x9cc\x9b2Jd')
        history.finish_stream()
        self.assertEqual(history.text, 'abcd')

    def test_carriage_returns_and_split_crlf_keep_progress_readable(self):
        history = MessageHistory()
        history.feed('first\r')
        history.feed('\nsecond\rthird\n\nlast\n')
        self.assertEqual(history.text, 'first\nsecond\nthird\n\nlast')

    def test_plain_controls_are_removed_and_tabs_are_readable(self):
        history = MessageHistory()
        history.feed('a\0\x01\x07\x08\x7fb\tend\n')
        self.assertEqual(history.text, 'ab    end')

    def test_oversized_escape_sequence_is_bounded_and_discarded(self):
        history = MessageHistory()
        history.feed('before\x1b[')
        for _ in range(100):
            history.feed('1;' * 100)
        history.feed('mafter\n')
        self.assertEqual(history.text, 'beforeafter')

    def test_finish_flushes_partial_text_and_discards_incomplete_escape(self):
        history = MessageHistory()
        history.feed('partial\x1b[3')
        history.finish_stream()
        self.assertEqual(list(history.lines), ['partial'])
        self.assertEqual(history.pending, '')
        history.feed('next\n')
        self.assertEqual(history.text, 'partial\nnext')

    def test_append_error_preserves_markup_as_literal_text(self):
        history = MessageHistory()
        history.feed('partial output')
        history.append('[bold]failed[/bold] <file>\x1b[2J', error=True)
        self.assertEqual(visible(history), 'partial output\nError: [bold]failed[/bold] <file>')

    def test_inserted_status_does_not_end_an_incomplete_output_control(self):
        history = MessageHistory()
        history.feed('prefix\x1b]52;c;')
        history.append('Interrupting the running command…')
        history.feed('private clipboard payload\x1b\\suffix\n')
        self.assertEqual(visible(history), 'prefix\nInterrupting the running command…\nsuffix')

    def test_clear_erases_content_and_retains_stream_filter_state(self):
        history = MessageHistory(max_lines=2)
        history.feed('first\nsecond\nthird\npartial\x1b]52;c;')
        revision = history.revision
        history.clear()
        self.assertEqual(history.text, '')
        self.assertEqual(history.byte_count, 0)
        self.assertEqual(history.dropped, 0)
        self.assertGreater(history.revision, revision)
        history.feed('clipboard remainder\x1b\\fresh output\n')
        self.assertEqual(history.text, 'fresh output')


if __name__ == '__main__':
    unittest.main()
