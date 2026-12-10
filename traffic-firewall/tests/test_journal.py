import io
import json
import threading
import unittest
from unittest.mock import MagicMock, patch

from firewall.journal import Journal


class TestJournal(unittest.TestCase):
    def test_overflow_and_shutdown_count_only_packet_records(self):
        journal = Journal('log.sock')
        self.addCleanup(journal.stop)
        journal.enqueue('log_packet', {})
        for _ in range(journal.pending.maxsize - 1):
            journal.enqueue('log_event', {})
        journal.enqueue('log_event', {})
        journal.enqueue('log_packet', {})
        self.assertEqual(journal.lost_packet_records, 1)

        journal.stop()
        self.assertEqual(journal.lost_packet_records, 2)
        self.assertTrue(journal.pending.empty())
        journal.enqueue('log_event', {})
        journal.enqueue('log_packet', {})
        self.assertEqual(journal.lost_packet_records, 3)

    def test_worker_counts_failed_or_unconfirmed_packet_writes_without_retry(self):
        journal = Journal('log.sock')
        self.addCleanup(journal.stop)
        for command in ('log_packet', 'log_packet', 'log_packet', 'log_event', 'log_packet'):
            journal.enqueue(command, {})

        replies = (
            OSError('socket unavailable'),
            b'{"id":2,"status":"ok","result":{"record_id":17}}',
            b'{"id":3,"status":"error","error":{"code":"storage_error"}}\n',
            OSError('socket unavailable'),
            (json.dumps({'id': 5, 'status': 'ok', 'result': {'record_id': 18}}) + '\n').encode(),
        )
        finished = threading.Event()
        sockets = []

        def fake_socket(*_):
            reply = replies[len(sockets)]
            connection = MagicMock()
            sockets.append(connection)
            connection.__enter__.return_value = connection
            if isinstance(reply, OSError):
                connection.connect.side_effect = reply
            else:
                stream = io.BytesIO(reply)
                wrapper = MagicMock()
                wrapper.__enter__.return_value = wrapper

                def readline(size):
                    if len(sockets) == len(replies):
                        finished.set()
                    return stream.readline(size)

                wrapper.readline.side_effect = readline
                connection.makefile.return_value = wrapper
            return connection

        with (
            patch('firewall.journal.socket.AF_UNIX', create=True),
            patch('firewall.journal.socket.socket', side_effect=fake_socket),
            self.assertLogs('firewall.journal', level='WARNING'),
        ):
            journal.start()
            self.assertTrue(finished.wait(3))
            journal.stop()

        self.assertEqual(len(sockets), len(replies))
        self.assertEqual(journal.lost_packet_records, 3)
