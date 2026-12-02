"""Передача записей в регистрацию вне цикла обработки кадров."""

import json
import logging
import queue
import socket
import threading
from itertools import count

logger = logging.getLogger(__name__)


class Journal:
    def __init__(self, path):
        self.path = path
        self.pending = queue.Queue(maxsize=256)
        self.ids = count(1)
        self.stopped = threading.Event()
        self._counter_lock = threading.Lock()
        self._lost_packet_records = 0
        self.thread = threading.Thread(target=self.publish, daemon=True)

    @property
    def lost_packet_records(self):
        with self._counter_lock:
            return self._lost_packet_records

    def start(self):
        self.thread.start()

    def enqueue(self, command, fields):
        with self._counter_lock:
            request_id = next(self.ids)
            if not self.stopped.is_set():
                request = {'id': request_id, 'command': command, 'params': fields,
                           'ctx': {'subsystem': 'filter'}}
                try:
                    self.pending.put_nowait(request)
                    return
                except queue.Full:
                    pass
            if command == 'log_packet':
                self._lost_packet_records += 1
        logger.debug('Очередь регистрации недоступна. Запись %s потеряна', request_id)

    def _count_lost_packet(self, request):
        if request['command'] == 'log_packet':
            with self._counter_lock:
                self._lost_packet_records += 1

    def publish(self):
        while not self.stopped.is_set():
            try:
                request = self.pending.get(timeout=0.1)
            except queue.Empty:
                continue
            acknowledged = False
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                    conn.settimeout(0.35)
                    conn.connect(self.path)
                    conn.sendall((json.dumps(request, ensure_ascii=False) + '\n').encode('utf-8'))
                    with conn.makefile('rb') as reply_stream:
                        line = reply_stream.readline(65537)
                if len(line) > 65536 or not line.endswith(b'\n'):
                    raise ValueError('Неполный ответ регистрации')
                reply = json.loads(line.decode('utf-8'))
                if isinstance(reply, dict):
                    result = reply.get('result')
                    record_id = result.get('record_id') if isinstance(result, dict) else None
                    acknowledged = (
                        type(reply.get('id')) is int
                        and reply['id'] == request['id']
                        and reply.get('status') == 'ok'
                        and type(record_id) is int
                        and record_id > 0
                    )
                if not acknowledged:
                    logger.warning('Регистрация отклонила запись %s', request['id'])
            except (OSError, TypeError, ValueError, RecursionError) as error:
                logger.debug('Запись %s не подтверждена: %s', request['id'], error)
            finally:
                if not acknowledged:
                    self._count_lost_packet(request)
                self.pending.task_done()

    def stop(self):
        with self._counter_lock:
            self.stopped.set()
        if self.thread.ident is not None:
            self.thread.join()
        while True:
            try:
                request = self.pending.get_nowait()
            except queue.Empty:
                return
            self._count_lost_packet(request)
            self.pending.task_done()
