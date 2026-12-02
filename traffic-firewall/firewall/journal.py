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
        self.thread = threading.Thread(target=self.publish, daemon=True)

    def start(self):
        self.thread.start()

    def enqueue(self, command, fields):
        request = {'id': next(self.ids), 'command': command, 'params': fields,
                   'ctx': {'subsystem': 'filter'}}
        try:
            self.pending.put_nowait(request)
        except queue.Full:
            logger.debug('Очередь регистрации заполнена. Запись %s потеряна', request['id'])

    def publish(self):
        while not self.stopped.is_set():
            try:
                request = self.pending.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                    conn.settimeout(0.35)
                    conn.connect(self.path)
                    conn.sendall((json.dumps(request, ensure_ascii=False) + '\n').encode('utf-8'))
                    with conn.makefile('rb') as reply_stream:
                        reply = json.loads(reply_stream.readline(65537))
                if not isinstance(reply, dict) or reply.get('id') != request['id'] or reply.get('status') != 'ok':
                    logger.warning('Регистрация отклонила запись %s', request['id'])
            except (OSError, ValueError) as error:
                logger.debug('Запись %s не подтверждена: %s', request['id'], error)
            finally:
                self.pending.task_done()

    def stop(self):
        self.stopped.set()
        self.thread.join()
