"""Regression coverage for mapping disconnect cleanup and early HTTP timeouts."""
import errno
import io
import os
import unittest
from pathlib import Path
from types import SimpleNamespace

from openkapsel.mapping.mapping_io import RemoteFile
from openkapsel.server_runtime.http_support import HttpSupportMixin, LOGGER


class DisconnectedRemoteFileTests(unittest.TestCase):
    def _file(self, close_error):
        calls = []

        def call(row, operation, args):
            calls.append(operation)
            if operation == "close" and close_error is not None:
                raise close_error

        raw = RemoteFile.__new__(RemoteFile)
        io.RawIOBase.__init__(raw)
        raw.files = SimpleNamespace(call=call)
        raw.row = {"id": "test"}
        raw.handle = "previous-generation:1"
        raw._remote_closed = False
        raw.mode = "r"
        raw.offset = 0
        return raw, calls

    def test_disconnect_errors_during_close_do_not_replace_read_failure(self):
        for code in (errno.ESTALE, errno.EHOSTDOWN, errno.ECONNRESET, errno.ENOTCONN, errno.EPIPE):
            with self.subTest(code=code):
                raw, calls = self._file(OSError(code, "session already gone"))
                raw.close()
                raw.close()
                self.assertTrue(raw.closed)
                self.assertEqual(["close"], calls)

    def test_other_close_errors_still_propagate(self):
        raw, calls = self._file(OSError(errno.EACCES, "unexpected close failure"))
        with self.assertRaises(OSError) as caught:
            raw.close()
        self.assertEqual(caught.exception.errno, errno.EACCES)
        self.assertTrue(raw.closed)
        self.assertEqual(["close"], calls)

    def test_original_fstat_error_preserved_when_close_also_fails(self):
        class FailingFiles:
            def relative(self, row, path):
                return "example.txt"

            def call(self, row, operation, args):
                if operation == "open":
                    return "g:1"
                if operation == "fstat":
                    raise OSError(errno.EIO, "original metadata failure")
                if operation == "close":
                    raise OSError(errno.EACCES, "cleanup failure")
                raise AssertionError(operation)

        with self.assertRaises(OSError) as caught:
            RemoteFile(FailingFiles(), {"id": "test"}, Path("/tmp/example.txt"), os.O_RDONLY)
        self.assertEqual(caught.exception.errno, errno.EIO)


class ProviderCloseReasonTests(unittest.TestCase):
    def test_server_records_tcp_eof_reason(self):
        import threading
        from unittest.mock import patch
        from openkapsel.mapping.mapping_transport import ProviderSession

        provider = ProviderSession.__new__(ProviderSession)
        provider.closed = False
        provider.ready = True
        provider.socket = SimpleNamespace(recv=lambda size: b"")
        provider.end_reason = "not_started"
        with patch.object(ProviderSession, "close"):
            provider.run(lambda: None)
        self.assertEqual("tcp_eof", provider.end_reason)

    def test_server_records_websocket_close_code_without_peer_reason(self):
        import threading
        from unittest.mock import patch
        from wsproto.events import CloseConnection
        from openkapsel.mapping.mapping_transport import ProviderSession

        provider = ProviderSession.__new__(ProviderSession)
        provider.closed = False
        provider.ready = True
        provider.socket = SimpleNamespace(recv=lambda size: b"websocket-frame")
        provider.lock = threading.RLock()
        close = CloseConnection(code=1000, reason="private peer message")
        provider.ws = SimpleNamespace(receive_data=lambda data: None, events=lambda: [close])
        provider.end_reason = "not_started"
        with patch.object(ProviderSession, "close"):
            provider.run(lambda: None)
        self.assertEqual("websocket_close_1000", provider.end_reason)
        self.assertNotIn("private", provider.end_reason)


class EarlyHttpLogTests(unittest.TestCase):
    def test_socket_timeout_before_path_exists_is_loggable(self):
        handler = SimpleNamespace(
            server=SimpleNamespace(config=SimpleNamespace(url_base_path="/kapsel")),
            address_string=lambda: "127.0.0.1",
        )
        with self.assertLogs(LOGGER, level="INFO") as captured:
            HttpSupportMixin.log_message(handler, "Request timed out: %r", TimeoutError("timed out"))
        self.assertIn("Request timed out", "\n".join(captured.output))


if __name__ == "__main__":
    unittest.main()
