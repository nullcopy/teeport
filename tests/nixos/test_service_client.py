from contextlib import redirect_stdout
import io
import json
import socket
import unittest
from unittest.mock import patch

from service_client import (
    SHUTDOWN_RESPONSE_MAX, SHUTDOWN_TIMEOUT_BODY, assert_request_pending,
    assert_shutdown_response, incomplete_chat_request, read_shutdown_response,
)


def fixed_timeout(request_id=b"a" * 32):
    return (
        b"HTTP/1.1 408 Error\r\nConnection: close\r\n"
        b"Content-Type: application/json\r\nCache-Control: no-store\r\n"
        b"X-Content-Type-Options: nosniff\r\nX-Request-ID: " + request_id
        + b"\r\nContent-Length: " + str(len(SHUTDOWN_TIMEOUT_BODY)).encode()
        + b"\r\nX-Should-Retry: false\r\n\r\n" + SHUTDOWN_TIMEOUT_BODY
    )


class FakeSocket:
    def __init__(self, *parts):
        self.parts = iter(parts)
        self.timeouts = []
        self.flags = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def recv(self, size, flags=0):
        self.flags.append(flags)
        value = next(self.parts)
        if isinstance(value, Exception):
            raise value
        assert len(value) <= size
        return value


def read_fake_shutdown(pending):
    with patch("service_client.time.monotonic", return_value=0):
        return read_shutdown_response(pending, deadline=11)


class ShutdownFixtureTests(unittest.TestCase):
    def test_authenticated_request_is_exactly_one_byte_short(self):
        request = incomplete_chat_request("synthetic_key", "synthetic_prompt")
        head, body = request.split(b"\r\n\r\n")
        self.assertIn(b"\r\nAuthorization: Bearer synthetic_key\r\n", head)
        self.assertIn(b"\r\nContent-Type: application/json\r\n", head)
        self.assertIn(b"\r\nAccept: application/json\r\n", head)
        length = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
        self.assertEqual(len(body), length - 1)
        self.assertEqual(json.loads(body + b"}")["messages"][0]["content"], "synthetic_prompt")

    def test_pre_stop_peek_must_time_out_without_data(self):
        pending = FakeSocket(socket.timeout())
        with redirect_stdout(io.StringIO()):
            assert_request_pending(pending)
        self.assertEqual(pending.timeouts, [0.2])
        self.assertEqual(pending.flags, [socket.MSG_PEEK])
        for part in [b"H", b"", ConnectionResetError()]:
            with self.subTest(part=type(part)), redirect_stdout(io.StringIO()), self.assertRaises(AssertionError):
                assert_request_pending(FakeSocket(part))
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(AssertionError):
            assert_request_pending(FakeSocket(b"HTTP/1.1 401 Error\r\nsynthetic_key"))
        self.assertIn("status_class=401 bytes=33", output.getvalue())
        self.assertNotIn("synthetic_key", output.getvalue())

    def test_only_empty_or_exact_fixed_408_may_close(self):
        for data in [b"", fixed_timeout()]:
            for terminal in ["eof", "reset"]:
                with self.subTest(count=len(data), terminal=terminal), redirect_stdout(io.StringIO()):
                    assert_shutdown_response(
                        data, terminal, [b"synthetic_key", b"synthetic_prompt"],
                        process_alive=False, within_deadline=True,
                    )

    def test_request_id_is_format_validated_not_a_fixed_value(self):
        for request_id in [b"0123456789abcdef" * 2, b"f" * 32, b"0" * 32]:
            with self.subTest(request_id=request_id), redirect_stdout(io.StringIO()):
                assert_shutdown_response(
                    fixed_timeout(request_id), "eof", [],
                    process_alive=False, within_deadline=True,
                )

    def test_rejects_other_status_headers_body_and_trailing_bytes(self):
        response = fixed_timeout()
        invalid = [
            response.replace(b"408 Error", b"200 OK"),
            response.replace(b"408 Error", b"401 Error"),
            response.replace(b"408 Error", b"408 Request Timeout"),
            response.replace(b"X-Should-Retry: false", b"X-Should-Retry: true"),
            response.replace(b"request_timeout", b"internal_error"),
            response.replace(b"Connection: close", b"Connection: keep-alive"),
            response.replace(b"Cache-Control: no-store", b"Cache-Control: public"),
            response.replace(b"X-Request-ID: " + b"a" * 32, b"X-Request-ID: caller_supplied"),
            fixed_timeout(b"a" * 31),
            fixed_timeout(b"a" * 33),
            fixed_timeout(b"A" * 32),
            response.replace(b"Content-Length: ", b"Transfer-Encoding: "),
            response.replace(b"\r\n\r\n", b"\r\nSet-Cookie: unexpected\r\n\r\n", 1),
            response.replace(b"\r\n\r\n", b"\r\nX-Should-Retry: false\r\n\r\n", 1),
            response + b"trailing",
            response + response,
            response[:-1],
            b"arbitrary HTTP",
        ]
        for data in invalid:
            with self.subTest(index=invalid.index(data)), redirect_stdout(io.StringIO()), self.assertRaises(AssertionError):
                assert_shutdown_response(
                    data, "eof", [], process_alive=False, within_deadline=True,
                )

    def test_rejects_timeouts_and_missing_closure_even_with_valid_bytes(self):
        for terminal in ["timeout", "limit", "socket_error"]:
            for data in [b"", fixed_timeout()]:
                with self.subTest(terminal=terminal), redirect_stdout(io.StringIO()), self.assertRaises(AssertionError):
                    assert_shutdown_response(
                        data, terminal, [], process_alive=False, within_deadline=True,
                    )

    def test_live_process_fails_even_with_a_closed_valid_response(self):
        for data in [b"", fixed_timeout()]:
            output = io.StringIO()
            with self.subTest(count=len(data)), redirect_stdout(output), self.assertRaises(AssertionError):
                assert_shutdown_response(
                    data, "eof", [], process_alive=True, within_deadline=True,
                )
            self.assertIn("process=alive", output.getvalue())

    def test_diagnostics_precede_rejection_without_reflecting_input(self):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(AssertionError):
            assert_shutdown_response(
                b"HTTP/1.1 401 Error\r\nsynthetic_key", "eof", [b"synthetic_key"],
                process_alive=False, within_deadline=True,
            )
        self.assertIn("status_class=401 bytes=33 terminal=eof response_class=unexpected", output.getvalue())
        self.assertNotIn("synthetic_key", output.getvalue())
        with redirect_stdout(io.StringIO()), self.assertRaises(AssertionError):
            assert_shutdown_response(
                fixed_timeout(), "eof", [b"request_timeout"],
                process_alive=False, within_deadline=True,
            )

    def test_fragmented_response_is_read_until_eof_or_reset(self):
        response = fixed_timeout()
        for ending, expected in [(b"", "eof"), (ConnectionResetError(), "reset")]:
            pending = FakeSocket(response[:20], response[20:], ending)
            data, terminal = read_fake_shutdown(pending)
            self.assertEqual((data, terminal), (response, expected))
            self.assertTrue(all(0 < t <= 5 for t in pending.timeouts))

    def test_byte_and_time_bounds(self):
        self.assertEqual(
            read_fake_shutdown(FakeSocket(b"x" * 4096, b"x")),
            (b"x" * (SHUTDOWN_RESPONSE_MAX + 1), "limit"),
        )
        self.assertEqual(read_fake_shutdown(FakeSocket(socket.timeout())), (b"", "timeout"))
        self.assertEqual(read_fake_shutdown(FakeSocket(OSError())), (b"", "socket_error"))
        with patch("service_client.time.monotonic", side_effect=[9, 10, 11]):
            pending = FakeSocket(b"a", b"b")
            self.assertEqual(read_shutdown_response(pending, deadline=11), (b"ab", "timeout"))
            self.assertEqual(pending.timeouts, [2, 1])

    def test_expired_stop_has_no_new_read_grace(self):
        pending = FakeSocket()
        with patch("service_client.time.monotonic", return_value=11):
            self.assertEqual(read_shutdown_response(pending, deadline=11), (b"", "timeout"))
        self.assertEqual(pending.timeouts, [])
        self.assertEqual(pending.flags, [])

    def test_late_eof_or_pid_check_fails_even_with_valid_bytes(self):
        for data in [b"", fixed_timeout()]:
            output = io.StringIO()
            with self.subTest(count=len(data)), redirect_stdout(output), self.assertRaises(AssertionError):
                assert_shutdown_response(
                    data, "eof", [], process_alive=False, within_deadline=False,
                )
            self.assertIn("deadline=expired", output.getvalue())


if __name__ == "__main__":
    unittest.main()
