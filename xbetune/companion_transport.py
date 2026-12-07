"""Bounded TCP-style framing for an already-open, explicitly paired socket.

No listener, discovery, remote writes, retries, or background thread. A
partial/invalid frame or transport failure terminates the session. The
caller owns the socket, and must close it on return from a failed read.
"""
import socket
import time
from .companion_session import HEADER, frame_size
from .overlay_companion import CompanionError


def _remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise CompanionError("Companion read deadline expired")
    return value


def _exact(sock, size, deadline):
    result = bytearray()
    while len(result) < size:
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise CompanionError("Companion disconnected")
        result.extend(chunk)
    return bytes(result)


def read_one(sock, session):
    """Read exactly one bounded frame under a total deadline, not per-byte timeout."""
    previous = sock.gettimeout()
    try:
        state = session.snapshot()["state"]
        if state not in ("awaiting_hello", "connected"):
            raise CompanionError("Companion session is not active")
        deadline = time.monotonic() + session.timeout
        header = _exact(sock, HEADER.size, deadline)
        rest = _exact(sock, frame_size(header) - HEADER.size, deadline)
        return session.accept(header + rest)
    except (OSError, CompanionError) as exc:
        session.close()
        if isinstance(exc, CompanionError):
            raise
        raise CompanionError("Companion transport failed or timed out") from exc
    finally:
        try:
            sock.settimeout(previous)
        except OSError:
            session.close()


def send_challenge(sock, session):
    if session.snapshot()["state"] != "awaiting_hello":
        raise CompanionError("Challenge can only start a new session")
    previous = sock.gettimeout()
    try:
        sock.settimeout(session.timeout)
        sock.sendall(session.challenge)
    except OSError as exc:
        session.close()
        raise CompanionError("Could not send companion challenge") from exc
    finally:
        try:
            sock.settimeout(previous)
        except OSError:
            session.close()
