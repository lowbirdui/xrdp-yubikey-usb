"""Eingabewächter für den bisherigen Xfce-Einplatzdienst."""
import os
import select
import socket
from .worker import restrict
from .binding import must
from .profiles import allowed


def run_guard(args):
    # This second unprivileged user holds a duplicate of the evdev grab across
    # death of the broker or the protocol worker. Its UID differs from both.
    profile = allowed(args[-1])
    broker_pidfd, worker_pidfd, evdev, transport, readyfd = map(int, args[:-1])
    must(evdev >= 3 and profile.keyboard_interface is not None,
         "unexpected-keyboard-binding")
    restrict()
    poller = select.poll()
    for fd in (broker_pidfd, worker_pidfd, evdev):
        poller.register(fd, select.POLLERR | select.POLLHUP | (select.POLLIN if fd != evdev else 0))
    with socket.socket(fileno=transport) as connection:
        os.write(readyfd, b"1")
        os.close(readyfd)
        events = poller.poll()
        if not any(fd == evdev for fd, _ in events):
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            # Keep the grab through kernel detach. No input reads or forwarding.
            end = select.poll()
            end.register(evdev, select.POLLHUP | select.POLLERR)
            end.poll()
    os.close(evdev)
