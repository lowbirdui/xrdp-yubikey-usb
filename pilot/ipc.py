"""Private, connection-oriented records between the two installed processes."""
import array
import os
import socket

from .binding import must


def send(channel, payload, fd=None):
    fds = [] if fd is None else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]
    must(channel.sendmsg([payload], fds) == len(payload), "ipc-partial-record")


def receive(channel, expect_fd=False):
    width = array.array("i").itemsize
    payload, cmsgs, flags, _ = channel.recvmsg(128, socket.CMSG_SPACE(width), socket.MSG_CMSG_CLOEXEC)
    fds = []
    try:
        for level, kind, raw in cmsgs:
            must((level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS), "ipc-unexpected-cmsg")
            values = array.array("i")
            values.frombytes(raw)
            fds.extend(values)
        must(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) and bool(payload), "ipc-closed-or-truncated")
        must(len(fds) == int(expect_fd), "ipc-descriptor-count")
        return payload, fds.pop() if fds else None
    finally:
        for fd in fds:
            os.close(fd)
