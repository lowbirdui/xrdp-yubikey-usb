"""Nur der Broker installiert einen zeitlich an die offenen Link-FDs gebundenen Filter."""
from contextlib import ExitStack
import ctypes
import os
import re

from pilot.binding import must

LIB = "/usr/libexec/yubirdp-plasma/link.so"
ROOT = "/sys/fs/cgroup"
MAX_NODES = 4


def link(session, nodes, grant_count):
    must(re.fullmatch(r"[a-zA-Z0-9]+", session.id) and session.scope == f"session-{session.id}.scope"
         and type(session.uid) is int and 1000 <= session.uid < 0xffffffff and session.uid != 65534,
         "invalid-filter-session")
    must(type(grant_count) is int and 1 <= grant_count <= MAX_NODES
         and type(nodes) is tuple and len(nodes) == grant_count and all(
             type(pair) is tuple and len(pair) == 2 and type(pair[0]) is int and type(pair[1]) is int
             and 0 < pair[0] < 4096 and 0 <= pair[1] < 2**20 for pair in nodes)
         and len(set(nodes)) == grant_count, "invalid-filter-devices")
    library = ctypes.CDLL(LIB)
    fn = library.link_devices_v2
    fn.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint), ctypes.c_uint]
    fn.restype = ctypes.c_int
    devs = (ctypes.c_uint * (2 * grant_count))(*(x for pair in nodes for x in pair))
    with ExitStack() as stack:
        current = None
        for name in (ROOT, "user.slice", f"user-{session.uid}.slice", session.scope):
            current = os.open(name, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=current)
            stack.callback(os.close, current)
            if name == ROOT:
                root = current
        fd = fn(root, current, session.uid, devs, grant_count)
        must(fd >= 0, "device-filter-unavailable")
        return fd
