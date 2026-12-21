"""Konten, Sperrwache und feste Ports für den Plasma-Dreierbetrieb."""
from contextlib import ExitStack
import os
import select

from pilot import profiles, supervisor
from pilot.binding import must
from pilot.supervisor import credentials
from . import accounts, filter
from .binding import choose_session, session_watch
from .locker import unique_locker, unlocked_watch
from .vhci import Attachment


def identities(slot):
    accounts.slot_number(slot)
    identities = [(credentials(f"ypl-worker-{i}"), credentials(f"ypl-guard-{i}"))
                  for i in (1, 2, 3)]
    must(len({p.pw_uid for pair in identities for p in pair}) == 6, "duplicate-service-account")
    return identities[slot - 1]


class Plasma:
    launcher = "/usr/libexec/yubirdp-plasma/launch.py"
    session_watch = staticmethod(session_watch)
    unique_locker = staticmethod(unique_locker)
    unlocked_watch = staticmethod(unlocked_watch)

    def __init__(self, slot):
        self.slot = accounts.slot_number(slot)

    def identities(self):
        return identities(self.slot)

    def bind(self, stack):
        self.policy, self.uids = accounts.policy(stack)
        uid = self.uids[self.slot - 1]
        self.claims = accounts.claim(stack, self.slot, uid)
        session = choose_session(uid)
        pins = []
        for proc in (session.leader, session.wrapper):
            pins.append(os.pidfd_open(proc))
            stack.callback(os.close, pins[-1])
        return session, self.policy, self.claims[0], pins

    def current(self, session):
        return choose_session(session.uid, session.id)

    def recheck_policy(self):
        with ExitStack() as temporary:
            fresh, current = accounts.policy(temporary)
            must(self.uids == current and not select.select([self.policy, fresh], [], [], 0)[0],
                 "accounts-changed")

    def attachment(self, profile):
        return Attachment(self.slot, profile)

    def guard_fds(self, stack, session, nodes, watches, devid, profile):
        lease = filter.link(session, nodes, profile.grant_count)
        stack.callback(os.close, lease)
        events = stack.enter_context(select.epoll())
        for watch in watches:
            events.register(watch, select.EPOLLIN | select.EPOLLRDHUP)
        return (events.fileno(),), (self.slot, devid, profile.name), (lease, *self.claims)


def run(slot):
    return supervisor.run(Plasma(slot), profiles.DEFAULT.name)
