"""Konten- und Desktopregeln für den Xfce-Einplatzdienst."""
import argparse
import fcntl
import os
from pathlib import Path
import stat
import subprocess

from . import supervisor, profiles
from .account import account_watch, configured_session, selected_uid
from .binding import Refused, choose_session, must, session_watch
from .locker import unique_locker, unlocked_watch
from .supervisor import credentials, emit
from .vhci import Attachment


class Xfce:
    launcher = "/usr/libexec/yubirdp-pilot/launch.py"
    session_watch = staticmethod(session_watch)
    unique_locker = staticmethod(unique_locker)
    unlocked_watch = staticmethod(unlocked_watch)

    def identities(self):
        worker, guard = credentials("yubirdp-worker"), credentials("yubirdp-guard")
        must(worker.pw_uid != guard.pw_uid, "separate-service-identities-required")
        return worker, guard

    def bind(self, stack):
        runtime = Path("/run/yubirdp-pilot")
        runtime.mkdir(mode=0o700, exist_ok=True)
        s = runtime.lstat()
        must(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == 0o700,
             "unsafe-runtime-dir")
        locker = os.open(runtime, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, locker)
        fcntl.flock(locker, fcntl.LOCK_EX | fcntl.LOCK_NB)
        policy = account_watch()
        stack.callback(os.close, policy)
        self.lock = locker
        session = configured_session()
        self.uid = session.uid
        return session, policy, locker, ()

    def current(self, session):
        return choose_session(session.id)

    def recheck_policy(self):
        must(selected_uid() == self.uid, "configured-account-changed")

    def attachment(self, device_profile):
        # Die Einplatzwache bestätigt den Abbau ausschließlich über evdev-HUP.
        must(device_profile.keyboard_interface is not None, "xfce-keyboard-watch-required")
        return Attachment(device_profile)

    def guard_fds(self, stack, session, nodes, watches, devid, device_profile):
        return (), (device_profile.name,), (self.lock,)


def run():
    return supervisor.run(Xfce(), profiles.DEFAULT.name)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--product", choices=(f"{profiles.DEFAULT.vid_pid[1]:04x}",),
                        help="Optionale Kontrolle für ältere Aufrufe. Die Auswahl trifft das Geräteprofil.")
    parser.parse_args(argv)
    try:
        return run()
    except Refused as e:
        emit("generation-ended", reason=str(e))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as e:
        emit("generation-ended", reason="system-operation-failed", error=type(e).__name__)
    except KeyboardInterrupt:
        emit("operator-stop")
        return 0
    return 1
