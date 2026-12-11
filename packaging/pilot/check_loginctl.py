"""Prüft Fedoras echtes loginctl auf einem privaten D-Bus mit simulierten Sitzungsdaten."""
import json
import os
from pathlib import Path
import subprocess
import sys

import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib


BASE = "/org/freedesktop/login1"
SERVICE = "org.freedesktop.login1"
SESSION_ID = "s1"
SESSION_PATH = BASE + "/session/" + SESSION_ID
SESSION_IF = SERVICE + ".Session"


class Manager(dbus.service.Object):
    @dbus.service.method(SERVICE + ".Manager", in_signature="s", out_signature="o")
    def GetSession(self, session_id):
        if session_id != SESSION_ID:
            raise ValueError("unexpected test session")
        return dbus.ObjectPath(SESSION_PATH)


class Session(dbus.service.Object):
    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface not in ("", SESSION_IF):
            return {}
        return {"Id": dbus.String(SESSION_ID), "Scope": dbus.String("session-s1.scope"),
                "Service": dbus.String("xrdp-sesman"), "Type": dbus.String("x11"),
                "LockedHint": dbus.Boolean(False)}


def main():
    if not Path("/.dockerenv").is_file() or os.getuid() == 0:
        raise SystemExit("Use a non-root identity in a disposable Fedora test container.")
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if not address:
        raise SystemExit("Start the test with dbus-run-session on a private test bus.")
    if sys.argv[1:] == ["--serve"]:
        DBusGMainLoop(set_as_default=True)
        bus = dbus.SessionBus()
        name = dbus.service.BusName(SERVICE, bus, do_not_queue=True)
        manager = Manager(name, BASE)
        session = Session(name, SESSION_PATH)
        print("ready", flush=True)
        GLib.MainLoop().run()
        return
    child = subprocess.Popen([sys.executable, "-B", __file__, "--serve"],
                             stdout=subprocess.PIPE, text=True)
    try:
        if child.stdout.readline().strip() != "ready":
            raise RuntimeError("private-test-service-unavailable")
        env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=address, LC_ALL="C")
        args = ["/usr/bin/loginctl", "show-session", SESSION_ID, "--all"]
        def properties(*options):
            result = subprocess.run(args + list(options), check=True, env=env, text=True,
                                    stdout=subprocess.PIPE, timeout=4)
            return dict(row.split("=", 1) for row in result.stdout.splitlines())
        complete = properties()
        repeated = properties("--property=Scope", "--property=Service")
        joined = properties("--property=Scope,Service")
        ok = (complete.get("LockedHint") == "no" and complete.get("Id") == SESSION_ID
              and repeated == {"Scope": "session-s1.scope", "Service": "xrdp-sesman"}
              and all(complete.get(k) == v for k, v in repeated.items()) and not joined)
        print(json.dumps({"test_id": "LOGINCTL-FEDORA-PROPERTY-SELECTION",
                          "full_property_count": len(complete),
                          "separate_property_count": len(repeated),
                          "comma_joined_property_count": len(joined),
                          "result": "PASS" if ok else "FAIL"}))
        if not ok:
            raise SystemExit(1)
    finally:
        child.terminate()
        child.wait(timeout=3)


if __name__ == "__main__":
    main()
