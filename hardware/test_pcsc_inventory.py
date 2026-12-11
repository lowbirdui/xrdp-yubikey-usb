"""Independent service surfaces in the Fedora PC/SC inventory."""
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import pcsc_inventory as inv


def absent():
    return dict(daemon_rpm_installed=False, client_rpm_installed=False, daemon_executable_present=False,
                pcscd_process=False, client_library_present=False, default_socket_node_present=False,
                service_unit=dict(definition_absent=True,inactive_dead=True),
                socket_unit=dict(definition_absent=True,inactive_dead=True),
                listeners=dict(default_pcscd=0,xrdp_session_path_pattern=0,other_pcscd_comm=0))


class Inventory(unittest.TestCase):
    def test_listen_only_private_canonical_unknown_and_no_names(self):
        raw = b"Num RefCount Protocol Flags Type St Inode Path\n"
        for flags, kind, path in [(b"00010000",b"0001",p) for p in (b"/var/run/pcscd/pcscd.comm",
                                  b"/home/private identity/.pcsc21/pcscd.comm",b"/custom/pcscd.comm",b"pcscd.comm")] + [
                                  (b"00000000",b"0001",b"/run/pcscd/pcscd.comm"),
                                  (b"00010000",b"0002",b"/run/pcscd/pcscd.comm")]:
            raw += b"000: 00000002 00000000 "+flags+b" "+kind+b" 01 123 "+path+b"\n"
        self.assertEqual(inv.unix_listeners(raw), dict(default_pcscd=1,xrdp_session_path_pattern=1,other_pcscd_comm=2))

    def test_both_fedora_client_sonames_are_detected_on_disk_or_in_loader_cache(self):
        for name in ("libpcsclite.so.1","libpcsclite_real.so.1"):
            with patch.object(inv,"exists",side_effect=lambda path:path == "/usr/lib64/"+name):
                self.assertTrue(inv.library_present(b""))
            with patch.object(inv,"exists",return_value=False):
                self.assertTrue(inv.library_present(("    "+name+" (libc6,x86-64) => /example").encode()))
        with patch.object(inv,"exists",return_value=False):
            self.assertFalse(inv.library_present(b"libpcsclite_real.so.123 (libc6,x86-64)"))

    def test_absence_requires_all_default_evidence(self):
        state=absent()
        state["listeners"]["xrdp_session_path_pattern"]=3
        self.assertEqual(inv.classify(state),"absent")
        state["listeners"]["other_pcscd_comm"]=1
        self.assertEqual(inv.classify(state),"other-endpoint-unclassified")
        for field in ("client_rpm_installed","daemon_executable_present","pcscd_process","client_library_present",
                      "default_socket_node_present","daemon_rpm_installed"):
            state=absent(); state[field]=True
            self.assertEqual(inv.classify(state),"components-or-endpoint-present")
        state=absent();state["socket_unit"]["definition_absent"]=False
        self.assertEqual(inv.classify(state),"components-or-endpoint-present")
        state=absent();state["listeners"]["default_pcscd"]=1
        self.assertEqual(inv.classify(state),"components-or-endpoint-present")

    def test_observation_never_fabricates_list_and_race_blocks(self):
        for state in (absent(), dict(absent(),pcscd_process=True)):
            out=io.StringIO()
            with patch.object(inv,"inventory",side_effect=[absent(),state]),redirect_stdout(out):
                exitcode=inv.main()
            row=json.loads(out.getvalue())
            self.assertEqual(row["pcsc_context_and_list"],"not-executed")
            self.assertIsNone(row["target_reader_visible"])
            self.assertEqual(exitcode, 0 if state==absent() else 1)

    def test_failed_or_partial_service_properties_never_indicate_absence(self):
        with patch.object(inv,"call",return_value=b"LoadState=not-found\nActiveState=inactive\n"):
            with self.assertRaises(inv.Unconfirmed):
                inv.unit("pcscd.service")
        with patch.object(inv,"call",return_value=b"LoadState=not-found\nActiveState=inactive\nSubState=dead\n"):
            self.assertEqual(inv.unit("pcscd.service"), dict(definition_absent=True,inactive_dead=True))


if __name__ == "__main__":
    unittest.main()
