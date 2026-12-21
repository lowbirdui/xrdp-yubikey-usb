"""Offline regression checks for the Fedora PC/SC list and role evidence."""
import ctypes as C
import json
import io
from contextlib import contextmanager, ExitStack
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import check_pcsc_visibility as probe
from pilot import profiles, vhci


class Function:
    def __init__(self, func):
        self.call = Mock(side_effect=func)

    def __call__(self, *args):
        return self.call(*args)


def library(list_rc, names=b"private example reader\0\0", establish=0, release=0):
    def readers(ctx, groups, buffer, length):
        if not list_rc:
            C.memmove(buffer, names, len(names))
            C.cast(length, C.POINTER(C.c_ulong))[0] = len(names)
        return list_rc
    return SimpleNamespace(SCardEstablishContext=Function(lambda *args:establish),
                           SCardListReaders=Function(readers),
                           SCardReleaseContext=Function(lambda *args:release))


class PCSC(unittest.TestCase):
    def test_only_explicit_no_readers_is_empty(self):
        lib = library(0x8010002e)
        self.assertEqual(probe.list_readers(lib), "empty")
        lib.SCardReleaseContext.call.assert_called_once()

    def test_api_errors_and_release(self):
        lib = library(0, establish=0x8010001d)
        with self.assertRaisesRegex(probe.Blocked, "8010001d"):
            probe.list_readers(lib)
        self.assertFalse(lib.SCardListReaders.call.called or lib.SCardReleaseContext.call.called)
        for lib, code in ((library(0x8010006a), "8010006a"), (library(0x80100008), "80100008"),
                          (library(0x8010002e, release=0x80100003), "80100003")):
            with self.assertRaisesRegex(probe.Blocked, code):
                probe.list_readers(lib)
            lib.SCardReleaseContext.call.assert_called_once()

    def test_nonempty_and_malformed_lists(self):
        for names in (b"\x00\x00", b"private\0", b"\0private\0\0"):
            with self.assertRaisesRegex(probe.Blocked, "^invalid-reader-list$"):
                probe.list_readers(library(0,names))
        answer = probe.list_readers(library(0,b"private one\0private two\0\0"))
        self.assertEqual(answer, "nonempty")
        self.assertEqual(probe.verdict(answer, {"usb":{"pcsc_ignore":True}})[0], "BLOCKED")

    def test_policy_failure_is_not_hidden_by_empty_list(self):
        self.assertEqual(probe.verdict("empty", {"usb":{"pcsc_ignore":False}})[0], "FAIL")
        self.assertEqual(probe.verdict("pcsc-error-8010001d", {"usb":{"pcsc_ignore":True}})[0], "BLOCKED")

    def test_role_map_checks_actual_uid_and_owner(self):
        roles = {"A":"account-a", "B":"account-b", "C":"account-c"}
        identities = dict(zip(roles.values(), (1001,1002,1003)))
        def binding(role, uid, nonce="ab"*32):
            raw=json.dumps({"accounts":roles, "nonce":nonce}).encode()
            with patch.object(probe.pwd, "getpwnam", side_effect=lambda n:SimpleNamespace(pw_uid=identities[n])):
                return probe.role_binding(raw,role,uid)
        a,b,c = (binding(k, identities[v]) for k,v in roles.items())
        self.assertEqual(a,b)
        self.assertEqual(b,c)
        self.assertEqual(a[0],1001)
        self.assertNotEqual(a,binding("A",1001,"ba"*32))
        with self.assertRaisesRegex(probe.Blocked,"account-role-mismatch"):
            binding("C",1002)
        roles["C"]=roles["B"]
        with self.assertRaisesRegex(probe.Blocked,"account-role-mismatch"):
            binding("C",1002)

    def test_list_subprocess_has_fixed_environment_and_sanitized_output(self):
        for status,data,ok in ((0,b"empty\n",True),(0,b"private name",False),
                               (1,b"private reader name",False),(1,b"pcsc-error-8010006a",False)):
            with patch.object(probe.subprocess,"run",return_value=SimpleNamespace(returncode=status,stdout=data)) as run:
                if ok:
                    self.assertEqual(probe.local_list(),"empty")
                else:
                    with self.assertRaisesRegex(probe.Blocked,r"^(pcsc-list-unavailable|pcsc-error-8010006a)$"):
                        probe.local_list()
                self.assertEqual(run.call_args.kwargs["env"],{"LANG":"C","PATH":"/usr/bin"})


    def test_user_selects_only_unique_applied_udev_marker_among_active_vhci_ports(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            (root/"status").write_text("fixture")
            for n in (1,2):
                (root/"usb1"/f"1-{n}").mkdir(parents=True)
            ports={0:(6,190,"1-1"),1:(6,191,"1-2")}
            vhci=SimpleNamespace(ROOT=root,hs_ports=lambda _:ports,Refused=ValueError)
            with patch.object(probe,"udev",side_effect=lambda n:{"selected_port":n.name=="1-2"}):
                self.assertEqual(probe.marked_port(vhci),(root/"usb1"/"1-2",1,191))
            for enabled in (False,True):
                with patch.object(probe,"udev",return_value={"selected_port":enabled}):
                    with self.assertRaisesRegex(probe.Blocked,"unique-udev"):
                        probe.marked_port(vhci)

    def test_published_policy_only_after_same_generation(self):
        with tempfile.TemporaryDirectory() as work:
            node = Path(work)
            data = bytes(range(168))
            (node / "descriptors").write_bytes(data)
            profile = profiles.DEFAULT
            props = {"usb_parent":{"pcsc_ignore":True}, "ccid_interface":{"pcsc_ignore":True}}
            for versions, state, expect in ((["a","a"],"empty","mismatch"), (["a","b"],"empty","changed"),
                                            (["a","a"],"nonempty","BLOCKED"), (["a","a"],"empty","PASS")):
                out = {}
                with ExitStack() as stack:
                    stack.enter_context(patch.object(probe, "installed_policy", return_value=(vhci, profile)))
                    if expect != "mismatch":
                        verify = stack.enter_context(patch.object(profiles.DeviceProfile, "verify_descriptors"))
                    stack.enter_context(patch.object(probe, "marked_port", return_value=(node,0,123)))
                    stack.enter_context(patch.object(probe, "standard_user", return_value=1002))
                    stack.enter_context(patch.object(probe.sys, "stdin", io.TextIOWrapper(io.BytesIO(b"private roles"))))
                    stack.enter_context(patch.object(probe, "role_binding", return_value=(1001,"opaque")))
                    stack.enter_context(patch.object(probe, "generation", side_effect=versions))
                    stack.enter_context(patch.object(probe, "snapshot", return_value=(("private metadata",),props)))
                    stack.enter_context(patch.object(probe, "local_list", return_value=state))
                    if expect == "mismatch":
                        with self.assertRaisesRegex(probe.Blocked,"descriptor-mismatch"):
                            probe.observe("B",out)
                        self.assertNotIn("udev",out)
                        continue
                    if expect == "changed":
                        with self.assertRaisesRegex(probe.Blocked,"authorization-or-policy-changed"):
                            probe.observe("B",out)
                        self.assertNotIn("udev",out)
                    else:
                        self.assertEqual(probe.observe("B",out)[0],expect)
                        self.assertEqual(out["udev"],props)
                        self.assertNotIn("private",json.dumps(out))
                    verify.assert_called_once_with(data[:18], (data[18:],))

if __name__ == "__main__":
    unittest.main()
