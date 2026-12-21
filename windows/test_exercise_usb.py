"""Software-only checks. No token, PnP inventory, HID or smart-card service is contacted."""
import contextlib
import ctypes
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import exercise_usb as cli
import win32_functions as win

FAKE_A = r"USB\VID_1050&PID_0407\FIXTURE-A"
FAKE_B = r"USB\VID_1050&PID_0407\FIXTURE-B"
PROFILE = "usbdevicestoredirect:s:"
INFO = b"\x00\xa2\x01\x81\x68FIDO_2_0\x03\x50" + bytes(16)


class Software(unittest.TestCase):
    def test_requires_single_explicit_profile(self):
        for codec in ("utf-16","utf-8-sig"):
            self.assertEqual(cli.selected((PROFILE+FAKE_A+";").encode(codec)), FAKE_A)
        for value in (FAKE_A+";"+FAKE_B, "*", "*;"+FAKE_A, FAKE_A+";*", FAKE_A+"?", FAKE_A+"*",
                      FAKE_A+";-"+FAKE_A, FAKE_A+";"+FAKE_A, FAKE_A.replace("0407","0403"),
                      FAKE_A+"\nusbdevicestoredirect:i:1", FAKE_A+"\n"+PROFILE+FAKE_A):
            with self.assertRaises(win.Observation):
                cli.selected((PROFILE+value).encode())

    @unittest.skipUnless(os.name=="nt","requires Windows child dispatch")
    def test_profile_selected_identifier_enters_child_measurement(self):
        target=cli.selected((PROFILE+FAKE_A).encode("utf-16"))
        with patch.object(cli, "Windows") as native:
            native.return_value.measure.return_value=("USABLE","function-replied")
            self.assertEqual(cli.child(target,1),cli.row("USABLE","function-replied"))
            native.return_value.measure.assert_called_once_with(FAKE_A,1)

    def test_otp_piv_response(self):
        win.decode_otp(bytes([0,0,5,7,3,0,0,0,0]))
        win.decode_version(bytes.fromhex("0507039000"))
        for fn, raw in [(win.decode_otp, bytes(8)), (win.decode_otp, bytes(9)),
                        (win.decode_version,b"\x90\x00"),(win.decode_version,b"\x05\x07\x03\x6a\x82")]:
            with self.assertRaises(win.Observation):
                fn(raw)

    def test_cbor_requires_complete_info_map(self):
        win.decode_get_info(INFO)
        for data in (b"\x00\xa0\x00", INFO[:-1], INFO + b"a", INFO.replace(b"FIDO_",b"PIDO_"),
                     b"\x00\xa1\x01\x81\x68FIDO_2_0", INFO.replace(b"\x03\x50",b"\x03\x70"),
                     INFO.replace(b"\x03\x50",b"\x03\x4f")[:-1]):
            with self.assertRaises(win.Observation):
                win.decode_get_info(data)

    @unittest.skipUnless(os.name=="nt","requires Windows system DLL exports")
    def test_native_entry_points_are_resolvable_without_devices(self):
        win.Windows()

    def test_piv_uses_matched_reader_version_only_and_releases(self):
        w=win.Windows.__new__(win.Windows)
        ident="USB\\\\VID_1050&PID_0407&MI_02\\\\FIXTURE"
        calls=[]
        def set_pointer(pointer, val):
            pointer._obj.value=val
            return 0
        w.context=lambda scope,a,b,out: set_pointer(out,12)
        w.card_names=lambda ctx,dev: ["synthetic reader"] if dev==ident else []
        def reader_id(ctx,name,buf,n):
            buf.value=ident
            return 0
        w.reader_id=reader_id
        def connect(ctx,name,sharing,protocols,out,protocol):
            self.assertEqual((name,sharing,protocols),("synthetic reader",1,3))
            set_pointer(out,15)
            return set_pointer(protocol,2)
        w.connect=connect
        def tx(card,pci,cmd,cmdsize,unused,out,n):
            calls.append(cmd)
            reply=bytes.fromhex("9000") if cmd==win.PIV else bytes.fromhex("0507039000")
            ctypes.memmove(out,reply,len(reply))
            return set_pointer(n,len(reply))
        w.transmit=tx
        w.disconnect=Mock(return_value=0)
        w.end_context=Mock(return_value=0)
        w.ccid([(5,ident)])
        self.assertEqual(calls,[win.PIV,win.VERSION])
        self.assertEqual(w.disconnect.call_args.args[1],0)
        w.end_context.assert_called_once()

    def test_ctap_exchange_native_call_shapes(self):
        transport = win.Windows.__new__(win.Windows)
        received = []
        assigned = bytes.fromhex(" a1 b2 c3 d4 ")
        def send(h, data, size, actual, overlap):
            self.assertEqual(len(data), 65)
            self.assertEqual(data[0], 0)
            cid, cmd = data[1:5], data[5]
            if cmd == 0x86:
                self.assertEqual(cid, bytes([255])*4)
                value = data[8:16] + assigned + bytes([2,5,7,3,4])
            else:
                self.assertEqual((cid,cmd,data[8]),(assigned,0x90,4))
                # Additional bounded GetInfo data forces a continuation frame.
                value = INFO[:1]+b"\xa3"+INFO[2:]+b"\x04\x58\x30"+bytes(48)
            head = cid + bytes([cmd]) + len(value).to_bytes(2,"big")
            received.append((b"\0"+head+value[:57]).ljust(65,b"\0"))
            if len(value)>57:
                received.append((b"\0"+cid+b"\0"+value[57:]).ljust(65,b"\0"))
            actual._obj.value=65
            return 1
        def read(h, buf, size, actual, overlap):
            ctypes.memmove(buf,received.pop(0),65)
            actual._obj.value=65
            return 1
        transport.write,transport.read=send,read
        transport.ctap_info(1)
        self.assertEqual(received,[])

    def test_absence_requires_two_snapshots_of_present_parent(self):
        device=win.Windows.__new__(win.Windows)
        device.root=Mock(return_value=4)
        device.branch=Mock(side_effect=win.Observation("UNAVAILABLE","local-interface-absent"))
        self.assertEqual(device.measure(FAKE_A,0),("UNAVAILABLE","local-interface-absent"))
        self.assertEqual(device.root.call_count,2)
        self.assertEqual(device.branch.call_count,2)
        device.root=Mock(side_effect=[4,5])
        with self.assertRaisesRegex(win.Observation,"physical-device-changed"):
            device.measure(FAKE_A,0)

    def test_unavailable_never_substitutes_for_rights(self):
        def rows(state):
            return {k:dict(operation=m,state=state) for k,m in cli.METHOD.values()}
        base=dict(phase="before",elevated=False,interfaces=rows("USABLE"))
        self.assertEqual(cli.phase_result("during",rows("UNAVAILABLE"),base,False),"OBSERVED")
        self.assertEqual(cli.phase_result("during",rows("BLOCKED"),base,False),"BLOCKED")
        self.assertEqual(cli.phase_result("during",rows("USABLE"),base,False),"FAIL")
        self.assertEqual(cli.phase_result("after",rows("USABLE"),base,True),"BLOCKED")

    @unittest.skipUnless(os.name=="nt","requires Windows DPAPI")
    def test_real_dpapi_binds_profile_and_before_record(self):
        record={"phase":"before","schema":1,"vid_pid":"1050:0407","run":"11111111-1111-4111-8111-111111111111",
                "status":"OBSERVED"}
        record["local_binding"]=cli.seal(record,FAKE_A)
        self.assertNotIn(FAKE_A, json.dumps(record))
        cli.verify(record,FAKE_A)
        for changed,target in ((record,FAKE_B),(dict(record,status="BLOCKED"),FAKE_A)):
            with self.assertRaises(win.Observation):
                cli.verify(changed,target)

    @unittest.skipUnless(os.name=="nt","requires Windows DPAPI")
    def test_cli_wont_probe_if_target_changes_between_phases(self):
        with tempfile.TemporaryDirectory() as d:
            profile,base=Path(d)/"test.rdp", Path(d)/"before.json"
            profile.write_text(PROFILE+FAKE_A)
            def run(args):
                with contextlib.redirect_stdout(io.StringIO()) as capture:
                    rc=cli.main(args)
                return rc,json.loads(capture.getvalue())
            with patch.object(cli,"bounded",return_value=cli.row("USABLE","function-replied")):
                rc,record=run(["--rdp",str(profile),"--phase","before"])
            self.assertEqual(rc,0)
            base.write_text(json.dumps(record))
            profile.write_text(PROFILE+FAKE_B)
            with patch.object(cli,"bounded",side_effect=AssertionError("foreign probe")):
                rc,after=run(["--rdp",str(profile),"--phase","during","--before",str(base)])
            self.assertEqual((rc,after["status"],after["reason"]),(1,"BLOCKED","local-baseline-binding"))

    @unittest.skipUnless(os.name=="nt","requires Windows system error codes")
    def test_remembered_hid_not_found_versus_permission(self):
        w=win.Windows.__new__(win.Windows)
        with tempfile.TemporaryDirectory() as d:
            native=win.Windows()
            with self.assertRaises(win.Observation) as err:
                with native.handle(str(Path(d)/"never-created"),0,remembered=True):
                    self.fail("a nonexistent regular file opened")
            self.assertEqual(err.exception.state, "UNAVAILABLE")
        for code in (2,3,433,1167,5,32,31):
            def refuse(*args):
                ctypes.set_last_error(code)
                return ctypes.c_void_p(-1).value
            w.open_file=refuse
            with self.assertRaises(win.Observation) as err:
                with w.handle("synthetic",0xc0000000,remembered=True):
                    self.fail("handle unexpectedly opened")
            self.assertEqual(err.exception.state,"UNAVAILABLE" if code in (2,3,433,1167) else "BLOCKED")

    def test_pcsc_only_absence_of_same_reader_counts(self):
        w=win.Windows.__new__(win.Windows)
        point={"reader":"Fixture reader","instance":"USB\\\\MOCK"}
        w.context=Mock(return_value=0)
        w.end_context=Mock(return_value=0)
        for mapping,connect,present,state in ((0x80100009,0x80100009,[],"UNAVAILABLE"),
                (0x80100009,0x80100017,[],"UNAVAILABLE"),(0x80100009,0x80100017,["Fixture reader"],"BLOCKED"),
                (0x80100009,0x8010000b,[],"BLOCKED"),(0x8010001d,0x80100009,[],"BLOCKED"),
                (0,0x80100009,[],"BLOCKED")):
            def reader_id(ctx,name,buf,n):
                self.assertEqual(name,point["reader"])
                buf.value="unrelated instance"
                return mapping
            w.reader_id=reader_id
            w.connect=Mock(return_value=connect)
            w.present_readers=Mock(return_value=present)
            with self.assertRaises(win.Observation) as err:
                w.ccid(remembered=point, target=FAKE_A)
            self.assertEqual(err.exception.state,state)
            if mapping==0:
                w.connect.assert_not_called()

    @unittest.skipUnless(os.name=="nt","uses real Windows DPAPI")
    def test_private_before_and_repeat_only_previous_endpoints(self):
        with tempfile.TemporaryDirectory() as td:
            profile=Path(td)/"test.rdp"; private=Path(td)/"private.json"
            profile.write_text(PROFILE+FAKE_A)
            seen=[]
            class Fake:
                def measure(self,target,number):
                    self.verified_endpoint=({"reader":"PRIVATE-READER","instance":"PRIVATE-INSTANCE"} if number==2
                                            else {"path":"PRIVATE-PATH-"+str(number)})
                    return "USABLE","function-replied"
                def fresh_function(self,target,number):
                    return "UNAVAILABLE","selected-parent-not-present"
                def retry_endpoint(self,target,number,point):
                    seen.append((target,number,point))
                    raise win.Observation("UNAVAILABLE","remembered-endpoint-absent")
            def launch(phase,*more):
                with contextlib.redirect_stdout(io.StringIO()) as capture:
                    rc=cli.main(["--phase",phase,"--rdp",str(profile),*more])
                return rc,json.loads(capture.getvalue())
            with patch.object(cli,"bounded",side_effect=cli.child),patch.object(cli,"Windows",Fake):
                rc,before=launch("before","--save-before",str(private))
                self.assertEqual(rc,0)
                self.assertNotIn("endpoint_references",before)
                self.assertNotIn("local_binding",before)
                self.assertNotIn("PRIVATE-",json.dumps(before)+private.read_text())
                rc,during=launch("during","--before",str(private))
                self.assertEqual((rc,during["scope"]),(0,"local-endpoints-unavailable"))
                self.assertIn("required_correlation",during)
                self.assertEqual([v[1] for v in seen],[0,0,2,2,1,1])
                self.assertEqual(seen[0][2],{"path":"PRIVATE-PATH-0"})
                self.assertEqual(seen[2][2]["reader"],"PRIVATE-READER")
                self.assertEqual(seen[4][2],{"path":"PRIVATE-PATH-1"})
                profile.write_text(PROFILE+FAKE_B)
                self.assertEqual(launch("during","--before",str(private))[0],1)
                self.assertEqual(len(seen),6)

    @unittest.skipUnless(os.name=="nt","requires Windows child dispatch")
    def test_renamed_local_endpoint_prevents_unavailable(self):
        for result,expected in ((("USABLE","function-replied"),"USABLE"),
                               (("UNAVAILABLE","local-interface-absent"),"UNAVAILABLE"),
                               (win.Observation("BLOCKED","foreign-or-unresolved"),"BLOCKED")):
            with patch.object(cli, "Windows") as native, patch.object(cli,"unpack_endpoint",return_value={"path":"fake"}):
                n=native.return_value
                n.retry_endpoint.side_effect=win.Observation("UNAVAILABLE","remembered-hid-endpoint-absent")
                if isinstance(result,win.Observation):
                    n.fresh_function.side_effect=result
                else:
                    n.fresh_function.return_value=result
                self.assertEqual(cli.child(FAKE_A,0,"repeat","run","token")["state"],expected)
                self.assertEqual(n.retry_endpoint.call_count,2)
                n.fresh_function.assert_called_once_with(FAKE_A,0)

    def test_kernel_pnp_errors_and_absence_are_distinct(self):
        w=win.Windows.__new__(win.Windows)
        for code,state in ((0x0d,"UNAVAILABLE"),(0x24,"UNAVAILABLE"),(3,"BLOCKED"),(0x33,"BLOCKED")):
            w.locate=Mock(return_value=code)
            try:
                result=w.fresh_function(FAKE_A,1)[0]
            except win.Observation as err:
                result=err.state
            self.assertEqual(result,state)
            self.assertEqual(w.locate.call_count,2 if state=="UNAVAILABLE" else 1)

    def test_private_selector_only_on_child_pipe(self):
        def launch(argv,**kw):
            self.assertNotIn(FAKE_A,argv)
            self.assertEqual(json.loads(kw["input"])["target"], FAKE_A)
            return Mock(stdout=b'{"state":"USABLE","reason":"function-replied"}',returncode=0)
        with patch.object(cli.subprocess,"run",side_effect=launch):
            self.assertEqual(cli.bounded(FAKE_A,0)["state"],"USABLE")


if __name__ == "__main__":
    unittest.main()

