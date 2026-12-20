"""Offline tests. They need no administrator rights and never change Windows policy."""
import contextlib
import csv
import ctypes as ct
from datetime import datetime, timedelta, timezone
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock
from xml.etree import ElementTree as ET

from passbait_lib import core as hw

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
ROOT = r"C:\Users\Alex\Password Backup"
TARGET = ROOT + r"\passwords.csv"
SID = "S-1-5-21-10-20-30-1001"


def event(code=4663, rec=12, when=NOW, host="LAPTOP", keywords=0x8020000000000000, **kw):
    data = dict(SubjectUserName="Alex", SubjectDomainName="LAPTOP",
                SubjectUserSid=SID, SubjectLogonId="0x22", ObjectName=TARGET, ObjectType="File",
                ProcessName=r"C:\Windows\notepad.exe", ProcessId="0x754", AccessMask="0x100081")
    if code == 5145:
        data.update(ShareLocalPath=r"\??\C:\Users", RelativeTargetName=r"Alex\Password Backup\passwords.csv",
                    IpAddress="192.0.2.11")
    if code in (4624, 4634):
        data.update(TargetUserSid=SID, TargetLogonId="0x0022", LogonType="3", IpAddress="192.0.2.15")
    data.update(kw)
    return hw.Event(code, rec, when, host, data, keywords)


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.det = hw.Detector(ROOT, NOW - timedelta(hours=2))
        self.add = self.det.consume

    def test_windows_namespaced_xml_and_combined_mask(self):
        xml = r"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>4663</EventID><EventRecordID>261</EventRecordID>
            <TimeCreated SystemTime="2026-12-20T15:26:41.9217311Z"/>
            <Channel>Security</Channel><Keywords>0x8020000000000000</Keywords>
            <Computer>TEST-1</Computer><Execution ProcessID="1"/></System>
            <EventData><Data Name="ObjectType">File</Data>
            <Data Name="ObjectName">C:\Users\Alex\Password Backup\PASSWORDS.csv</Data>
            <Data Name="AccessMask">0x100081</Data><Data Name="ProcessId">0x458</Data>
            <Data Name="ProcessName">C:\Windows\System32\notepad.exe</Data>
            <Data Name="SubjectUserName">Taylor</Data><Data Name="SubjectDomainName">LAB</Data>
            </EventData></Event>"""
        h = self.add(hw.parse_event(ET.fromstring(xml)))
        self.assertEqual((h.pid, h.kind, h.account, h.record, h.when.microsecond),
                         (1112, "file", r"LAB\Taylor", 261, 921731))
        for title in ("Microsoft-Windows-Security-Auditing", ">Security<"):
            self.assertIsNone(hw.parse_event(ET.fromstring(xml.replace(title, ">Unknown<" if title.startswith(">") else "Unknown"))))

    def test_folder_listing_distinct_from_data_read(self):
        self.assertEqual(self.add(event(ObjectName=ROOT+"\\")).kind, "folder")
        self.assertEqual(self.add(event(ObjectName="\\??\\"+TARGET)).kind, "file")
        self.assertEqual(self.add(event(ObjectName="\\\\?\\"+TARGET)).kind, "file")

    def test_nt_volume_alias_requires_the_exact_volume(self):
        volume = r"\Device\HarddiskVolume9"
        detector = hw.Detector(ROOT, NOW, volume)
        self.assertEqual(detector.consume(event(ObjectName=volume+TARGET[2:])).kind, "file")
        self.assertIsNone(detector.consume(event(ObjectName=volume+"1"+TARGET[2:])))

    def test_unrelated_objects_and_metadata_ignored(self):
        for fields in ({"ObjectName": TARGET+".old"}, {"ObjectName": r"D:\passwords.csv"},
                       {"ObjectName": ROOT+r"\other.txt"}, {"ObjectType": "Key"},
                       {"ObjectName": TARGET+":extra"}, {"AccessMask": "0x80"},
                       {"AccessMask": "6"}, {"AccessMask": "bad"}, {"AccessMask": "-1"}):
            with self.subTest(fields=fields):
                self.assertIsNone(self.add(event(**fields)))
        self.assertIsNone(self.add(event(4656)))

    def test_local_reads_have_no_invented_ip(self):
        hit = self.add(event(IpAddress="192.0.2.9"))
        self.assertEqual(hit.ip, "")
        self.assertIsNone(hit.source_record)

    def test_signin_evidence_requires_matching_sid_host_and_luid(self):
        self.add(event(4624, 2, LogonType="10"))
        for changes in (dict(SubjectUserSid=SID+"1"), dict(host="OTHER"), dict(SubjectLogonId="0x23"),
                        dict(SubjectUserSid=""), dict(SubjectLogonId="")):
            self.assertFalse(self.add(event(**changes)).ip)
        hit = self.add(event())
        self.assertEqual((hit.ip, hit.source, hit.source_record), ("192.0.2.15", "Remote Desktop sign-in", 2))

    def test_logoff_and_boot_clear_ip(self):
        for code in (4634, 4608):
            self.add(event(4624, 1))
            self.assertTrue(self.add(event()).ip)
            self.add(event(code, 2))
            self.assertFalse(self.add(event()).ip)

    def test_stale_future_and_nonremote_sessions_rejected(self):
        for conditions in (dict(when=NOW-timedelta(hours=3)), dict(when=NOW+timedelta(seconds=1)),
                           dict(LogonType="2"), dict(LogonType="5"), dict(TargetUserSid="")):
            self.add(event(4624, 1, **conditions))
            self.assertFalse(self.add(event()).ip)
        self.add(event(4624, 2))
        self.assertFalse(self.add(event(when=NOW+timedelta(hours=25))).ip)
        self.assertFalse(self.add(event(rec=1)).ip)

    def test_share_success_is_separate_and_exact(self):
        self.add(event(4624, 1))
        h = self.add(event(5145))
        self.assertEqual((h.kind, h.ip, h.source, h.process, h.pid), ("share", "192.0.2.11", "Share client", "", None))
        self.assertEqual(self.add(event(5145, ShareLocalPath=ROOT, RelativeTargetName=".")).target, ROOT)
        for tail in ("not-this.csv", r"..\Users\Alex\Password Backup\passwords.csv", TARGET, "\\"+TARGET):
            self.assertIsNone(self.add(event(5145, RelativeTargetName=tail)))
        self.assertIsNone(self.add(event(5145, keywords=0x8010000000000000)))
        self.assertIsNone(self.add(event(5145, AccessMask="0x80")))

    def test_normalize_remote_addresses(self):
        for invalid in ["", "-", "invalid", "127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1"]:
            self.assertFalse(hw.address(invalid))
        self.assertEqual(hw.address("::ffff:192.0.2.1"), "192.0.2.1")
        self.assertEqual(hw.address("2001:0db8::1"), "2001:db8::1")
        self.assertEqual(hw.address("fe80::1%3"), "fe80::1%3")
        self.assertFalse(hw.address("fe80::1%\x1b[2J"))


class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.layout = hw.Layout(Path(tmp.name))

    def seed(self):
        self.layout.folder.mkdir()
        self.layout.file.write_bytes(hw.fake_csv())
        self.layout.record(2)

    def test_nonfunctional_csv(self):
        payload = hw.fake_csv()
        rows = list(csv.reader(StringIO(payload.decode("ascii"))))
        self.assertEqual(len(rows), 4)
        self.assertNotEqual(payload, hw.fake_csv())
        for service, username, password in rows[1:]:
            self.assertTrue(username.endswith("@example.invalid"))
            self.assertRegex(password, "^Pb[0-9a-f]{18}!$")

    def test_no_overwrite(self):
        self.layout.folder.mkdir()
        self.layout.file.write_text("keep this")
        with self.assertRaises(FileExistsError):
            self.layout.require_new()
        self.assertEqual(self.layout.file.read_text(), "keep this")

    def test_cancel_makes_no_changes(self):
        win = Mock()
        win.privilege.side_effect = contextlib.nullcontext
        win.policy.return_value.flags = 0
        with patch("builtins.input", return_value=""), contextlib.redirect_stdout(StringIO()):
            self.assertFalse(hw.initialize(win, self.layout))
        self.assertFalse(list(self.layout.home.iterdir()))
        win.create.assert_not_called()
        win.enable_success.assert_not_called()

    def test_policy_change_during_prompt_aborts(self):
        win = Mock()
        win.privilege.side_effect = contextlib.nullcontext
        win.policy.side_effect = [Mock(flags=0), Mock(flags=1)]
        with patch("builtins.input", return_value="CREATE"), contextlib.redirect_stdout(StringIO()):
            with self.assertRaises(RuntimeError):
                hw.initialize(win, self.layout)
        win.create.assert_not_called()

    def test_enable_preserves_failure_and_existing_success(self):
        for initial, expected in ((1, None), (2, 3), (3, None), (4, 1), (0, 1)):
            w = hw.Windows.__new__(hw.Windows)
            w.policy = Mock(side_effect=[hw.Policy(flags=initial), hw.Policy(flags=expected or initial)])
            applied = []
            def write_policy(p, n):
                applied.append(ct.cast(p, ct.POINTER(hw.Policy)).contents.flags)
                return 1
            w.policy_set = write_policy
            w.enable_success()
            self.assertEqual(applied, [] if expected is None else [expected])

    def test_policy_response_validation_and_cleanup(self):
        w = hw.Windows.__new__(hw.Windows)
        native = hw.Policy(flags=2)
        def query(guid, count, out):
            self.assertEqual(count, 1)
            ct.cast(out, ct.POINTER(ct.POINTER(hw.Policy)))[0] = ct.pointer(native)
            return 1
        w.policy_query = query
        w.policy_free = Mock()
        with self.assertRaises(OSError):
            w.policy()
        native.subcategory[:] = hw.uuid.UUID(hw.FS_GUID).bytes_le
        copied = w.policy()
        native.flags = 0
        self.assertEqual(copied.flags, 2)
        self.assertEqual(w.policy_free.call_count, 2)

    def test_record_and_tamper_detection(self):
        self.seed()
        saved = self.layout.load()
        self.assertTrue(saved["failure_was_on"])
        self.assertFalse(saved["success_was_on"])
        self.layout.file.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.layout.load()
        with self.assertRaises(FileExistsError):
            self.layout.record(1)

    def test_linked_file_rejected(self):
        self.seed()
        try:
            os.link(self.layout.file, self.layout.home / "second")
        except OSError:
            self.skipTest("hard links unavailable on this disk")
        with self.assertRaises(ValueError):
            self.layout.load()

    def test_verification_needs_both_reads_from_current_process(self):
        self.seed()
        detector = hw.Detector(ROOT, NOW)
        listing = detector.consume(event(ObjectName=ROOT, ProcessId=str(os.getpid())))
        file = detector.consume(event(ProcessId=str(os.getpid())))
        other = detector.consume(event(ProcessId=str(os.getpid()+1)))
        monitor = Mock(cursor=10)
        monitor.poll.side_effect = [[], [listing, file, other]]
        with patch("time.sleep"), contextlib.redirect_stdout(StringIO()):
            hw.verify(monitor, self.layout)
        self.assertTrue(listing.test and file.test and not other.test)
        monitor.poll.side_effect = [[], [listing, other]]
        with patch("time.sleep"), patch("time.monotonic", side_effect=[0,1,16]), contextlib.redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError, "File read"):
                hw.verify(monitor, self.layout)


class LogTests(unittest.TestCase):
    def test_history_oldest_first_newest_first_report_and_no_replay(self):
        log = Mock()
        log.edge.side_effect = [12, 12, 15, 1]
        log.window.side_effect = [[event(), event(4624, 11)], [event(5145, 15)]]
        mon = hw.Monitor(log, hw.Detector(ROOT, NOW))
        self.assertEqual(mon.poll(True)[0].ip, "192.0.2.15")
        self.assertEqual(mon.poll(), [])
        self.assertEqual(mon.poll()[0].kind, "share")
        self.assertEqual(len(mon.rows), 2)
        log.window.assert_called_with(12, 15, False)

    def test_reset_and_gap_reported(self):
        log = Mock()
        log.edge.side_effect = [110, 105, 2]
        log.window.return_value = []
        mon = hw.Monitor(log, hw.Detector(ROOT, NOW))
        mon.cursor = 99
        mon.poll()
        self.assertTrue(mon.notes)
        with self.assertRaisesRegex(RuntimeError, "reset"):
            mon.poll()

    def test_batch_limits_warn(self):
        log = Mock()
        log.edge.return_value = 100
        log.window.return_value = [event(rec=n) for n in (99,98,97)]
        mon = hw.Monitor(log, hw.Detector(ROOT, NOW))
        with patch.object(hw, "HISTORY_SCAN", 2):
            self.assertEqual([x.record for x in mon.poll()], [98,99])
        self.assertTrue(mon.notes)

    def test_ctypes_layout(self):
        self.assertEqual(ct.sizeof(hw.Policy), 36)
        self.assertEqual(ct.sizeof(hw.Privileges), 16)
        self.assertEqual(ct.sizeof(hw.SecurityAttributes), 24 if ct.sizeof(hw.HANDLE) == 8 else 12)

    def test_log_handles_close_on_parse_error(self):
        log = hw.SecurityLog.__new__(hw.SecurityLog)
        log.query = Mock(return_value=888)
        def get_batch(query, amount, batch, timeout, flags, out):
            batch[0], batch[1] = 123, 456
            ct.cast(out, ct.POINTER(hw.DWORD))[0] = 2
            return 1
        log.next = get_batch
        log.xml = Mock(side_effect=ValueError("Bad XML record"))
        closed = []
        log.close = closed.append
        with self.assertRaises(ValueError):
            log.window(0, 100, True)
        self.assertEqual(closed, [123, 456, 888])
        q = log.query.call_args.args
        self.assertEqual((q[0], q[1], q[3]), (None, "Security", 0x201))
        self.assertIn("timediff", q[2])


if __name__ == "__main__":
    unittest.main()
