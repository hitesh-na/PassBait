"""Integration tests using a disposable decoy and simulated local records."""
from __future__ import annotations
from collections import deque
import contextlib
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import passbait
from passbait_lib.analysis import AlertGate
from passbait_lib.core import Layout, LEGACY, Detector, Event
from passbait_lib.demo import HOST, BASE, DIR, NOTEPAD, EXPLORER
from passbait_lib.sysmon import Index
from tests.test_analysis import read


class RuntimeTests(unittest.TestCase):
    def test_live_actions_and_report(self):
        with tempfile.TemporaryDirectory() as temp:
            layout=Layout(Path(temp))
            monitor=Mock(cursor=100,notes=set())
            monitor.rows=deque([read(98),read(99,program=EXPLORER,kind="folder",test=True),
                                read(100,program=NOTEPAD,test=True)])
            desktop=Mock(status="On")
            win=Mock(system_root=r"C:\Windows")
            keys=Mock()
            keys.kbhit.return_value=True
            keys.getwch.side_effect=["n","d","r","q"]
            server=Mock(url="http://127.0.0.1:12345/#sample")
            output=StringIO()
            with (contextlib.redirect_stdout(output),
                  patch.dict(sys.modules,{"msvcrt":keys}),
                  patch("passbait.serve",return_value=contextlib.nullcontext(server)),
                  patch("passbait.time.sleep")):
                passbait.watch(monitor,layout,win,None,desktop,AlertGate(98))
            self.assertEqual(output.getvalue().count(server.url),2)
            desktop.notify.assert_called_once()
            self.assertIn("Notification test",desktop.notify.call_args.args[0])
            [report]=layout.home.glob("PassBait*.html")
            data=report.read_text(encoding="utf-8")
            self.assertIn('"mode":"report"',data)
            self.assertNotIn(server.url,data)
            self.assertIn("notepad.exe",data)

    def test_new_start_verifies_legacy_marker_without_writes(self):
        with tempfile.TemporaryDirectory() as temp:
            layout=Layout(Path(temp))
            layout.folder.mkdir()
            layout.file.write_bytes(b"fixture")
            old=layout.home/LEGACY
            old.write_text(json.dumps({"project":LEGACY[1:-5],"identity":layout.identity()}))
            self.assertTrue(layout.load())
            with self.assertRaises(FileExistsError):
                layout.record(1)
            self.assertEqual(layout.file.read_bytes(),b"fixture")

    def test_security_device_form_of_image(self):
        volume=r"\Device\HarddiskVolume2"
        det=Detector(DIR,BASE,volume)
        h=det.consume(Event(4663,22,BASE,HOST,dict(
            ObjectName=volume+DIR[2:],ObjectType="File",ProcessName=volume+EXPLORER[2:],
            ProcessId="0x45",AccessMask="0x1")))
        self.assertEqual(h.process,EXPLORER)

    def test_fresh_high_priority_notification_for_a_group(self):
        monitor=Mock(notes=set())
        monitor.rows=[read(100,program=r"C:\Users\Jordan\Downloads\viewer.exe"),
                      read(101,1,program=r"C:\Users\Jordan\Downloads\viewer.exe")]
        feed=Mock(index=Index(BASE))
        feed.status.return_value={"truncated":False,"label":"Process only"}
        state=passbait.collect(monitor,feed,r"C:\Windows","decoy")
        groups=state["groups"]
        self.assertEqual((len(groups),groups[0]["count"]),(1,2))
        gate=AlertGate(99)
        first=gate.new(groups)
        self.assertEqual(len(first),1)
        self.assertTrue(passbait.notification(first)[2])
        self.assertEqual(gate.new(groups),[])
