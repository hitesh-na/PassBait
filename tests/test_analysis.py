"""PassBait correlation and classification tests. No Windows integration required."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET
import json
import unittest

from passbait_lib import core, sysmon
from passbait_lib.analysis import AlertGate, group, notification
from passbait_lib.desktop import Desktop, clip
from passbait_lib.demo import BASE, EXPLORER, SEARCH, NOTEPAD, SCRIPT, CODE, TEMP, HOST, FILE, USER

BEFORE = BASE - timedelta(hours=1)
GUID = "{95F17320-417E-41A7-9431-403080300000}"
OTHER = "{95F17320-417E-41A7-9431-403080300001}"


def read(n=20, offset=0, program=NOTEPAD, **kw):
    h = core.Hit("file", BASE+timedelta(seconds=offset), n, HOST, FILE, USER, "0x24",
                 program, 45)
    for key, value in kw.items():
        setattr(h,key,value)
    return h


def event(code=1, at=-5, host=HOST, **kw):
    d = dict(ProcessId="45", Image=NOTEPAD, ProcessGuid=GUID,
             ParentProcessId="5000", ParentImage=EXPLORER, Protocol="tcp",
             DestinationIp="203.0.113.19", DestinationPort="8443", Initiated="true",
             SourceIp="192.0.2.71", SourcePort="53111", Hashes="SHA256="+"a"*64)
    d.update(kw)
    return core.Event(code, 14+code, BASE+timedelta(seconds=at), host, d)


def index(*events):
    i = sysmon.Index(BEFORE)
    for e in events:
        i.add(e)
    return i


class SysmonEvidence(unittest.TestCase):
    def test_namespace_and_private_fields(self):
        payload = r"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>
        <TimeCreated SystemTime="2026-12-20T18:00:01.0000000Z"/><EventRecordID>43</EventRecordID>
        <Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>LAB-PC</Computer></System>
        <EventData><Data Name="UtcTime">2026-12-20 17:59:59.423</Data>
        <Data Name="ProcessGuid">{95F17320-417E-41A7-9431-403080300000}</Data>
        <Data Name="ProcessId">45</Data>
        <Data Name="Image">C:\Windows\System32\notepad.exe</Data>
        <Data Name="CommandLine">OMIT THIS</Data><Data Name="ParentCommandLine">OMIT TOO</Data>
        </EventData></Event>"""
        e = sysmon.parse_sysmon(ET.fromstring(payload))
        self.assertEqual(e.when, BASE-timedelta(milliseconds=577))
        self.assertFalse("OMIT" in repr(e))
        self.assertEqual(index(e).resolve(read())["createRecord"],43)
        for field in (sysmon.PROVIDER,sysmon.CHANNEL,">1<"):
            self.assertIsNone(sysmon.parse_sysmon(ET.fromstring(payload.replace(
                field, ">9<" if field==">1<" else "Unknown",1))))

    def test_match_and_hash(self):
        e = index(event(),event(3,8)).resolve(read())
        self.assertEqual(e["parentPid"],5000)
        self.assertEqual(e["hashes"], {"SHA256":"a"*64})
        self.assertEqual(e["peerCount"],1)
        self.assertEqual(e["peers"][0]["ip"],"203.0.113.19")
        self.assertEqual(e["peers"][0]["direction"],"Outbound")
        self.assertEqual(e["peers"][0]["port"],8443)

    def test_inbound_uses_source(self):
        e = index(event(), event(3,4,Initiated="false")).resolve(read())
        self.assertFalse(e["outbound"])
        self.assertEqual((e["peers"][0]["ip"],e["peers"][0]["port"]),("192.0.2.71",53111))

    def test_same_process_required(self):
        for bad in (event(host="OTHER"),event(ProcessId="10"),event(Image=CODE),
                    event(ProcessGuid="invalid"), event(at=-7200), event(at=1)):
            with self.subTest(bad=bad):
                self.assertIsNone(index(bad,event(3,4)).resolve(read()))
        self.assertIsNone(index(event(3,4)).resolve(read()))

    def test_no_contacts_from_other_lifetimes_or_wrong_endpoint(self):
        for e in (event(3,-15),event(3,31),event(3,1,ProcessGuid=OTHER),event(3,4,Image=TEMP),
                  event(3,4,host="UNKNOWN"),event(3,4,ProcessId="32"),event(3,4,Initiated=""),
                  event(3,4,DestinationIp="127.0.0.1"),event(3,4,DestinationPort="66000")):
            self.assertEqual(index(event(),e).resolve(read())["peers"],[])

    def test_pid_reuse_and_exit(self):
        self.assertIsNone(index(event(),event(5,-1)).resolve(read()))
        self.assertIsNone(index(event(),event(1,-1,Image=TEMP,ProcessGuid=OTHER)).resolve(read()))
        self.assertIsNone(index(event(),event(1,-1,ProcessGuid="")).resolve(read()))
        for boundary in (event(5,1), event(1,1,ProcessGuid=OTHER)):
            e=index(event(),boundary,event(3,2)).resolve(read())
            self.assertEqual(e["peers"],[])
        e = index(event(1,-1,ProcessGuid=OTHER),event(1,-10),event(3,2)).resolve(read())
        self.assertEqual(e["guid"],OTHER[1:-1].lower())
        self.assertFalse(e["peers"])

    def test_window_and_cap(self):
        i=index(event(1,-60),*(event(3,n) for n in [-31,-30,-10,-2,-1,0,1,2,4,10,20,30,31]))
        e=i.resolve(read())
        self.assertEqual((e["peerCount"],len(e["peers"])),(11,8))
        self.assertEqual(e["peers"][0]["when"],sysmon.stamp(BASE))

    def test_no_hash_of_arbitrary_input(self):
        self.assertEqual(sysmon.hashes("SHA256=invalid,MD5="+"1"*32),{"MD5":"1"*32})
        self.assertEqual(sysmon.hashes("SHA1="+"0"*41),{})

    def test_log_unavailable_graceful_recovery(self):
        log = Mock()
        log.edge.return_value = 150
        t = datetime.now(timezone.utc)
        log.window.return_value = [core.Event(1,150,t,HOST,event().data)]
        factory = Mock(side_effect=[OSError("missing"),log])
        f = sysmon.Feed(t-timedelta(hours=1), factory)
        with patch("time.monotonic",side_effect=[1000,1001,1031]):
            f.poll()
            self.assertTrue(f.status()["error"])
            f.poll()
            self.assertEqual(factory.call_count,1)
            f.poll()
        self.assertFalse(f.status()["error"])
        self.assertEqual(f.status()["label"],"Process only")

    def test_policy_xml(self):
        config=Path(__file__).resolve().parents[1]/"sysmon"/"PassBait-Sysmon.xml"
        root=ET.parse(config).getroot()
        self.assertEqual(root.findtext("HashAlgorithms"),"SHA256")
        for key in ["ProcessCreate","NetworkConnect","ProcessTerminate"]:
            self.assertEqual(root.find("EventFiltering/"+key).get("onmatch"),"exclude")


class Triage(unittest.TestCase):
    def test_priority_examples(self):
        for expected, h in [
            ("Low",read(program=EXPLORER,kind="folder")),
            ("Low",read(program=SEARCH)),
            ("Low",read(test=True,program=SCRIPT)),
            ("Medium",read(program=NOTEPAD)),
            ("Medium",read(program=CODE)),
            ("Medium",read(kind="share",ip="192.0.2.16")),
            ("Medium",read(program="",pid=None)),
            ("High",read(program=TEMP)),
            ("High",read(program=r"C:\Tools\SearchProtocolHost.exe")),
            ("High",read(source_record=150,source="Remote Desktop sign-in")),
            ("High",read(program=r"C:\Users\Jordan\Downloads\unknown.exe")),
        ]:
            with self.subTest(expected=expected,program=h.process):
                item=group([h],None)[0]
                self.assertEqual(item["risk"],expected)
                self.assertTrue(item["reasons"])

    def test_office_parent_and_script(self):
        i=index(event(Image=SCRIPT, ParentImage=r"C:\Program Files\Office\WinWord.exe"))
        g=group([read(program=SCRIPT)],i)[0]
        self.assertEqual(g["risk"],"High")
        self.assertIn("Office"," ".join(g["reasons"]))

    def test_interleaved_duplicates_and_distinct_reads(self):
        grouped=group([read(1),read(2,3,kind="folder"),read(3,10),read(4,20),read(5,31)],None)
        self.assertEqual([g["count"] for g in grouped],[1,3,1])
        self.assertEqual([r["id"] for r in grouped[1]["records"]],[1,3,4])

    def test_group_boundaries(self):
        for details in (dict(pid=72),dict(account="Other"),dict(kind="folder"),dict(test=True),
                        dict(host="PC2"),dict(target="Different"),dict(program=CODE),
                        dict(logon="0xd"),dict(ip="192.0.2.22")):
            self.assertEqual(len(group([read(),read(21,1,**details)],None)),2)
        self.assertEqual(len(group([read(),read(21,30)],None)),1)
        self.assertEqual(len(group([read(),read(21,31)],None)),2)

    def test_network_evidence_does_not_replace_user_ip(self):
        h=read(ip="192.0.2.15",source="Network sign-in",source_record=13)
        row=group([h],index(event(),event(3,3)))[0]
        self.assertEqual(row["ip"],"192.0.2.15")
        self.assertEqual(row["evidence"]["peers"][0]["ip"],"203.0.113.19")

    def test_notify_live_only_and_escalate_once(self):
        gate=AlertGate(20)
        rows=[read(20,-300),read(21,-2,test=True),read(22,-1,SEARCH)]
        self.assertFalse(gate.new(group(rows,None)))
        rows.append(read(23,0,SCRIPT))
        self.assertEqual(len(gate.new(group(rows,None))),1)
        rows.append(read(24,0.1,SCRIPT))
        self.assertFalse(gate.new(group(rows,None)))
        evidence=index(event(Image=SCRIPT),event(3,3,Image=SCRIPT))
        raised=gate.new(group(rows,evidence))
        self.assertEqual(len(raised),1)
        self.assertTrue(notification(raised)[2])
        self.assertFalse(gate.new(group(rows,evidence)))
        self.assertFalse(gate.new(group(rows[1:],None)))
        self.assertFalse(gate.new(group(rows[1:],evidence)))

    def test_notifications_disabled_and_unicode_safe(self):
        desktop=Desktop(False)
        self.assertFalse(desktop.notify("Test","Test"))
        desktop.pump()
        desktop.close()
        self.assertEqual(clip("A\U0001F4CCB",3),"A")

    def test_upgrade_preserves_legacy_marker_and_csv(self):
        with TemporaryDirectory() as tmp:
            home=Path(tmp)
            layout=core.Layout(home)
            layout.folder.mkdir()
            layout.file.write_bytes(b"existing decoy")
            legacy=home/core.LEGACY
            legacy.write_text(json.dumps({"project":core.LEGACY[1:-5],
                                          "identity":layout.identity(),"success_was_on":False}))
            original=legacy.read_bytes()
            self.assertFalse(layout.load()["success_was_on"])
            self.assertEqual(layout.state,legacy)
            self.assertEqual(original,legacy.read_bytes())
            self.assertEqual(layout.file.read_bytes(), b"existing decoy")
            self.assertFalse((home/core.STATE).exists())
            with self.assertRaises(FileExistsError):
                layout.require_new()
