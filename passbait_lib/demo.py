"""Fictional, local-only examples for the interactive preview and --demo."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta
from hashlib import sha256
from uuid import UUID

from .analysis import group
from .core import Event, Hit, UTC, MAX_ROWS
from .sysmon import Index, stamp

BASE = datetime(2026, 12, 20, 18, 0, tzinfo=UTC)
HOST = "LAB-PC"
USER = HOST + r"\Jordan"
DIR = r"C:\Users\Jordan\Password Backup"
FILE = DIR + r"\passwords.csv"
WINDOWS = r"C:\Windows"
EXPLORER = WINDOWS + r"\explorer.exe"
SEARCH = WINDOWS + r"\System32\SearchProtocolHost.exe"
NOTEPAD = WINDOWS + r"\System32\notepad.exe"
CODE = r"C:\Users\Jordan\AppData\Local\Programs\Microsoft VS Code\Code.exe"
VIEWER = r"C:\Users\Jordan\Downloads\invoice-viewer.exe"
SCRIPT = WINDOWS + r"\System32\WindowsPowerShell\v1.0\powershell.exe"
PYTHON = r"C:\Program Files\Python313\python.exe"
TEMP = r"C:\Users\Jordan\AppData\Local\Temp\sync-helper.exe"
CASES = [
    (3440, "folder", PYTHON, 1, "test"),
    (3438, "file", PYTHON, 1, "test"),
    (3152, "folder", EXPLORER, 5, ""),
    (3002, "file", SEARCH, 2, ""),
    (2450, "file", NOTEPAD, 1, ""),
    (2220, "folder", EXPLORER, 3, ""),
    (2070, "share", "", 1, "share"),
    (1980, "file", NOTEPAD, 1, "remote"),
    (1410, "folder", SEARCH, 2, ""),
    (1170, "file", SCRIPT, 1, ""),
    (912, "folder", EXPLORER, 6, ""),
    (590, "file", SEARCH, 3, ""),
    (208, "file", CODE, 2, ""),
    (101, "folder", EXPLORER, 4, ""),
    (24, "file", VIEWER, 3, "net"),
]
NEXT = [
    ("folder", EXPLORER, 3, ""), ("file", CODE, 1, ""),
    ("file", SEARCH, 2, ""), ("file", TEMP, 2, "net"),
    ("share", "", 1, "share"), ("folder", EXPLORER, 2, ""),
    ("file", NOTEPAD, 1, ""), ("file", NOTEPAD, 1, "remote"),
]


class Simulation:
    def __init__(self, now):
        self.index = Index(now - timedelta(hours=6))
        self.hits = deque(maxlen=MAX_ROWS)
        self.serial, self.record, self.step = 0, 721800, 0
        for offset, *case in CASES:
            self.add(now - timedelta(seconds=offset), *case)

    def add(self, when, kind, exe, count, scenario):
        self.serial += 1
        pid = 4000 + self.serial * 84
        guid = str(UUID(int=0x415CABBEBB1140A4AABB000000000000 + self.serial))
        if exe:
            base = dict(ProcessId=str(pid), Image=exe, ProcessGuid=guid)
            created = dict(base, ParentImage=EXPLORER, ParentProcessId="2852",
                           Hashes="SHA256=" + sha256(exe.encode()).hexdigest())
            self.index.add(Event(1, 91000 + self.serial * 2, when - timedelta(seconds=48),
                                 HOST, created))
            if scenario == "net":
                link = dict(base, Protocol="tcp", Initiated="true", DestinationIp="203.0.113.42",
                            DestinationPort="443")
                self.index.add(Event(3, 91001 + self.serial * 2, when - timedelta(seconds=3), HOST, link))
        for i in range(count):
            self.record += 1
            t = when - timedelta(milliseconds=500 * (count - i - 1))
            hit = Hit(kind, t, self.record, HOST, DIR if kind == "folder" else FILE, USER,
                      "0x30ab", exe, pid if exe else None)
            if scenario == "share":
                hit.source, hit.ip, hit.logon = "Share client", "192.0.2.18", "0x34ac"
            if scenario == "remote":
                hit.ip, hit.source = "198.51.100.12", "Remote Desktop sign-in"
                hit.logon, hit.source_record = "0x1ffe", 721500
            if exe == SEARCH:
                hit.account = r"NT AUTHORITY\SYSTEM"
                hit.logon = "0x3e7"
            hit.test = scenario == "test"
            self.hits.append(hit)

    def advance(self, now):
        self.add(now, *NEXT[self.step % len(NEXT)])
        self.step += 1
        if self.step % 500 == 0:
            self.__init__(now)

    def data(self, now):
        return {"mode": "demo", "updated": stamp(now), "target": FILE, "host": HOST,
                "desktop": "Simulated", "notes": [], "groups": group(self.hits, self.index),
                "sysmon": {"label": "Process + network", "error": "", "truncated": False,
                           "process": stamp(self.index.latest[1]), "network": stamp(self.index.latest[3]),
                           "exit": ""}}


def preview():
    sim = Simulation(BASE)
    data = sim.data(BASE)
    data["mode"] = "preview"
    data["steps"] = []
    for i in range(len(NEXT)):
        sim.advance(BASE + timedelta(seconds=10*(i+1)))
        data["steps"].append(sim.data(BASE)["groups"][0])
    return data
