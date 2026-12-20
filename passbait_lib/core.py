"""PassBait. A local Windows file-access tripwire, built with Python's standard library."""
from __future__ import annotations

import ctypes as ct
import ipaddress
import json
import ntpath
import os
import re
import secrets
import stat
import time
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

UTC = timezone.utc
FOLDER = "Password Backup"
FILENAME = "passwords.csv"
STATE = ".passbait-v2.json"
FS_GUID = "0cce921d-69ae-11d9-bed3-505054503030"
PROVIDER = "Microsoft-Windows-Security-Auditing"
LOOKBACK = timedelta(hours=24)
MAX_ROWS = 500
HISTORY_SCAN = 20000
LABELS = {"file": "File read", "folder": "Folder listed", "share": "Share check"}
LEGACY = ".honeywatch-v1.json"  # Read-only compatibility with installed decoys.


def clean(value: str) -> str:
    """Neutralize terminal control sequences and Unicode direction overrides."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "?", value)


def number(value: str) -> int | None:
    if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})", value):
        return None
    return int(value, 16 if value.lower().startswith("0x") else 10)


def address(value: str) -> str:
    if "%" in value and not re.fullmatch(r"[A-Fa-f0-9:.]+%[0-9]{1,10}", value):
        return ""
    try:
        ip = ipaddress.ip_address(value)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return ""
        return str(ip)
    except ValueError:
        return ""


def canonical(value: str) -> str:
    value = value.replace("/", "\\")
    for prefix in ("\\??\\", "\\\\?\\"):
        if value.startswith(prefix):
            value = value[len(prefix):]
            break
    if not re.match(r"^[A-Za-z]:\\", value) or ".." in value.split("\\"):
        return ""
    return ntpath.normcase(ntpath.normpath(value))


def share_path(data: dict[str, str]) -> str:
    base = canonical(data.get("ShareLocalPath", ""))
    tail = data.get("RelativeTargetName", "").replace("/", "\\")
    if not base or tail.startswith("\\") or ":" in tail or ".." in tail.split("\\"):
        return ""
    return canonical(ntpath.join(base, tail))


@dataclass(frozen=True)
class Event:
    code: int
    record: int
    when: datetime
    host: str
    data: dict[str, str]
    keywords: int = 0x8020000000000000


def parse_event(root: ET.Element) -> Event | None:
    s = root.find("{*}System")
    if s is None or s.findtext("{*}Channel") != "Security":
        return None
    provider = s.find("{*}Provider")
    if provider is None or provider.get("Name") != PROVIDER:
        return None
    stamp = s.find("{*}TimeCreated")
    if stamp is None:
        raise ValueError("Event time is missing.")
    when = datetime.fromisoformat(stamp.attrib["SystemTime"].replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError("Expected a timestamp with a UTC offset.")
    data = {node.attrib["Name"]: node.text or "" for node in
            root.findall("{*}EventData/{*}Data") if "Name" in node.attrib}
    return Event(int(s.findtext("{*}EventID", "0")), int(s.findtext("{*}EventRecordID", "0")),
                 when.astimezone(UTC), s.findtext("{*}Computer", ""), data,
                 number(s.findtext("{*}Keywords", "")) or 0)


@dataclass
class Hit:
    kind: str
    when: datetime
    record: int
    host: str
    target: str
    account: str
    logon: str
    process: str = ""
    pid: int | None = None
    ip: str = ""
    source: str = ""
    source_record: int | None = None
    test: bool = False

    @property
    def code(self):
        return 5145 if self.kind == "share" else 4663


class Detector:
    """Consume a single local Security channel in ascending record order."""
    def __init__(self, folder: str, boot: datetime, device: str = ""):
        self.folder = folder
        self.file = ntpath.join(folder, FILENAME)
        self.device = device.rstrip("\\")
        self.paths = {canonical(folder): ("folder", folder), canonical(self.file): ("file", self.file)}
        if "" in self.paths:
            raise ValueError("A local drive path is required.")
        self.boot = boot
        self.sessions = {}

    def dos_path(self, name):
        if self.device and name.lower().startswith(self.device.lower() + "\\"):
            return self.folder[:2] + name[len(self.device):]
        return name

    def consume(self, ev: Event) -> Hit | None:
        if ev.code == 4608:
            self.sessions.clear()
            self.boot = max(self.boot, ev.when)
            return None
        d = ev.data
        prefix = "Target" if ev.code == 4624 else "Subject"
        sid = d.get(prefix + "UserSid", "")
        lid = number(d.get(prefix + "LogonId", ""))
        key = (ev.host.lower(), sid, lid)
        valid_key = bool(ev.host and re.fullmatch(r"S-1-(?:\d+-)*\d+", sid)
                         and sid != "S-1-0-0" and lid and lid not in (0x3e4, 0x3e5, 0x3e7))
        if ev.code == 4634:
            # 4634 uses Target fields, unlike the access events.
            self.sessions.pop((ev.host.lower(), d.get("TargetUserSid", ""),
                               number(d.get("TargetLogonId", ""))), None)
            return None
        if not ev.keywords & 0x0020000000000000 or ev.keywords & 0x0010000000000000:
            return None
        if ev.code == 4624:
            if not valid_key:
                return None
            self.sessions.pop(key, None)
            source = {"3": "Network sign-in", "10": "Remote Desktop sign-in"}.get(d.get("LogonType"))
            ip = address(d.get("IpAddress", ""))
            if source and ev.when >= self.boot:
                self.sessions[key] = (ev.when, ev.record, ip, source)
                if len(self.sessions) > 4096:
                    self.sessions.pop(next(iter(self.sessions)))
            return None
        if ev.code not in (4663, 5145) or d.get("ObjectType") != "File":
            return None
        if not (number(d.get("AccessMask", "")) or 0) & 1:
            return None  # Ignore metadata reads and unrelated access rights.
        if ev.code == 5145:
            path = share_path(d)
        else:
            path = canonical(self.dos_path(d.get("ObjectName", "")))
        if path not in self.paths:
            return None
        kind, target = self.paths[path]
        user = d.get("SubjectUserName") or sid or "Unknown"
        domain = d.get("SubjectDomainName", "")
        account = (domain + "\\" if domain and domain != "-" else "") + user
        hit = Hit(kind, ev.when, ev.record, clean(ev.host), target, clean(account),
                  hex(lid) if lid is not None else "")
        if ev.code == 5145:
            hit.kind = "share"
            hit.ip = address(d.get("IpAddress", ""))
            hit.source = "Share client" if hit.ip else ""
            return hit  # A share permission check is separate from a data read.
        hit.process = clean(self.dos_path(d.get("ProcessName", "")))
        if hit.process == "-":
            hit.process = ""
        hit.pid = number(d.get("ProcessId", ""))
        if valid_key and key in self.sessions:
            start, record, ip, source = self.sessions[key]
            if start <= ev.when <= start + LOOKBACK and record < ev.record:
                hit.ip, hit.source, hit.source_record = ip, source, record
        return hit


def fake_csv() -> bytes:
    # Reserved, non-routable example domain. No active fields, links or real accounts.
    rows = ["service,username,password"]
    for service, user in (("Archive", "alex"), ("Mail", "a.morgan"), ("Storage", "team")):
        rows.append(f"{service},{user}@example.invalid,Pb{secrets.token_hex(9)}!")
    return ("\r\n".join(rows) + "\r\n").encode("ascii")


def exists(path: Path) -> bool:
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def plain(path: Path, directory: bool = False):
    info = path.lstat()
    check = stat.S_ISDIR if directory else stat.S_ISREG
    if (not check(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or (not directory and info.st_nlink != 1)):
        raise ValueError(f"Expected a normal local {'directory' if directory else 'file'} at {path}.")
    return info


@dataclass(frozen=True)
class Layout:
    home: Path

    @property
    def folder(self):
        return self.home / FOLDER

    @property
    def file(self):
        return self.folder / FILENAME

    @property
    def state(self):
        current = self.home / STATE
        if not exists(current) and exists(self.home / LEGACY):
            return self.home / LEGACY
        return current

    def require_new(self):
        plain(self.home, True)
        if exists(self.state) or exists(self.folder):
            raise FileExistsError(f"Setup stopped. {self.folder} or {self.state} already exists. "
                                  "Keep any existing data safe. See the setup guide.")

    def identity(self):
        folder = plain(self.folder, True)
        file = plain(self.file)
        if not folder.st_ino or not file.st_ino:
            raise ValueError("Windows did not return usable file IDs.")
        return [folder.st_dev, folder.st_ino, file.st_dev, file.st_ino,
                file.st_size, file.st_mtime_ns]

    def record(self, before: int):
        marker = {"project": "passbait-v2", "identity": self.identity(),
                  "success_was_on": bool(before & 1), "failure_was_on": bool(before & 2),
                  "created_utc": datetime.now(UTC).isoformat()}
        with self.state.open("x", encoding="utf-8") as out:
            json.dump(marker, out, indent=2)

    def load(self):
        plain(self.home, True)
        if plain(self.state).st_size > 2048:
            raise ValueError("Invalid setup record.")
        with self.state.open("r", encoding="utf-8") as f:
            marker = json.loads(f.read(2049))
        version = LEGACY[1:-5] if self.state.name == LEGACY else "passbait-v2"
        if (not isinstance(marker, dict) or marker.get("project") != version or
                marker.get("identity") != self.identity()):
            raise ValueError("Decoy or setup record changed. Inspect it manually. Nothing will be overwritten.")
        return marker


# Win32 adapters use the native Unicode APIs. No shell, external packages or network.
DWORD, BOOL, HANDLE = ct.c_uint32, ct.c_int32, ct.c_void_p
WSTR, ptr, ref = ct.c_wchar_p, ct.POINTER, ct.byref


class Luid(ct.Structure):
    _fields_ = [("low", DWORD), ("high", ct.c_int32)]


class Privileges(ct.Structure):
    _fields_ = [("count", DWORD), ("luid", Luid), ("attributes", DWORD)]


class SecurityAttributes(ct.Structure):
    _fields_ = [("size", DWORD), ("descriptor", HANDLE), ("inherit", BOOL)]


class Policy(ct.Structure):
    _fields_ = [("subcategory", ct.c_ubyte * 16), ("flags", DWORD), ("category", ct.c_ubyte * 16)]


def bind(lib, name, restype, *args):
    func = getattr(lib, name)
    func.restype, func.argtypes = restype, list(args)
    return func


def check(result):
    if not result:
        raise ct.WinError(ct.get_last_error())
    return result


def dll(name):
    return ct.WinDLL(name, use_last_error=True, winmode=0x800)  # System32 only


class Windows:
    def __init__(self):
        shell, k, adv = dll("shell32.dll"), dll("kernel32.dll"), dll("advapi32.dll")
        if not bind(shell, "IsUserAnAdmin", BOOL)():
            raise PermissionError("Use an administrator terminal under your own Windows account. "
                                  "For a no-admin preview, open PassBait-Demo.html.")
        buf = ct.create_unicode_buffer(260)
        get_home = bind(shell, "SHGetFolderPathW", ct.c_long, HANDLE, ct.c_int, HANDLE, DWORD, WSTR)
        if get_home(None, 0x28, None, 0, buf) != 0:  # CSIDL_PROFILE
            raise OSError("Windows could not locate this account's user profile.")
        self.home = Path(buf.value)
        if not re.fullmatch("[a-zA-Z]:", self.home.drive):
            raise ValueError("A local profile is required.")
        drive = self.home.anchor
        if bind(k, "GetDriveTypeW", DWORD, WSTR)(drive) != 3:
            raise ValueError("Use a profile on a fixed local drive.")
        fs = ct.create_unicode_buffer(64)
        volume_info = bind(k, "GetVolumeInformationW", BOOL, WSTR, WSTR, DWORD, ptr(DWORD),
                           ptr(DWORD), ptr(DWORD), WSTR, DWORD)
        check(volume_info(drive, None, 0, None, None, None, fs, len(fs)))
        if fs.value.upper() != "NTFS":
            raise ValueError("A local NTFS volume is required for PassBait.")
        for folder in [*reversed(self.home.parents), self.home]:
            plain(folder, True)
        # A Security record can use an NT volume path instead of a drive letter.
        mapped = ct.create_unicode_buffer(4096)
        device = bind(k, "QueryDosDeviceW", DWORD, WSTR, WSTR, DWORD)
        self.device = mapped.value if device(self.home.drive, mapped, len(mapped)) else ""

        self.uptime = bind(k, "GetTickCount64", ct.c_uint64)
        root_buf = ct.create_unicode_buffer(1024)
        get_root = bind(k, "GetWindowsDirectoryW", DWORD, WSTR, DWORD)
        self.system_root = root_buf.value if 0 < get_root(root_buf, len(root_buf)) < len(root_buf) else r"C:\Windows"
        self.close = bind(k, "CloseHandle", BOOL, HANDLE)
        self.free = bind(k, "LocalFree", HANDLE, HANDLE)
        self.process = bind(k, "GetCurrentProcess", HANDLE)
        self.open_token = bind(adv, "OpenProcessToken", BOOL, HANDLE, DWORD, ptr(HANDLE))
        self.priv_luid = bind(adv, "LookupPrivilegeValueW", BOOL, WSTR, WSTR, ptr(Luid))
        self.adjust = bind(adv, "AdjustTokenPrivileges", BOOL, HANDLE, BOOL, ptr(Privileges),
                           DWORD, ptr(Privileges), ptr(DWORD))
        self.policy_query = bind(adv, "AuditQuerySystemPolicy", ct.c_ubyte,
                                 HANDLE, DWORD, ptr(ptr(Policy)))
        self.policy_set = bind(adv, "AuditSetSystemPolicy", ct.c_ubyte, ptr(Policy), DWORD)
        self.policy_free = bind(adv, "AuditFree", None, HANDLE)
        self.from_sddl = bind(adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                              BOOL, WSTR, DWORD, ptr(HANDLE), ptr(DWORD))
        self.mkdir = bind(k, "CreateDirectoryW", BOOL, WSTR, ptr(SecurityAttributes))
        self.newfile = bind(k, "CreateFileW", HANDLE, WSTR, DWORD, DWORD,
                            ptr(SecurityAttributes), DWORD, DWORD, HANDLE)
        self.write = bind(k, "WriteFile", BOOL, HANDLE, ct.c_char_p, DWORD, ptr(DWORD), HANDLE)

    @contextmanager
    def privilege(self):
        # Temporarily enable the elevated token's existing Manage auditing right.
        token = HANDLE()
        check(self.open_token(self.process(), 0x28, ref(token)))  # ADJUST_PRIVILEGES | QUERY
        try:
            desired, previous, used = Privileges(), Privileges(), DWORD()
            desired.count, desired.attributes = 1, 2
            check(self.priv_luid(None, "SeSecurityPrivilege", ref(desired.luid)))
            ct.set_last_error(0)
            check(self.adjust(token, False, ref(desired), ct.sizeof(previous), ref(previous), ref(used)))
            if ct.get_last_error() == 1300:
                raise PermissionError("This account lacks the Manage auditing and security log right.")
            try:
                yield
            finally:
                if previous.count:
                    check(self.adjust(token, False, ref(previous), 0, None, None))
        finally:
            self.close(token)

    def policy(self):
        guid = (ct.c_ubyte * 16).from_buffer_copy(uuid.UUID(FS_GUID).bytes_le)
        result = ptr(Policy)()
        check(self.policy_query(guid, 1, ref(result)))
        try:
            entry = Policy.from_buffer_copy(result.contents)
            if bytes(entry.subcategory) != bytes(guid):
                raise OSError("Windows returned an unexpected audit subcategory.")
            return entry
        finally:
            self.policy_free(result)

    def enable_success(self):
        current = self.policy()
        if current.flags & 1:
            return
        current.flags = (current.flags & 2) | 1  # preserve existing failure auditing
        check(self.policy_set(ref(current), 1))
        if self.policy().flags & 3 != current.flags:
            raise OSError("The File System audit policy did not take effect. Check managed policy.")

    def create(self, layout: Layout):
        layout.require_new()
        # Only an audit rule, with no inheritance. The usual profile permissions apply.
        # Everyone, success, ReadData for the file and ListDirectory for the folder.
        sd = HANDLE()
        check(self.from_sddl("S:(AU;SA;0x00000001;;;WD)", 1, ref(sd), None))
        try:
            attr = SecurityAttributes(ct.sizeof(SecurityAttributes), sd, False)
            check(self.mkdir(str(layout.folder), ref(attr)))
            plain(layout.folder, True)
            # GENERIC_WRITE / CREATE_NEW. Existing files are never opened for writing.
            handle = self.newfile(str(layout.file), 0x40000000, 0, ref(attr), 1, 0x80, None)
            if handle == HANDLE(-1).value:
                raise ct.WinError(ct.get_last_error())
            try:
                data, n = fake_csv(), DWORD()
                check(self.write(handle, data, len(data), ref(n), None))
                if n.value != len(data):
                    raise OSError("Windows wrote only part of the decoy.")
            finally:
                self.close(handle)
        finally:
            self.free(sd)


class SecurityLog:
    """Read the local Security channel in bounded batches, closing every handle."""
    channel = "Security"
    parse = staticmethod(parse_event)

    def __init__(self):
        evt = dll("wevtapi.dll")
        self.query = bind(evt, "EvtQuery", HANDLE, HANDLE, WSTR, WSTR, DWORD)
        self.next = bind(evt, "EvtNext", BOOL, HANDLE, DWORD, ptr(HANDLE), DWORD, DWORD, ptr(DWORD))
        self.render = bind(evt, "EvtRender", BOOL, HANDLE, HANDLE, DWORD, DWORD, HANDLE,
                           ptr(DWORD), ptr(DWORD))
        self.close = bind(evt, "EvtClose", BOOL, HANDLE)

    def xml(self, handle):
        size, count = DWORD(), DWORD()
        # EvtRenderEventXml = 1. Required buffer length is in bytes.
        if not self.render(None, handle, 1, 0, None, ref(size), ref(count)):
            if ct.get_last_error() != 122:
                raise ct.WinError(ct.get_last_error())
        if not 0 < size.value <= 4 * 1024 * 1024:
            raise ValueError("Unexpected event size.")
        data = ct.create_unicode_buffer((size.value + 1) // 2)
        check(self.render(None, handle, 1, ct.sizeof(data), data, ref(size), ref(count)))
        return ET.fromstring(data.value)

    def fetch(self, xpath: str, limit: int, reverse: bool = True):
        flags = 1 | (0x200 if reverse else 0x100)
        query = check(self.query(None, self.channel, xpath, flags))
        result = []
        try:
            while len(result) < limit:
                batch = (HANDLE * min(32, limit - len(result)))()
                n = DWORD()
                if not self.next(query, len(batch), batch, 10000, 0, ref(n)):
                    if ct.get_last_error() == 259:  # ERROR_NO_MORE_ITEMS
                        break
                    raise ct.WinError(ct.get_last_error())
                if n.value == 0:
                    break
                try:
                    for handle in batch[:n.value]:
                        root = self.xml(handle)
                        if xpath == "*":
                            result.append(int(root.findtext("{*}System/{*}EventRecordID", "0")))
                        else:
                            event = self.parse(root)
                            if event is not None:
                                result.append(event)
                finally:
                    for handle in batch[:n.value]:
                        self.close(handle)
        finally:
            self.close(query)
        return result

    def edge(self, newest=True):
        result = self.fetch("*", 1, newest)
        return result[0] if result else 0

    def window(self, low, high, history):
        bounds = f"EventRecordID > {low} and EventRecordID <= {high}"
        age = " and TimeCreated[timediff(@SystemTime) <= 86400000]" if history else ""
        codes = "EventID=4663 or EventID=5145 or EventID=4624 or EventID=4634 or EventID=4608"
        xpath = f"*[System[({codes}) and {bounds}{age}]]"
        return self.fetch(xpath, HISTORY_SCAN + 1)


class Monitor:
    def __init__(self, log, detector):
        self.log, self.detector = log, detector
        self.cursor = 0
        self.rows = deque(maxlen=MAX_ROWS)
        self.notes = set()

    def poll(self, history=False):
        high = self.log.edge()
        if high < self.cursor:
            raise RuntimeError("Security log record numbers reset. Check Event Viewer and restart.")
        if high == self.cursor:
            return []
        if self.cursor and self.log.edge(False) > self.cursor + 1:
            self.notes.add("Security log rollover left a gap. Some activity may be missing.")
            self.detector.sessions.clear()
        events = self.log.window(self.cursor, high, history)
        if len(events) > HISTORY_SCAN:
            self.notes.add("A busy Security log limited the scan. Older activity may be missing.")
            self.detector.sessions.clear()
        fresh = []
        for event in reversed(events[:HISTORY_SCAN]):
            hit = self.detector.consume(event)
            if hit:
                if len(self.rows) == MAX_ROWS:
                    self.notes.add(f"This snapshot keeps the latest {MAX_ROWS} matches.")
                self.rows.append(hit)
                fresh.append(hit)
        self.cursor = high
        return fresh


def initialize(win: Windows, layout: Layout):
    layout.require_new()
    with win.privilege():
        initial = win.policy().flags
    print(f"\nNew decoy    {layout.file}\nSetup record {layout.state}")
    print("The new folder and file get successful listing and read audit rules.")
    if initial & 1:
        print("Successful File System auditing is already enabled.")
    else:
        print("This enables successful File System auditing across this PC. Existing audit rules\n"
              "on other objects can also generate Security events. This setting persists.")
    print("No file share is created. The software never opens a real password store.")
    if input("\nType CREATE to set up this decoy on your own PC, or press Enter to cancel > ").strip() != "CREATE":
        print("Cancelled. No setup changes made.")
        return False
    with win.privilege():
        if win.policy().flags != initial:
            raise RuntimeError("Policy changed during setup. Run again to review the new setting.")
        win.create(layout)
        layout.record(initial)
        if not initial & 1:
            win.enable_success()
    print("Decoy created. Checking Windows event delivery.")
    return True


def verify(monitor, layout, seconds=15):
    layout.load()
    monitor.poll()
    start = monitor.cursor
    with os.scandir(layout.folder) as files:
        next(files, None)
    with layout.file.open("rb", buffering=0) as file:
        if len(file.read(1)) != 1:
            raise ValueError("The decoy appears empty.")
    remaining = {"folder", "file"}
    deadline = time.monotonic() + seconds
    while remaining and time.monotonic() < deadline:
        time.sleep(0.5)
        for h in monitor.poll():
            if (h.record > start and h.pid == os.getpid() and h.kind in ("file", "folder")):
                h.test = True
                remaining.discard(h.kind)
    if remaining:
        missing = ", ".join(LABELS[k] for k in sorted(remaining))
        raise RuntimeError("Self-test incomplete. No matching Windows event for " + missing +
                           ". Check File System auditing, NTFS audit rules and Security log access. "
                           "Run the test again before relying on alerts.")
    print("\nPASS  Windows recorded both the folder listing and the file read.")


def check_policy(win):
    with win.privilege():
        if not win.policy().flags & 1:
            raise RuntimeError("Successful File System auditing is off. Review the setup record and "
                               "your Windows audit policy. See START-HERE.txt.")


