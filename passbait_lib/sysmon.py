"""Read Microsoft Sysmon locally. Never install a driver or change its configuration."""
from __future__ import annotations
from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from datetime import datetime, timedelta
from operator import itemgetter
import re
import time
import uuid
import xml.etree.ElementTree as ET

from .core import (Event, Hit, UTC, LOOKBACK, SecurityLog, address, canonical, clean, number)

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PROVIDER = "Microsoft-Windows-Sysmon"
CAP = 25000
CLOSE = timedelta(seconds=30)
BY_TIME = itemgetter(0)
# Deliberately discard command lines, environment, and other unrelated data.
FIELDS = {"UtcTime", "ProcessId", "ProcessGuid", "Image", "ParentImage", "ParentProcessId",
          "Hashes", "DestinationIp", "DestinationPort", "SourceIp", "SourcePort",
          "Protocol", "Initiated"}


def stamp(when):
    return when.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_sysmon(root):
    system = root.find("{*}System")
    if system is None or system.findtext("{*}Channel") != CHANNEL:
        return None
    p = system.find("{*}Provider")
    if p is None or p.get("Name") != PROVIDER:
        return None
    code = int(system.findtext("{*}EventID", "0"))
    if code not in (1, 3, 5):
        return None
    d = {el.get("Name"): el.text or "" for el in root.findall("{*}EventData/{*}Data")
         if el.get("Name") in FIELDS}
    # Sysmon UtcTime is occurrence time. The log's TimeCreated can lag it.
    raw = d.get("UtcTime")
    if not raw:
        tag = system.find("{*}TimeCreated")
        raw = tag.get("SystemTime") if tag is not None else ""
    if not raw:
        return None
    try:
        when = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    when = when.astimezone(UTC) if when.tzinfo else when.replace(tzinfo=UTC)
    return Event(code, int(system.findtext("{*}EventRecordID", "0")), when,
                 system.findtext("{*}Computer", ""), d)


class SysmonLog(SecurityLog):
    channel = CHANNEL
    parse = staticmethod(parse_sysmon)

    def window(self, low, high, history):
        age = " and TimeCreated[timediff(@SystemTime) <= 86400000]" if history else ""
        query = (f"*[System[(EventID=1 or EventID=3 or EventID=5) and "
                 f"EventRecordID > {low} and EventRecordID <= {high}{age}]]")
        return self.fetch(query, CAP + 1)


def guid_of(ev):
    try:
        g = uuid.UUID(ev.data.get("ProcessGuid", ""))
        return str(g) if g.int else ""
    except ValueError:
        return ""


def hashes(raw):
    found = {}
    for name, size in (("SHA256", 64), ("SHA1", 40), ("MD5", 32)):
        match = re.search(r"(?:^|,)\s*" + name + r"=([0-9a-fA-F]{" + str(size) +
                          r"})(?:,|$)", raw, re.I)
        if match:
            found[name] = match[1].lower()
    return found


def peer(ev):
    d = ev.data
    flag = d.get("Initiated", "").lower()
    if flag not in ("true", "false"):
        return None
    outbound = flag == "true"
    prefix = "Destination" if outbound else "Source"
    ip = address(d.get(prefix + "Ip", ""))
    port = number(d.get(prefix + "Port", ""))
    protocol = d.get("Protocol", "").upper()
    if not ip or not port or port > 65535 or protocol not in ("TCP", "UDP"):
        return None
    return {"direction": "Outbound" if outbound else "Inbound", "ip": ip, "port": port,
            "protocol": protocol, "when": stamp(ev.when), "record": ev.record}


class Index:
    """Match Security accesses to a specific process lifetime, then to its GUID."""
    def __init__(self, boot):
        self.boot = boot
        self.starts = defaultdict(list)
        self.end = {}
        self.traffic = defaultdict(list)
        self.latest = {}

    def add(self, ev):
        if ev.when < self.boot or not ev.host:
            return
        pid = number(ev.data.get("ProcessId", ""))
        if not pid:
            return
        key = (ev.host.casefold(), pid)
        guid = guid_of(ev)
        self.latest[ev.code] = max(ev.when, self.latest.get(ev.code, ev.when))
        if ev.code == 1:
            # Even an incomplete start ends any older lifetime with the same PID.
            bucket = self.starts[key]
            bucket.append((ev.when, ev.record, guid, ev.data))
            if len(bucket) > 1 and bucket[-2][:2] > bucket[-1][:2]:
                bucket.sort(key=lambda x: x[:2])
        elif guid and ev.code == 5:
            self.end[(key, guid)] = min(ev.when, self.end.get((key, guid), ev.when))
        elif guid and ev.code == 3:
            info = peer(ev)
            if info:
                bucket = self.traffic[(key, guid)]
                item = (ev.when, canonical(ev.data.get("Image", "")), info)
                if bucket and bucket[-1][0] > ev.when:
                    bucket.insert(bisect_right(bucket, ev.when, key=BY_TIME), item)
                else:
                    bucket.append(item)

    def resolve(self, hit: Hit):
        if not hit.pid or not hit.process or hit.when < self.boot:
            return None
        key = (hit.host.casefold(), hit.pid)
        candidate, next_start = None, None
        for start in reversed(self.starts.get(key, ())):
            if start[0] <= hit.when:
                candidate = start
                break
            next_start = start[0]
        if not candidate:
            return None
        begin, record, guid, data = candidate
        path = canonical(hit.process)
        if not guid or not path or path != canonical(data.get("Image", "")):
            return None
        ending = self.end.get((key, guid))
        if next_start and (not ending or next_start < ending):
            ending = next_start
        if ending and hit.when >= ending:
            return None
        eligible = []
        traffic = self.traffic.get((key, guid), ())
        lo = bisect_left(traffic, hit.when - CLOSE, key=BY_TIME)
        hi = bisect_right(traffic, hit.when + CLOSE, key=BY_TIME)
        for when, image, info in traffic[lo:hi]:
            if (image == path and begin <= when and (not ending or when < ending)
                    and abs(when - hit.when) <= CLOSE):
                eligible.append((abs(when - hit.when), info))
        eligible.sort(key=lambda x: (x[0], x[1]["record"]))
        return {"guid": guid, "start": stamp(begin), "createRecord": record,
                "parent": clean(data.get("ParentImage", ""))[:1024],
                "parentPid": number(data.get("ParentProcessId", "")),
                "hashes": hashes(data.get("Hashes", "")),
                "peers": [info for _, info in eligible[:8]], "peerCount": len(eligible),
                "outbound": any(i["direction"] == "Outbound" for _, i in eligible)}


class Feed:
    """Bounded local index. Failure leaves the independent Security reader running."""
    def __init__(self, boot, log_factory=SysmonLog):
        self.boot, self.factory = boot, log_factory
        self.cursor = 0
        self.index = Index(boot)
        self.events = deque()
        self.log = None
        self.error = ""
        self.truncated = False
        self.retry = 0
        self.last_refresh = 0

    def clear(self):
        self.index = Index(self.boot)
        self.events.clear()
        self.cursor = 0

    def poll(self):
        now = time.monotonic()
        if now < self.retry:
            return
        try:
            if self.log is None:
                self.log = self.factory()
            top = self.log.edge()
            if top < self.cursor or (self.cursor and top > self.cursor and
                                     self.log.edge(False) > self.cursor + 1):
                self.clear()
                self.truncated = True
            if top > self.cursor:
                batch = self.log.window(self.cursor, top, not self.cursor)
                if len(batch) > CAP:
                    self.clear()
                    self.truncated = True
                for ev in reversed(batch[:CAP]):
                    if ev.when >= self.boot:
                        self.events.append(ev)
                        self.index.add(ev)
                self.cursor = top
            if len(self.events) > CAP or now - self.last_refresh > 120:
                cutoff = datetime.now(UTC) - LOOKBACK
                # Retire in chunks to avoid rebuilding for every record at capacity.
                if len(self.events) > CAP:
                    self.truncated = True
                    while len(self.events) > CAP * 9 // 10:
                        self.events.popleft()
                self.events = deque(e for e in self.events if e.when >= cutoff)
                self.index = Index(self.boot)
                for ev in self.events:
                    self.index.add(ev)
                self.last_refresh = now
            self.error = ""
        except (OSError, ValueError, KeyError, ET.ParseError, RuntimeError) as exc:
            self.error = ("Access denied" if getattr(exc, "winerror", None) == 5 else
                          "Log unavailable")
            self.log = None
            self.retry = now + 30

    def status(self):
        last = self.index.latest
        label = self.error or ("No process starts" if 1 not in last else
                              "Process + network" if 3 in last else "Process only")
        return {"label": label, "truncated": self.truncated,
                "process": stamp(last[1]) if 1 in last else "",
                "network": stamp(last[3]) if 3 in last else "",
                "exit": stamp(last[5]) if 5 in last else "",
                "error": self.error}
