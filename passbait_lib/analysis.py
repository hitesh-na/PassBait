"""Explainable triage for decoy reads, independent of the Windows adapters."""
from __future__ import annotations

from datetime import timedelta
import ntpath
from .core import canonical, LABELS
from .sysmon import stamp

WINDOW = timedelta(seconds=30)
RANK = {"Low": 0, "Medium": 1, "High": 2}
SCRIPT_HOSTS = {
    "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "cmd.exe",
    "python.exe", "pythonw.exe", "node.exe", "mshta.exe", "rundll32.exe",
}
SYSTEM_IMAGES = {
    "explorer.exe": ("explorer.exe",),
    "searchprotocolhost.exe": (r"system32\searchprotocolhost.exe", r"syswow64\searchprotocolhost.exe"),
    "searchindexer.exe": (r"system32\searchindexer.exe",),
    "searchfilterhost.exe": (r"system32\searchfilterhost.exe", r"syswow64\searchfilterhost.exe"),
    "svchost.exe": (r"system32\svchost.exe", r"syswow64\svchost.exe"),
    "lsass.exe": (r"system32\lsass.exe",),
}
INDEXERS = {"searchprotocolhost.exe", "searchindexer.exe", "searchfilterhost.exe"}


def classify(hit, evidence, system_root):
    """Return the reason for priority. Image paths are heuristics, never a trust check."""
    if hit.test:
        return "Low", ["PassBait generated this access during its own verification."]
    if hit.kind == "share":
        return "Medium", ["A share client requested read or list access. Look for a separate "
                          "file read to confirm that it accessed the contents."]
    name = ntpath.basename(hit.process).casefold()
    image = canonical(hit.process)
    parent = (evidence or {}).get("parent", "")
    parent_name = ntpath.basename(parent).casefold()
    expected = {canonical(ntpath.join(system_root, tail)) for tail in SYSTEM_IMAGES.get(name, ())}
    reasons = []
    high = False
    if hit.source_record or hit.ip:
        reasons.append("The Windows session matches an earlier network or Remote Desktop sign-in.")
        high = True
    if expected and image not in expected:
        reasons.append("This program uses a Windows component name outside its expected location.")
        high = True
    if any(part in image for part in ("\\downloads\\", "\\temp\\", "\\users\\public\\", "\\$recycle.bin\\")):
        reasons.append("The program ran from a download, temporary or shared location.")
        high = True
    if name in SCRIPT_HOSTS:
        reasons.append("A command or script host accessed the decoy. Check the program that launched it.")
    if (name in SCRIPT_HOSTS and parent_name in {"excel.exe", "winword.exe", "outlook.exe",
                                                  "powerpnt.exe", "acrord32.exe"}):
        high = True
        reasons.append("An Office application or PDF reader launched the script host.")
    if evidence and evidence.get("outbound") and (name in SCRIPT_HOSTS or high):
        high = True
        reasons.append("Sysmon recorded an outbound connection from this process near the access. "
                       "It does not prove that data was sent.")
    if reasons:
        return ("High" if high and hit.kind == "file" else "Medium"), reasons
    if name in INDEXERS and image in expected:
        return "Low", ["The path matches a Windows Search component. Indexing can read this file."]
    if hit.kind == "folder":
        return "Low", ["A program listed the directory. This event alone does not establish a file read."]
    if not hit.process:
        return "Medium", ["Windows recorded a decoy read without a recognizable program path."]
    return "Medium", ["A program read the decoy outside the current self-test. Check whether you opened it."]


def group_key(hit, ev):
    return (hit.host.casefold(), hit.kind, hit.target.casefold(), hit.account.casefold(),
            hit.logon, hit.pid, hit.process.casefold(), (ev or {}).get("guid"),
            hit.ip, hit.source, hit.source_record, hit.test)


def group(hits, index, system_root=r"C:\Windows"):
    """Preserve every matching Security record number within fixed 30-second groups."""
    current, result = {}, []
    for h in hits:
        evidence = index.resolve(h) if index and h.kind != "share" else None
        risk, reasons = classify(h, evidence, system_root)
        key = group_key(h, evidence)
        item = current.get(key)
        if item is None or not timedelta(0) <= h.when - item["_first"] <= WINDOW:
            item = {
                "_first": h.when, "id": h.record, "kind": h.kind, "activity": LABELS[h.kind],
                "host": h.host, "account": h.account, "process": h.process,
                "name": (ntpath.basename(h.process) or ("Network share" if h.kind == "share" else "Unknown")),
                "pid": h.pid, "logon": h.logon, "ip": h.ip, "source": h.source,
                "sourceRecord": h.source_record, "target": h.target, "test": h.test,
                "code": h.code, "risk": risk, "reasons": reasons, "records": [],
                "first": stamp(h.when), "evidence": evidence, "evidenceFor": h.record,
            }
            current[key] = item
            result.append(item)
        else:
            if RANK[risk] > RANK[item["risk"]]:
                item["risk"] = risk
            for r in reasons:
                if r not in item["reasons"]:
                    item["reasons"].append(r)
            # Show one representative set of process evidence, including its exact anchor.
            if evidence:
                old = item["evidence"]
                if (evidence["outbound"], evidence["peerCount"]) > (old["outbound"], old["peerCount"]):
                    item["evidence"] = evidence
                    item["evidenceFor"] = h.record
        item["last"] = stamp(h.when)
        item["records"].append({"id": h.record, "when": item["last"]})
        item["count"] = len(item["records"])
    for r in result:
        del r["_first"]
    return sorted(result, key=lambda g: g["records"][-1]["id"], reverse=True)


class AlertGate:
    """Exclude history, deduplicate live bursts and report a later escalation once."""
    def __init__(self, through):
        self.through = through
        self.seen = {}

    def new(self, groups):
        alerts, next_seen = [], {}
        for row in groups:
            live = [rec["id"] for rec in row["records"] if rec["id"] > self.through]
            if row["test"] or not live:
                continue
            previous = max((self.seen.get(r, 0) for r in live), default=0)
            rank = RANK[row["risk"]]
            if rank > previous:
                alerts.append(row)
            for r in live:
                next_seen[r] = max(previous, rank)
        self.seen = next_seen
        return sorted(alerts, key=lambda g: RANK[g["risk"]], reverse=True)


def notification(alerts):
    head = alerts[0]
    suffix = f" + {len(alerts)-1} more" if len(alerts) > 1 else ""
    title = f"PassBait | {head['risk']} risk{suffix}"
    body = f"{head['activity']} by {head['name'][:72]}. Review the evidence in PassBait."
    return title, body, head["risk"] == "High"
