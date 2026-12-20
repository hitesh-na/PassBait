"""PassBait 2.0 | Windows decoy access monitor and local activity dashboard."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import time
from datetime import datetime, timedelta, timezone
from xml.etree.ElementTree import ParseError

if __name__ == "__main__":
    # Support python -I without adding the caller's working directory to the module path.
    sys.dont_write_bytecode = True
    sys.path.append(str(Path(__file__).resolve().parent))

from passbait_lib import core
from passbait_lib.analysis import AlertGate, group, notification
from passbait_lib.demo import Simulation
from passbait_lib.desktop import Desktop
from passbait_lib.sysmon import Feed, stamp
from passbait_lib.web import save_report, serve

VERSION = "2.0"
ERRORS = (OSError, RuntimeError, ValueError, EOFError, ParseError, KeyError)


def now():
    return datetime.now(timezone.utc)


def show_link(server):
    print("\nOpen the entire private link in your usual browser on this PC.\n")
    print(server.url, flush=True)
    print("\nKeep this window open. The link expires when PassBait stops.", flush=True)


def demo():
    sim = Simulation(now())
    with serve(sim.data(now())) as server:
        print("DEMO  |  Synthetic activity only. No Windows settings or event logs are accessed.")
        show_link(server)
        print("A new sample arrives every 10 seconds. Ctrl+C exits.", flush=True)
        next_event = time.monotonic() + 10
        while True:
            time.sleep(2)
            t = now()
            if time.monotonic() >= next_event:
                sim.advance(t)
                next_event = time.monotonic() + 10
            server.publish(sim.data(t))


def collect(monitor, feed, system_root, target, desktop="Off"):
    if feed:
        feed.poll()
    status = feed.status() if feed else {
        "label": "Off", "process": "", "network": "", "exit": "", "truncated": False, "error": ""}
    groups = group(monitor.rows, feed.index if feed else None, system_root)
    notes = sorted(monitor.notes)
    if status["truncated"]:
        notes.append("The retained Sysmon window is limited. Some process evidence may be unavailable.")
    return {"mode": "live", "updated": stamp(now()), "target": str(target), "desktop": desktop,
            "host": core.clean(os.environ.get("COMPUTERNAME", "This PC")),
            "groups": groups, "sysmon": status, "notes": notes}


def show_group(row):
    print(f"{row['last']}  {row['risk'].upper():6}  {row['activity']:13}  "
          f"{row['name']}  |  {row['count']} event(s)  |  #{row['id']}")
    if row["risk"] != "Low":
        print("  " + row["reasons"][0])


def watch(monitor, layout, win, feed, desktop, gate):
    import msvcrt

    def refresh():
        return collect(monitor, feed, win.system_root, layout.file, desktop.status)

    state = refresh()
    with serve(state) as server:
        print(f"\nWatching  {layout.file}")
        print(f"Sysmon    {state['sysmon']['label']}    |    Desktop notifications    {desktop.status}")
        if feed and not state["sysmon"]["network"]:
            print("For additional process and network evidence, see sysmon\\SETUP.txt.")
        show_link(server)
        print("D  Show link     N  Test notification     R  Save HTML     Q  Quit\n", flush=True)
        last_check = time.monotonic()
        shown, printed = set(), monitor.cursor
        first = True
        try:
            while True:
                if not first:
                    monitor.poll()
                    if time.monotonic() - last_check >= 30:
                        layout.load()
                        core.check_policy(win)
                        last_check = time.monotonic()
                    state = refresh()
                    server.publish(state)
                for note in set(state["notes"]) - shown:
                    print("Warning  " + note)
                    shown.add(note)
                alerts = gate.new(state["groups"])
                alert_ids = {r["id"] for r in alerts}
                for row in reversed(state["groups"]):
                    if row["id"] > printed or row["id"] in alert_ids or (first and row["test"]):
                        show_group(row)
                printed = monitor.cursor
                first = False
                if alerts:
                    desktop.notify(*notification(alerts))
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    desktop.pump()
                    if msvcrt.kbhit():
                        key = msvcrt.getwch().lower()
                        if key in ("\x00", "\xe0"):
                            msvcrt.getwch()
                        elif key == "q":
                            return
                        elif key == "d":
                            show_link(server)
                        elif key == "n":
                            ok = desktop.notify("PassBait | Notification test",
                                                "Desktop alerts are ready. This is a test.")
                            print("Test sent to Windows." if ok else "Notifications are off or unavailable.")
                        elif key == "r":
                            try:
                                save_report(layout.home, state)
                            except OSError as exc:
                                print("Could not save snapshot. " + core.clean(str(exc)))
                    time.sleep(0.09)
        except ERRORS:
            desktop.notify("PassBait | Monitoring stopped",
                           "Check the terminal for an audit or decoy integrity error.", True)
            raise


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="live sample data, no admin needed")
    mode.add_argument("--test", action="store_true", help="check the existing decoy and data sources")
    mode.add_argument("--report", action="store_true", help="export an HTML report and exit")
    cli.add_argument("--no-sysmon", action="store_true", help="skip reading the Sysmon log")
    cli.add_argument("--no-notifications", action="store_true", help="turn off desktop alerts for this run")
    args = cli.parse_args()
    print(f"PassBait {VERSION}    /    Windows decoy monitor", flush=True)
    if args.demo:
        return demo()
    if os.name != "nt":
        raise OSError("Live monitoring requires Windows. Use --demo to try the dashboard.")
    win, log = core.Windows(), core.SecurityLog()
    layout = core.Layout(win.home)
    log.edge()
    if not core.exists(layout.state):
        if args.test or args.report:
            raise ValueError("No setup record. Run without options to create a decoy.")
        if not core.initialize(win, layout):
            return
    if not args.report:
        layout.load()
        core.check_policy(win)
        print("Using the verified decoy in this Windows profile.")
    boot = now() - timedelta(milliseconds=win.uptime())
    feed = None if args.no_sysmon else Feed(boot)
    monitor = core.Monitor(log, core.Detector(str(layout.folder), boot, win.device))
    print("Reading up to 24 hours of retained events...", flush=True)
    monitor.poll(history=True)
    gate = AlertGate(monitor.cursor)
    if args.report:
        save_report(layout.home, collect(monitor, feed, win.system_root, layout.file))
        return
    print("Testing the folder listing and one-byte CSV read...", flush=True)
    core.verify(monitor, layout)
    if args.test:
        state = collect(monitor, feed, win.system_root, layout.file)
        print("Sysmon    " + state["sysmon"]["label"])
        print("Self-test has matched Sysmon process evidence    " +
              ("Yes" if any(g["test"] and g["evidence"] for g in state["groups"]) else "No"))
        return
    desktop = Desktop(not args.no_notifications)
    try:
        watch(monitor, layout, win, feed, desktop, gate)
    finally:
        desktop.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
    except ERRORS as exc:
        print("\nPassBait stopped. " + core.clean(str(exc)), file=sys.stderr)
        sys.exit(1)
