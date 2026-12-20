# PassBait 2.0

PassBait monitors access to a fake CSV in a Windows profile. It records directory listings separately from data reads and file-share permission checks. It helps you decide which events deserve review. It cannot block credential theft or identify the person operating a program.

## Run it

Read **START-HERE.txt** for the Windows launcher, setup, upgrade and a safe Notepad test. Windows monitoring uses Python 3.11 or later with standard-library modules only. Windows must provide an elevated token, access to the Security channel and a local NTFS profile. Use a personal PC or authorized test machine.

| Command from the extracted project folder | Result |
|---|---|
| `py -I .\passbait.py` | Verify or create the decoy, run the self-test and start the live dashboard |
| `py -I .\passbait.py --test` | Verify the existing decoy, try to match its Sysmon process and exit |
| `py -I .\passbait.py --report` | Save a fresh HTML report from retained events without a test read |
| `py -I .\passbait.py --demo` | Run a loopback demonstration with fictional data and no elevation. Ctrl+C exits |
| `py -I .\passbait.py --no-sysmon` | Skip reading the Sysmon channel for this run |
| `py -I .\passbait.py --no-notifications` | Keep all groups visible and silence desktop alerts |

The live view refreshes about every two seconds. Pause freezes the display only. The cards count risk groups. Smaller numbers and the one-hour chart count underlying events. Chart bars represent two-minute intervals. Search, risk and activity filters narrow the table. The side panel shows record numbers and the reasons behind the selected group's priority. If the browser reports a disconnect, the displayed data may be stale.

## Risk and grouping

| Priority | Examples | Response |
|---|---|---|
| High | An actual file read linked to a remote sign-in, a program in Downloads or Temp, a misplaced Windows executable name, or a script host with additional signals | Check which program, account and session were involved. Review the associated records. |
| Medium | A read in Notepad or VS Code, a share access check or a folder listing with suspicious context | Compare with what you were doing at the time. |
| Low | A routine folder listing, a recognized Windows indexing path or the current self-test | Keep for context. No desktop alert. |

These are review priorities. A valid program may be abused, an unfamiliar program may be harmless, and a file path cannot prove authenticity. Script hosts receive extra scrutiny, including an Office or PDF parent process and nearby outbound connections.

Repeated activity during the 30 seconds from a group's first event is combined when action, target, computer, account, sign-in session, IP context, process path, PID, available process GUID and test status match. All retained Windows record numbers remain visible. Groups keep their highest observed priority within the current evidence window. Up to 500 decoy events are retained in memory. Older tests can appear as ordinary Python reads on a later run.

New medium and high groups generate Windows notification requests. Multiple alerts in one poll are summarized together. A subsequent rise to high can alert once more. Startup history and the current self-test are silent. Notifications can be suppressed by Windows. Check the terminal or dashboard for the underlying events.

## Interpreting evidence

- **Security 4663** records use of ReadData or ListDirectory on the exact decoy paths. A preview, search tool or backup utility may read the file.
- **Security 5145** can record a file-share permission check and client IP. This event alone cannot establish a data read. The monitor does not enable sharing or detailed share auditing.
- **Security 4624** can supply a network or Remote Desktop sign-in address. PassBait matches computer, SID and logon ID within 24 hours and the current boot. Logoff 4634 clears a session. A sign-in IP can belong to an intermediary.
- **Microsoft Sysmon 1, 3 and 5** supply process creation, connections and termination. Matching requires a process creation record with the same host, PID and executable path. PassBait considers process lifetime and uses the process GUID when selecting connections. Event 3 peers within 30 seconds either side of an access may appear. A process connection does not prove file transfer or reveal the operator. For a grouped row, the network panel is anchored to the indicated access record.
- **Missing IPs** are normal for local programs. An empty list can also mean that logging was disabled, events expired or no reliable match was found. The CSV stays inert after copying. Malware that only targets real browser vaults may ignore it.

PassBait reads up to 24 hours of retained Security history on startup. Busy logs may reach the 20,000-event scan limit, roll over or contain gaps. Sysmon has a separate 25,000-record window. Check the original channels in Event Viewer for the fullest available history. The monitor relies on Windows log integrity. An intruder with enough privilege may interfere with it.

## Scope and privacy

First-time setup creates **Password Backup\passwords.csv** and **.passbait-v2.json** beneath the current user's profile. Only the new directory and CSV receive explicit successful-read audit entries. These entries do not grant access. If needed and you consent, setup enables successful File System auditing across the PC while preserving failure auditing. Other existing audit rules may increase Security log traffic. Windows keeps this setting after exit. The earlier version's marker is recognized in place. No genuine password store is read.

The browser server binds only to 127.0.0.1 on a random port. A fresh session key in the URL fragment authorizes read-only data and report requests. The tab stores the key for refresh. Closing the terminal invalidates it. Anyone with that key and access to this PC could see the current report. Keep the link private. This boundary does not protect against a compromised local administrator. There is no remote management endpoint, cloud upload, background installation or automatic system remediation.

The dashboard displays selected event metadata. The optional Sysmon integration discards command lines when parsing events. Sysmon itself can retain sensitive data in its Windows channel. Reports include usernames, device names, program paths and possibly IPs and hashes. Keep exports private. The supplied demo uses fictional data and documentation IP addresses.

## Removal

1. Press Q. Review the active setup record in your profile. Preserve original Windows event logs.
2. Verify the decoy contents before removing the generated CSV, its empty folder, its setup record and any unwanted exports. A version 1 setup uses the original setup JSON record. Keep that record if you intend to keep using the decoy.
3. If **success_was_on** is true, leave that setting alone. If false, consider the original policy and any newer requirements before having the PC owner restore the previous File System Success setting. Preserve failure auditing and other policy. In Local Security Policy, look under Advanced Audit Policy Configuration > System Audit Policies > Object Access > Audit File System.
4. Remove the extracted folder if desired. Microsoft Sysmon is separately managed. See **sysmon/SETUP.txt** before making changes to that service.

## Verification and references

Run the offline Python suite from this folder with `py -m unittest -v`. Developers with Node.js 18 or newer can also run `node tests/dashboard.test.cjs` to exercise the dashboard script with in-memory UI substitutes. Neither test needs administrator access. Use the live self-test and N key on Windows to verify local event delivery and notification visibility.

- [Microsoft File System auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system)
- [Event 4663](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663)
- [Event 5145](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5145)
- [Event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Built-in Sysmon setup](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)
