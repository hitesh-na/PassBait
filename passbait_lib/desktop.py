"""Windows notification area alerts. The main polling thread owns the hidden window."""
from __future__ import annotations
import ctypes as ct
from .core import BOOL, DWORD, HANDLE, WSTR, bind, check, dll, ptr, ref


class IconData(ct.Structure):
    _fields_ = [
        ("cbSize", DWORD), ("hWnd", HANDLE), ("uID", DWORD), ("uFlags", DWORD),
        ("uCallbackMessage", DWORD), ("hIcon", HANDLE), ("szTip", ct.c_wchar * 128),
        ("dwState", DWORD), ("dwStateMask", DWORD), ("szInfo", ct.c_wchar * 256),
        ("uTimeout", DWORD), ("szInfoTitle", ct.c_wchar * 64), ("dwInfoFlags", DWORD),
        ("guidItem", DWORD * 4), ("hBalloonIcon", HANDLE),
    ]


def clip(text, size):
    return text.encode("utf-16-le")[:2 * (size - 1)].decode("utf-16-le", errors="ignore")


class Desktop:
    def __init__(self, enabled):
        self.hwnd = None
        self.ready = False
        self.status = "Off"
        if not enabled:
            return
        self.status = "Unavailable"
        try:
            self._start()
        except (AttributeError, OSError, ValueError) as exc:
            self.close()
            print(f"Desktop notifications unavailable ({exc}). The live dashboard still works.")

    def _start(self):
        user = dll("user32.dll")
        instance = bind(dll("kernel32.dll"), "GetModuleHandleW", HANDLE, WSTR)(None)
        make = bind(user, "CreateWindowExW", HANDLE, DWORD, WSTR, WSTR, DWORD, ct.c_int,
                    ct.c_int, ct.c_int, ct.c_int, HANDLE, HANDLE, HANDLE, HANDLE)
        self.destroy = bind(user, "DestroyWindow", BOOL, HANDLE)
        self.shell = bind(dll("shell32.dll"), "Shell_NotifyIconW", BOOL, DWORD, ptr(IconData))
        icon = check(bind(user, "LoadIconW", HANDLE, HANDLE, HANDLE)(None, 32516))
        self.peek = bind(user, "PeekMessageW", BOOL, HANDLE, HANDLE, DWORD, DWORD, DWORD)
        self.dispatch = bind(user, "DispatchMessageW", ct.c_ssize_t, HANDLE)
        self.hwnd = check(make(0, "STATIC", "PassBait", 0, 0, 0, 0, 0, None, None, instance, None))
        self.data = IconData(cbSize=ct.sizeof(IconData), hWnd=self.hwnd, uID=1,
                             hIcon=icon, szTip="PassBait | Decoy monitoring", uFlags=0x06)
        check(self.shell(0, ref(self.data)))  # NIM_ADD
        self.ready = True
        self.status = "On"

    def pump(self):
        if self.ready:
            msg = (ct.c_size_t * 12)()  # Space for MSG on both 32- and 64-bit Windows.
            while self.peek(msg, self.hwnd, 0, 0, 1):
                self.dispatch(msg)

    def notify(self, title, message, high=False):
        if not self.ready:
            return False
        self.data.uFlags = 0x10  # NIF_INFO
        self.data.szInfoTitle = clip(title, 64)
        self.data.szInfo = clip(message, 256)
        self.data.dwInfoFlags = (2 if high else 1) | 0x80  # respect quiet time
        success = self.shell(1, ref(self.data))  # NIM_MODIFY
        if not success:
            # Explorer may have restarted. Add the icon back once, with this alert.
            self.data.uFlags = 0x16
            success = self.shell(0, ref(self.data))
        self.status = "On" if success else "Delivery failed"
        if not success:
            print("Windows declined the notification. Review the dashboard.")
        return bool(success)

    def close(self):
        if self.hwnd:
            if self.ready:
                self.shell(2, ref(self.data))  # NIM_DELETE
            self.destroy(self.hwnd)
        self.hwnd = None
        self.ready = False
