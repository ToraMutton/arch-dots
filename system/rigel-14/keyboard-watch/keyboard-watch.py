"""Monitor the rigel-14 internal keyboard, without grabbing it."""
import ctypes
import fcntl
import os
import select
import struct
import time
from collections import deque

KEYS = {28: "ENTER", 44: "Z", 45: "X", 46: "C", 47: "V",
        50: "M", 51: "COMMA", 52: "DOT"}
EVENT = struct.Struct("@llHHi")
EV_KEY, EV_MSC = 1, 4
EVIOCSMASK = 0x40104593  # Linux x86_64, struct input_mask
HOLD_SECONDS = 5


def set_mask(kind, codes):
    # EVIOCSMASK affects only this file descriptor. Suppress raw scan codes too.
    bits = ctypes.c_uint64(sum(1 << code for code in codes))
    mask = struct.pack("@IIQ", kind, ctypes.sizeof(bits), ctypes.addressof(bits))
    fcntl.ioctl(0, EVIOCSMASK, mask)


class Monitor:
    def __init__(self):
        self.down = {}
        self.recent = {key: deque(maxlen=4) for key in KEYS}
        self.last_report = {}

    def report(self, key, reason, now):
        if now - self.last_report.get((key, reason), -60) >= 60:
            print(f"key={KEYS[key]} suspect={reason}")
            self.last_report[key, reason] = now

    def event(self, key, value, stamp, now):
        if key not in KEYS:
            return
        if value == 0:
            self.down.pop(key, None)
        elif value == 1:
            self.down.setdefault(key, now)
            taps = self.recent[key]
            taps.append(stamp)
            if len(taps) == 4 and 0 <= stamp - taps[0] <= 250000:
                self.report(key, "4-presses-in-250ms", now)
        elif value == 2:
            self.down.setdefault(key, now)

    def check(self, now):
        for key, start in self.down.items():
            if start is not None and now - start >= HOLD_SECONDS:
                self.report(key, "held-5s", now)
                self.down[key] = None


def main():
    set_mask(EV_MSC, [])
    set_mask(EV_KEY, KEYS)
    monitor = Monitor()
    print("Keyboard monitor ready")
    while True:
        if select.select([0], [], [], 1)[0]:
            data = os.read(0, EVENT.size * 64)
            if not data:
                return
            for sec, usec, kind, code, value in EVENT.iter_unpack(data):
                if kind == 0 and code == 3:  # SYN_DROPPED
                    return  # Reopen via systemd to discard stale state.
                if kind == EV_KEY:
                    monitor.event(code, value, sec * 1000000 + usec, time.monotonic())
        monitor.check(time.monotonic())


if __name__ == "__main__":
    main()
