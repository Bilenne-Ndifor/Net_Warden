"""Site gate: stops a dangerous site from opening until the user decides.

A WinDivert handle (not sniffing: packets are diverted to us) receives
- DNS answers (inbound UDP from port 53): the moment an app learns a site's address, and
- new outgoing TCP connections (SYN packets): connections to listed IPs or to addresses of listed sites
  that were already in the DNS cache.
Every packet is passed straight back unless the watchlist says "hold" or "drop". Held DNS answers are
re-sent when the user chooses Continue (the app is usually still waiting); held SYNs are simply retried
by TCP. If NetWarden stops, the handle closes and traffic flows normally again.
"""
from __future__ import annotations

import logging
import threading
import time

from .dnsparse import parse_dns_response

log = logging.getLogger("netwarden")

FILTER = ("not loopback and ((inbound and udp.SrcPort == 53) or "
          "(outbound and tcp.Syn and not tcp.Ack))")


class SiteGate(threading.Thread):
    def __init__(self, decide):
        """decide(kind, value, packet) -> 'pass' | 'hold' | 'drop'
        kind = 'dns' (value = (name, ips)) or 'syn' (value = remote ip)."""
        super().__init__(daemon=True, name="site-gate")
        import pydivert
        self.decide = decide
        # higher priority than the sniffer: held / dropped packets never reach it
        self.w = pydivert.WinDivert(FILTER, priority=1000)
        self.w.open()
        self.running = True
        self.error = None
        self.failed = False

    def run(self):
        # Fail-safe: while this handle is open, every DNS answer and new connection waits for us. If this
        # loop ever ends unexpectedly, the handle is closed so traffic flows straight through again.
        errors = 0
        try:
            self._run(errors)
        finally:
            if self.running:
                self.failed = True
                log.error("Site gate stopped unexpectedly (%s); closing it so the internet keeps working.", self.error)
            self.stop()

    def _run(self, errors):
        while self.running:
            try:
                p = self.w.recv()
                errors = 0
            except Exception as e:  # noqa: BLE001
                if not self.running:
                    break
                self.error = str(e)
                errors += 1
                if errors > 50:      # the handle is broken: give up (finally closes it)
                    return
                time.sleep(0.05)
                continue
            verdict = "pass"
            try:
                if p.udp is not None:
                    r = parse_dns_response(bytes(p.payload or b""))
                    if r:
                        verdict = self.decide("dns", r, p)
                elif p.tcp is not None:
                    verdict = self.decide("syn", p.dst_addr, p)
            except Exception:  # never let a bug stop the network
                log.exception("site gate decision failed")
                verdict = "pass"
            if verdict == "pass":
                self.send(p)

    def send(self, p):
        try:
            self.w.send(p)
        except Exception as e:  # noqa: BLE001
            self.error = str(e)

    def stop(self):
        self.running = False
        try:
            self.w.close()
        except Exception:
            pass
