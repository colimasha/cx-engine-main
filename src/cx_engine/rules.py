"""Heuristics tuned for precision.

Design rules that keep false positives down:
  * Heuristics never produce "malicious"; at most "suspicious" once the score passes a threshold.
  * Single capabilities score zero or near zero. Only combinations typical of malware score.
  * Store-like behaviour (REQUEST_INSTALL_PACKAGES, QUERY_ALL_PACKAGES, INTERNET) is not penalised alone.
  * SMS clients, accessibility tools and root utilities are recognised and discounted.
"""
from __future__ import annotations

from .apk import ApkFacts
from .models import Finding

SPY = {"READ_SMS", "READ_CALL_LOG", "READ_CONTACTS", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "CAMERA",
       "READ_PHONE_STATE", "READ_CALENDAR", "PROCESS_OUTGOING_CALLS", "ACCESS_BACKGROUND_LOCATION"}


def _f(id_: str, title: str, weight: int, sev: str, detail: str = "") -> Finding:
    return Finding(id_, title, "heuristic", sev, weight, "cx-engine:rules", detail)


def evaluate(f: ApkFacts) -> list[Finding]:
    if not f.is_apk:
        return [_f("CX-H000", "Not an Android package", 0, "info")]
    out: list[Finding] = []
    perms = {p.removeprefix("android.permission.") for p in f.permissions}
    bound = {p.removeprefix("android.permission.") for p in f.bound}
    sms_read = bool({"READ_SMS", "RECEIVE_SMS"} & perms)
    sms_client = bool({"SEND_RESPOND_VIA_MESSAGE", "BROADCAST_WAP_PUSH"} & perms)
    payload = bool(f.embedded)
    install = "REQUEST_INSTALL_PACKAGES" in perms

    if not f.manifest_ok:
        out.append(_f("CX-H008", "Manifest could not be parsed", 15, "low"))
    if {"READ_SMS", "SEND_SMS", "INTERNET"} <= perms and not sms_client:
        out.append(_f("CX-H001", "Reads and sends SMS without being an SMS client", 30, "medium"))
    if "BIND_ACCESSIBILITY_SERVICE" in bound and "SYSTEM_ALERT_WINDOW" in perms and (sms_read or payload):
        out.append(_f("CX-H002", "Accessibility service with overlay and SMS access or hidden payload", 45, "high"))
    if "BIND_DEVICE_ADMIN" in bound and (sms_read or payload):
        out.append(_f("CX-H003", "Device admin combined with SMS access or hidden payload", 30, "medium"))
    if payload and install:
        out.append(_f("CX-H004", "Hidden dex/apk payload plus install permission (dropper pattern)", 35, "high",
                      ", ".join(f.embedded[:3])))
    elif payload:
        out.append(_f("CX-H004", "Bundles a dex/apk payload", 10, "low", ", ".join(f.embedded[:3])))
    if "dex_loader" in f.dex_hits and any(e.lower().endswith(".dex") for e in f.embedded):
        out.append(_f("CX-H005", "Loads a bundled dex at runtime", 15, "medium"))
    if {"root_su", "dex_loader"} <= set(f.dex_hits):
        out.append(_f("CX-H006", "Root probing plus dynamic code loading", 10, "low"))
    if "INTERNET" in perms and len(perms & SPY) >= 7:
        out.append(_f("CX-H007", f"Requests {len(perms & SPY)} surveillance-grade permissions", 15, "low"))
    return out
