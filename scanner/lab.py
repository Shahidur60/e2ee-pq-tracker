"""App lab: measure the real Android apps, not their documents.

Runs daily in GitHub Actions (.github/workflows/app-lab.yml), in three steps:

  fetch   download each app's official APK and scan it (signing keys, post-quantum
          code, libraries, server names written in the code)
  run     inside an Android emulator: install each app, launch it, and record its
          network traffic for LAUNCH_SECONDS (no account, no phone number)
  finish  read the recordings (scanner/pcap_tls.py): for every TLS/QUIC connection the app
          made, which key-exchange groups the app offered and which one the server
          picked (both are sent unencrypted); then fetch each server's certificate
          chain and flag CA keys on P-256, which Chrome stops trusting on 15 March 2027

What this can and cannot see: it measures the app's own transport (layer L1) and its
shipped code. End-to-end layers (L2-L8) need a registered account and stay out of reach.

Local use:  python scanner/lab.py fetch --apps signal   (run needs adb; finish reads the recordings)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from apk_scan import scan_apk  # noqa: E402
import pcap_tls  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "lab-work"                    # scratch space between steps (not committed)
OUT = ROOT / "data" / "lab"
UA = "e2ee-pq-tracker-lab/0.1 (+https://github.com/Shahidur60/e2ee-pq-tracker; research, one download per app per day)"
LAUNCH_SECONDS = 90
CHROME_P256_DISTRUST = "2027-03-15T00:00:00Z"

# Official sources only: the vendor's own site, its GitHub releases, or F-Droid (marked).
SOURCES = {
    "signal":   {"kind": "vendor site", "pkg": "org.thoughtcrime.securesms", "json": "https://updates.signal.org/android/latest.json", "domains": ["signal.org", "signal.art", "signal.group", "signal.me"]},
    "whatsapp": {"kind": "vendor site", "pkg": "com.whatsapp", "url": "https://www.whatsapp.com/android/current/WhatsApp.apk", "domains": ["whatsapp.net", "whatsapp.com", "fbcdn.net", "facebook.com", "fbsbx.com"]},
    "telegram": {"kind": "vendor site", "pkg": "org.telegram.messenger.web", "url": "https://telegram.org/dl/android/apk", "domains": ["telegram.org", "t.me", "telegram.me", "telesco.pe"]},
    "simplex":  {"kind": "vendor GitHub", "pkg": "chat.simplex.app", "github": "simplex-chat/simplex-chat", "asset": r"^simplex\.apk$", "domains": ["simplex.chat", "simplex.im"]},
    "session":  {"kind": "vendor GitHub", "pkg": "network.loki.messenger", "github": "session-foundation/session-android", "asset": r"universal-play-release\.apk$", "domains": ["getsession.org", "oxen.io", "session.foundation"]},
    "element":  {"kind": "vendor GitHub", "pkg": "io.element.android.x", "github": "element-hq/element-x-android", "asset": r"fdroid-x86_64-release-signed\.apk$", "domains": ["element.io", "matrix.org", "matrix.to"]},
    "wire":     {"kind": "vendor GitHub", "pkg": "com.wire", "github": "wireapp/wire-android", "asset": r"prod-compatrelease\.apk$", "domains": ["wire.com", "wire.link"]},
    "threema":  {"kind": "F-Droid build (Threema Libre)", "pkg": "ch.threema.app.libre", "fdroid": "ch.threema.app.libre", "domains": ["threema.ch", "threema.com"]},
    "briar":    {"kind": "F-Droid build", "pkg": "org.briarproject.briar.android", "fdroid": "org.briarproject.briar.android", "domains": ["briarproject.org"]},
}
# Google Play only. Downloaded from Google Play itself with EFF's apkeep, only when the repository has
# the secrets GOOGLE_PLAY_EMAIL and GOOGLE_PLAY_AAS_TOKEN (a test Google account). The signing key is
# checked against the developer's known key (signer_sha1) or, without one, against the first key seen.
PLAY = {
    "messenger":       {"kind": "Google Play", "pkg": "com.facebook.orca", "signer_sha1": "8a3c4b262d721acd49a4bf97d5213199c86fa2b9",
                        "domains": ["messenger.com", "facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com"]},
    "google-messages": {"kind": "Google Play", "pkg": "com.google.android.apps.messaging", "signer_sha1": "0980a12be993528c19107bc21ad811478c63cefc",  # CN=googlemessaging, O=Google Inc., as delivered by Google Play (2026-12-07)
                        "domains": ["instantmessaging-pa.googleapis.com", "messages.google.com", "jibemessages.com", "jibe.google.com", "rcs.telephony.goog"]},
    "discord":         {"kind": "Google Play", "pkg": "com.discord", "domains": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"]},
    "viber":           {"kind": "Google Play", "pkg": "com.viber.voip", "domains": ["viber.com"]},
}
NO_DIRECT_APK = {
    "messenger": "Google Play only: the lab is not connected to Google Play yet.",
    "google-messages": "Google Play only: the lab is not connected to Google Play yet.",
    "imessage": "Apple platforms only; no Android app.",
    "viber": "Google Play only: the lab is not connected to Google Play yet.",
    "discord": "Google Play only: the lab is not connected to Google Play yet.",
}
APKEEP = "https://github.com/EFForg/apkeep/releases/download/1.1.0/apkeep-x86_64-unknown-linux-gnu"

# TLS named groups (IANA). Post-quantum ones contain ML-KEM / Kyber.
GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00", 0x639A: "SecP256r1Kyber768Draft00",
}
PQ_GROUP = re.compile(r"mlkem|kyber", re.I)
# Android/emulator background traffic, not the app's
SYSTEM_HOST = re.compile(r"(^|\.)(connectivitycheck\.gstatic\.com|android\.clients\.google\.com|time\.android\.com|"
                         r"www\.google\.com|clients\d?\.google\.com|play\.googleapis\.com|android\.googleapis\.com|"
                         r"gstatic\.com|ntp\.org|dl\.google\.com|"
                         # the GitHub runner's own traffic (the capture runs on the runner)
                         r"github\.com|githubusercontent\.com|githubapp\.com|actions\.githubusercontent\.com|"
                         r"blob\.core\.windows\.net|azure\.com|azureedge\.net|windows\.net|microsoft\.com|"
                         r"visualstudio\.com|ubuntu\.com|canonical\.com|launchpad\.net)$")


def log(*a):
    print("[lab]", *a, flush=True)


def get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json,*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def resolve(app: str, s: dict) -> str:
    if "url" in s:
        return s["url"]
    if "json" in s:
        return json.loads(get(s["json"]))["url"]
    if "github" in s:
        rel = json.loads(get(f"https://api.github.com/repos/{s['github']}/releases/latest"))
        for a in rel.get("assets", []):
            if re.search(s["asset"], a["name"]):
                return a["browser_download_url"]
        raise RuntimeError(f"no APK asset matching {s['asset']} in {rel.get('tag_name')}")
    if "fdroid" in s:
        meta = json.loads(get(f"https://f-droid.org/api/v1/packages/{s['fdroid']}"))
        return f"https://f-droid.org/repo/{s['fdroid']}_{meta['suggestedVersionCode']}.apk"
    raise RuntimeError("no source")


def sh(*cmd, timeout=120, check=False, input=None) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, check=check, input=input)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- step 1: fetch
def play_enabled() -> bool:
    return bool(os.environ.get("GOOGLE_PLAY_EMAIL") and os.environ.get("GOOGLE_PLAY_AAS_TOKEN"))


PLAY_PROFILE: dict = {}


def fetch_play(app: str, s: dict) -> tuple[Path, list[Path]]:
    """Download from Google Play with apkeep. Returns (base APK, split APKs)."""
    exe = WORK / "apkeep"
    if not exe.exists():
        exe.write_bytes(get(APKEEP, timeout=120))
        exe.chmod(0o755)
    # Ask Play for an x86_64 build first (the emulator is x86_64; ARM builds need translation, which crashes
    # some apps and is missing on the plain image), then fall back to apkeep's default ARM phone profile.
    for profile in ("google_kiwi_x86_64", "px_9a"):
        out = WORK / f"{app}-play-{profile}"
        out.mkdir(exist_ok=True)
        r = subprocess.run([str(exe), "-a", s["pkg"], "-d", "google-play", "-o", f"split_apk=1,device={profile}",
                            "-e", os.environ["GOOGLE_PLAY_EMAIL"], "-t", os.environ["GOOGLE_PLAY_AAS_TOKEN"], str(out)],
                           capture_output=True, text=True, timeout=900)
        apks = sorted(out.rglob("*.apk"), key=lambda p: -p.stat().st_size)
        if apks:
            PLAY_PROFILE[app] = profile
            break
    if not apks:
        raise RuntimeError("Google Play download failed: " + (r.stderr or r.stdout).strip()[-160:])
    base = next((p for p in apks if p.name == f"{s['pkg']}.apk"), apks[0])
    return base, [p for p in apks if p != base]


def check_signer(app: str, s: dict, res: dict) -> dict:
    sha1s = {c.get("sha1") for certs in (res.get("signing") or {}).values() if isinstance(certs, list) for c in certs}
    sha256s = sorted({c.get("sha256") for certs in (res.get("signing") or {}).values() if isinstance(certs, list) for c in certs})
    if s.get("signer_sha1"):
        return {"ok": s["signer_sha1"] in sha1s, "how": "matches the developer's known signing key" if s["signer_sha1"] in sha1s else "does NOT match the developer's known key"}
    pins_p = OUT / "signers.json"
    pins = json.loads(pins_p.read_text(encoding="utf-8")) if pins_p.exists() else {}
    if app not in pins:
        return {"ok": True, "how": "first key seen for this app (kept and checked on every later run)", "new_pin": sha256s}
    ok = bool(set(pins[app]) & set(sha256s))
    return {"ok": ok, "how": "same signing key as earlier runs" if ok else "signing key CHANGED since earlier runs"}


def cmd_fetch(apps: list[str]):
    WORK.mkdir(exist_ok=True)
    state = {"started": now(), "apps": {}}
    if play_enabled():
        for app, s in PLAY.items():
            rec = {"source": {"kind": "Google Play (apkeep)"}, "pkg": s["pkg"]}
            try:
                log(app, "download from Google Play")
                base, splits = fetch_play(app, s)
                rec["source"]["device_profile"] = PLAY_PROFILE.get(app)
                res = scan_apk(f"play:{s['pkg']}", UA, local=base)
                rec["apk"] = {k: res.get(k) for k in ("ok", "error", "download", "manifest", "signing", "files", "libraries",
                                                      "pq_terms", "classical_terms", "hosts_in_code", "tls_libs", "mlkem_group_name_in_native", "native_lib_names")}
                rec["signer_check"] = check_signer(app, s, res)
                if not rec["signer_check"]["ok"]:
                    rec["apk"]["ok"] = False
                    rec["apk"]["error"] = "Signing key check failed: " + rec["signer_check"]["how"] + ". Not run."
                shutil.copy(base, WORK / f"{app}.apk")
                rec["splits"] = [str(p) for p in splits]
            except Exception as e:  # noqa: BLE001
                rec["apk"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
            log(app, "apk ok" if rec["apk"].get("ok") else f"apk failed: {rec['apk'].get('error')}")
            state["apps"][app] = rec
    for app in apps:
        s = SOURCES[app]
        rec = {"source": {"kind": s["kind"]}, "pkg": s["pkg"]}
        try:
            url = resolve(app, s)
            rec["source"]["url"] = url
            log(app, "download", url[:100])
            res = scan_apk(url, UA, keep=WORK / f"{app}.apk")
            rec["apk"] = {k: res.get(k) for k in ("ok", "error", "download", "manifest", "signing", "files", "libraries",
                                                  "pq_terms", "classical_terms", "hosts_in_code", "tls_libs", "mlkem_group_name_in_native", "native_lib_names")}
            if res.get("download"):
                rec["apk"]["download"].pop("final_url", None)        # signed CDN links expire; keep the stable one
            pkg = (res.get("manifest") or {}).get("package")
            if pkg:
                rec["pkg"] = pkg
        except Exception as e:  # noqa: BLE001
            rec["apk"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
        log(app, "apk ok" if rec["apk"].get("ok") else f"apk failed: {rec['apk'].get('error')}")
        state["apps"][app] = rec
    (WORK / "state.json").write_text(json.dumps(state, indent=1), encoding="utf-8")


# ---------------------------------------------------------------- step 2: run (inside the emulator job)
def adb(*args, timeout=120):
    return sh("adb", *args, timeout=timeout)


# ---- optional onboarding: tap through welcome screens until a phone number, e-mail or password is needed.
# OFF unless LAB_ONBOARD=1, because tapping "Agree" accepts the app's terms and, for apps without phone
# numbers (Session, SimpleX), creates an anonymous throwaway account on the emulator.
ONBOARD = {
    "signal":   {"tap": r"^(continue|not now|skip)$"},
    "whatsapp": {"tap": r"^(agree and continue|continue|not now)$"},
    "telegram": {"tap": r"^(start messaging|continue|not now)$"},
    "simplex":  {"tap": r"^(create your profile|create profile|create|accept conditions|use for new connections|next|done|continue|skip|not now)$", "name": True},
    "session":  {"tap": r"^(create account|continue|slow mode|done|next|skip|not now)$", "name": True},
    "element":  {"tap": r"^(sign in|sign in manually|continue|next)$"},
    "wire":     {"tap": r"^(continue|next|not now|skip)$"},
    "messenger": {"tap": r"^(continue|not now)$"},
    "google-messages": {"tap": r"^(continue|not now|skip|later)$"},
    "discord":  {"tap": r"^(continue|not now)$"},
    "viber":    {"tap": r"^(continue|agree|not now)$"},
}
STOP_FIELD = re.compile(r"phone|number|e-?mail|password|passphrase|pin|code|user ?name|license|serial|country", re.I)
NAME_FIELD = re.compile(r"name|nick|display", re.I)


def ui_nodes() -> list[dict]:
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml", timeout=40)
    xml = adb("shell", "cat", "/sdcard/ui.xml", timeout=40).stdout
    out = []
    for m in re.finditer(r"<node ([^>]*)/?>", xml):
        at = dict(re.findall(r'(\w[\w-]*)="([^"]*)"', m.group(1)))
        b = re.findall(r"\d+", at.get("bounds", ""))
        if len(b) == 4:
            at["xy"] = ((int(b[0]) + int(b[2])) // 2, (int(b[1]) + int(b[3])) // 2)
            out.append(at)
    return out


def onboard(app: str, deadline: float) -> list[str]:
    cfg = ONBOARD.get(app)
    if not cfg or os.environ.get("LAB_ONBOARD") != "1":
        return []
    tap = re.compile(cfg["tap"], re.I)
    log_ = []
    named = False
    while time.time() < deadline - 10 and len(log_) < 14:
        nodes = ui_nodes()
        fields = [n for n in nodes if n.get("class", "").endswith("EditText")]
        label = lambda n: " ".join(n.get(k, "") for k in ("text", "hint", "resource-id", "content-desc"))  # noqa: E731
        if any(STOP_FIELD.search(label(n)) for n in fields):
            log_.append("stopped: the app asks for " + next(STOP_FIELD.search(label(n)).group(0) for n in fields if STOP_FIELD.search(label(n))))
            break
        if cfg.get("name") and not named and fields and any(NAME_FIELD.search(label(n)) or not label(n).strip() for n in fields):
            f = fields[0]
            adb("shell", "input", "tap", str(f["xy"][0]), str(f["xy"][1]))
            adb("shell", "input", "text", "Lab")
            named = True
            log_.append("typed display name 'Lab'")
            time.sleep(1)
            continue
        btn = next((n for n in nodes if tap.match((n.get("text") or n.get("content-desc") or "").strip())), None)
        if not btn:
            time.sleep(4)
            if len(log_) and log_[-1] == "waiting":
                break
            log_.append("waiting")
            continue
        adb("shell", "input", "tap", str(btn["xy"][0]), str(btn["xy"][1]))
        log_.append("tapped " + (btn.get("text") or btn.get("content-desc")))
        time.sleep(4)
    return [x for x in log_ if x != "waiting"]


def pick_splits(splits: list[str], abilist: str) -> list[str]:
    """All language/density/feature splits, and the best CPU split for each module (base and every feature)."""
    abis = [x.replace("-", "_") for x in abilist.split(",") if x]
    cpu: dict = {}
    rest = []
    for p in splits:
        m = re.search(r"^(.*?)config\.(arm64_v8a|armeabi_v7a|x86_64|x86)\.apk$", Path(p).name)
        if m:
            cpu.setdefault(m.group(1), {})[m.group(2)] = p
        else:
            rest.append(p)
    for variants in cpu.values():
        best = next((variants[a] for a in abis if a in variants), None)
        if best:
            rest.append(best)
    return rest


def cmd_run(only=None, skip=()):
    state = json.loads((WORK / "state.json").read_text(encoding="utf-8"))
    pcaps = WORK / "pcap"
    pcaps.mkdir(exist_ok=True)
    abi = adb("shell", "getprop", "ro.product.cpu.abilist").stdout.strip()
    em = {"abis": abi, "sdk": adb("shell", "getprop", "ro.build.version.sdk").stdout.strip(),
          "image": adb("shell", "getprop", "ro.build.fingerprint").stdout.strip()}
    log("emulator", em)
    route = sh("ip", "route", "show", "default").stdout.split()
    iface = route[route.index("dev") + 1] if "dev" in route else "eth0"
    em["capture_interface"] = iface
    if "emulator" in state:                      # a second emulator image in the same run
        state.setdefault("other_emulators", []).append(em)
    else:
        state["emulator"] = em
    for app, rec in state["apps"].items():
        if (only and app not in only) or app in skip:
            continue
        apk = WORK / f"{app}.apk"
        run = rec["run"] = {"started": now(), "emulator_image": em["image"]}
        if not apk.exists() or not rec.get("apk", {}).get("ok"):
            run["error"] = "no APK"
            continue
        if rec.get("splits"):
            r = adb("install-multiple", "-r", "-g", str(apk), *pick_splits(rec["splits"], abi), timeout=600)
        else:
            r = adb("install", "-r", "-g", str(apk), timeout=300)
        run["install"] = (r.stdout + r.stderr).strip()[-300:]
        if "Success" not in r.stdout and "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in run["install"]:
            # The emulator image ships its own build of this app, signed with a different key, which Android
            # will not replace. Measure that preinstalled build instead and record its version.
            ver = re.search(r"versionName=(\S+)", adb("shell", "dumpsys", "package", rec["pkg"]).stdout)
            run["preinstalled"] = ver.group(1) if ver else "unknown version"
            log(app, "using the emulator's preinstalled build", run["preinstalled"])
        elif "Success" not in r.stdout:
            run["error"] = "install failed"
            log(app, "install failed", run["install"])
            continue
        # record this app only: the emulator's traffic leaves through the runner's main network interface
        pcap = pcaps / f"{app}.pcap"
        cap = subprocess.Popen(["sudo", "tcpdump", "-i", iface, "-s", "0", "-U", "-w", str(pcap), "tcp or udp"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(2)
        t0 = time.time()
        run["t0"] = t0
        launch = adb("shell", "monkey", "-p", rec["pkg"], "-c", "android.intent.category.LAUNCHER", "1")
        run["launched"] = "Events injected: 1" in launch.stdout
        run["onboarding"] = onboard(app, t0 + LAUNCH_SECONDS)
        time.sleep(max(0, t0 + LAUNCH_SECONDS - time.time()))
        top = adb("shell", "dumpsys", "activity", "activities").stdout
        m = re.search(r"mResumedActivity: .*? ([\w.]+/[\w.$]+)", top) or re.search(r"topResumedActivity=.*? ([\w.]+/[\w.$]+)", top)
        run["foreground"] = m.group(1) if m else ""
        run["crashed"] = bool(re.search(rf"\b{re.escape(rec['pkg'])}\b", adb("logcat", "-d", "-b", "crash").stdout))
        run["t1"] = time.time()
        run["seconds"] = round(run["t1"] - t0)
        subprocess.run(["sudo", "pkill", "-INT", "-x", "tcpdump"], timeout=20)
        try:
            cap.wait(timeout=15)
        except subprocess.TimeoutExpired:
            cap.kill()
        subprocess.run(["sudo", "chmod", "a+r", str(pcap)], timeout=20)
        run["pcap_bytes"] = pcap.stat().st_size if pcap.exists() else 0
        shot = WORK / f"{app}.png"
        with shot.open("wb") as f:
            subprocess.run(["adb", "exec-out", "screencap", "-p"], stdout=f, timeout=30)
        if "preinstalled" not in run:
            adb("uninstall", rec["pkg"], timeout=120)
        adb("logcat", "-c")
        log(app, "ran", run)
    (WORK / "state.json").write_text(json.dumps(state, indent=1), encoding="utf-8")


# ---------------------------------------------------------------- step 3: finish
def _gname(g) -> str:
    if g is None:
        return ""
    if 0x0A0A <= g <= 0xFAFA and (g & 0x0F0F) == 0x0A0A:
        return ""                                  # GREASE values, ignore
    return GROUPS.get(g, f"0x{g:04x}")


PRIVATE_IP = re.compile(r"^(10\.|127\.|169\.254\.|168\.63\.129\.16$|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|fe80:|::1$)")


def category(app: str, host: str) -> str:
    """vendor: the app's own servers; system: Android/emulator/runner background; third: anything else."""
    doms = (SOURCES.get(app) or PLAY.get(app) or {}).get("domains", [])
    if host and any(host == d or host.endswith("." + d) for d in doms):
        return "vendor"
    if host and SYSTEM_HOST.search(host):
        return "system"
    return "third"


def analyse(pcap: Path, app: str) -> dict:
    r = pcap_tls.analyse(pcap)
    names = r["dns"]
    tls, seen = [], set()
    for c in r["connections"]:
        offered = [n for n in map(_gname, c["groups"]) if n]
        shares = [n for n in map(_gname, c["key_shares"]) if n]
        sel = _gname(c["selected"])
        host = c["sni"] or names.get(c["ip"], "")
        cat = category(app, host)
        if PRIVATE_IP.match(c["ip"]):
            cat = "system"
        sig = (c["proto"], host, tuple(offered), tuple(shares), sel)
        if sig in seen:
            continue
        seen.add(sig)
        fp = c.get("fp") or {}
        eo = fp.get("ext_order") or []
        pq_any = any(PQ_GROUP.search(g) for g in offered + shares)
        if fp.get("grease"):
            stack = "chromium"                     # WebView/Cronet: GREASE and a shuffled extension order
        elif eo[:12] == [0, 23, 65281, 10, 11, 35, 16, 5, 13, 51, 45, 43]:
            stack = "conscrypt-bundled" if pq_any else "conscrypt-platform"   # Android's built-in TLS, or a newer copy shipped by the app
        elif "h2-fb" in (fp.get("alpn") or []) or "h3-alias-02" in (fp.get("alpn") or []) or eo[:6] == [0, 43, 10, 51, 13, 16]:
            stack = "fizz"                         # Meta's own TLS/QUIC library
        elif eo == [0, 10, 16, 13, 51, 45, 43]:
            stack = "boringssl-app"                # for example libsignal-net
        else:
            stack = "other" if eo else ""
        tls.append({"stack": stack,"proto": c["proto"], "sni": host, "ip": c["ip"], "port": c["port"], "offered": offered, "key_shares": shares,
                    "selected": sel, "tls_version": {0x304: "1.3", 0x303: "1.2"}.get(c["tls_version"], ""),
                    "stack_fp": fp.get("hash", ""), "alpn": fp.get("alpn", []), "grease": fp.get("grease", False),
                    "n_ciphers": len(fp.get("ciphers", [])), "ext_order": fp.get("ext_order", []),
                    "pq_offered": any(PQ_GROUP.search(g) for g in offered + shares), "pq_selected": bool(PQ_GROUP.search(sel)),
                    "category": cat, "system": cat == "system"})
    other: dict = {}
    for o in r["other_tcp"]:
        if PRIVATE_IP.match(o["ip"]) or not o["sent_data"]:
            continue
        host = o["host"] or o["ip"]
        cat = category(app, o["host"])
        if cat == "system" or (o["port"] == "80" and cat != "vendor"):
            continue                               # background, or plain-HTTP connectivity checks
        k = (host, o["port"])
        other[k] = other.get(k, 0) + 1
    order = {"vendor": 0, "third": 1, "system": 2}
    return {"tls": sorted(tls, key=lambda c: (order[c["category"]], c["sni"])),
            "other_tcp": [{"host": h, "port": p, "connections": n} for (h, p), n in sorted(other.items())],
            "dns_names": sorted(set(names.values()))[:60]}


# ---- certificate chains (Chrome P-256 CA distrust)
def _cert_key(pem: str) -> dict:
    t = sh("openssl", "x509", "-noout", "-subject", "-issuer", "-text", input=pem, timeout=20).stdout
    subj = re.search(r"^subject=(.*)$", t, re.M)
    iss = re.search(r"^issuer=(.*)$", t, re.M)
    bits = re.search(r"Public-Key: \((\d+) bit\)", t)
    curve = re.search(r"NIST CURVE: (\S+)", t) or re.search(r"ASN1 OID: (\S+)", t)
    algo = re.search(r"Public Key Algorithm: (\S+)", t)
    a = (algo.group(1) if algo else "")
    kind = "EC " + (curve.group(1) if curve else "") if "ec" in a.lower() else ("RSA" if "rsa" in a.lower() else a)
    return {"subject": subj.group(1).strip() if subj else "", "issuer": iss.group(1).strip() if iss else "",
            "key": kind.replace("prime256v1", "P-256").replace("secp384r1", "P-384"), "bits": int(bits.group(1)) if bits else None}


_ROOTS: dict | None = None


def roots() -> dict:
    """Subject -> key, from the system trust store (Mozilla-based; close to Chrome's root store)."""
    global _ROOTS
    if _ROOTS is None:
        _ROOTS = {}
        bundle = Path("/etc/ssl/certs/ca-certificates.crt")
        if bundle.exists():
            for pem in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", bundle.read_text(), re.S):
                k = _cert_key(pem)
                _ROOTS[k["subject"]] = k
    return _ROOTS


def chain(host: str, port: str = "443") -> dict:
    try:
        r = sh("openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts",
               input="", timeout=25)
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", r.stdout, re.S)
    if not pems:
        return {"error": "no certificate"}
    certs = [_cert_key(p) for p in pems]
    leaf, cas = certs[0], certs[1:]
    root = roots().get(cas[-1]["issuer"] if cas else leaf["issuer"])
    ca_keys = [c["key"] for c in cas] + ([root["key"]] if root else [])
    return {"leaf_key": leaf["key"], "leaf_issuer": leaf["issuer"],
            "chain": [{"subject": c["subject"], "key": c["key"]} for c in cas] + ([{"subject": root["subject"], "key": root["key"], "root": True}] if root else []),
            "p256_ca": any(k.endswith("P-256") for k in ca_keys),
            "root_found": bool(root)}


def cmd_finish():
    state = json.loads((WORK / "state.json").read_text(encoding="utf-8"))
    hosts_to_check: set = set()
    for app, rec in state["apps"].items():
        pcap = WORK / "pcap" / f"{app}.pcap"
        if pcap.exists() and pcap.stat().st_size > 0:
            rec["traffic"] = analyse(pcap, app)
            rec["traffic"]["pcap_bytes"] = pcap.stat().st_size
            for c in rec["traffic"]["tls"]:
                if c["sni"] and c["category"] == "vendor":
                    hosts_to_check.add((c["sni"], c["port"] or "443"))
        rec["summary"] = summarise(rec)
    for app, extra in NO_DIRECT_APK.items():
        if app not in state["apps"]:
            state["apps"][app] = {"source": {"kind": "none"}, "not_measured": extra}
    pins_p = OUT / "signers.json"
    pins = json.loads(pins_p.read_text(encoding="utf-8")) if pins_p.exists() else {}
    for app, rec in state["apps"].items():
        np_ = (rec.get("signer_check") or {}).get("new_pin")
        if np_ and app not in pins:
            pins[app] = np_
    if pins:
        OUT.mkdir(parents=True, exist_ok=True)
        pins_p.write_text(json.dumps(pins, indent=1), encoding="utf-8")
    chains = {}
    for host, port in sorted(hosts_to_check):
        chains[f"{host}:{port}"] = chain(host, port)
        log("chain", host, chains[f"{host}:{port}"].get("p256_ca"))
    for rec in state["apps"].values():
        s = rec.get("summary")
        if s:
            hs = [f"{c['sni']}:{c['port'] or '443'}" for c in rec.get("traffic", {}).get("tls", []) if c["category"] == "vendor" and c["sni"]]
            s["p256_ca_hosts"] = sorted({h.split(":")[0] for h in hs if chains.get(h, {}).get("p256_ca")})
    OUT.mkdir(parents=True, exist_ok=True)
    tag = os.environ.get("LAB_TAG", "").strip()
    if tag:   # a probe run (for example another Android version): kept apart from the daily series
        probe = {"generated": now(), "started": state.get("started"), "emulator": state.get("emulator", {}),
                 "tag": tag, "launch_seconds": LAUNCH_SECONDS, "apps": state["apps"], "chains": chains}
        p = OUT / f"probe-{re.sub(r'[^A-Za-z0-9_.-]', '_', tag)}.json"
        p.write_text(json.dumps(probe, indent=1, ensure_ascii=False), encoding="utf-8")
        log("probe run; wrote", p, "and left latest.json alone")
        return
    prev_p = OUT / "latest.json"
    prev = json.loads(prev_p.read_text(encoding="utf-8")) if prev_p.exists() else {}
    apps_out = dict(state["apps"])
    for a, r in (prev.get("apps") or {}).items():   # a partial run keeps the other apps' last results
        if a not in apps_out or ("not_measured" in apps_out[a] and "not_measured" not in r):
            apps_out[a] = {**r, "carried_from": r.get("carried_from") or prev.get("generated")}
    keep = {f"{c['sni']}:{c['port'] or '443'}" for r in apps_out.values() for c in (r.get("traffic") or {}).get("tls", []) if c.get("sni")}
    chains = {**{h: v for h, v in (prev.get("chains") or {}).items() if h in keep}, **chains}
    out = {"generated": now(), "started": state.get("started"), "emulator": state.get("emulator", {}),
           "launch_seconds": LAUNCH_SECONDS, "chrome_p256_distrust": CHROME_P256_DISTRUST,
           "apps": apps_out, "chains": chains}
    (OUT / "latest.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    # daily history for trends
    hist_p = OUT / "history.json"
    hist = json.loads(hist_p.read_text(encoding="utf-8")) if hist_p.exists() else []
    day = out["generated"][:10]
    today = next((h for h in hist if h.get("date") == day), {"date": day, "apps": {}})
    hist = [h for h in hist if h.get("date") != day]
    today["apps"].update({a: r["summary"] for a, r in state["apps"].items() if r.get("summary")})
    hist.append(today)
    hist_p.write_text(json.dumps(hist[-400:], indent=1), encoding="utf-8")
    log("wrote", OUT / "latest.json")


def summarise(rec: dict) -> dict:
    apk = rec.get("apk") or {}
    sig = apk.get("signing") or {}
    keys = {}
    for scheme, certs in sig.items():
        if isinstance(certs, list):
            for c in certs:
                k = f"{c.get('public_key', '').replace('rsaEncryption', 'RSA').replace('id-ecPublicKey', 'EC').replace('dsaEncryption', 'DSA')} {c.get('key_bits', '')}".strip()
                keys.setdefault(c.get("sha256"), {"key": k, "schemes": []})["schemes"].append(scheme)
    allc = (rec.get("traffic") or {}).get("tls", [])
    tls = [c for c in allc if c["category"] == "vendor"]          # the app's own servers only
    run = rec.get("run") or {}
    return {
        "version": (f"{run['preinstalled']} (emulator's preinstalled build)" if run.get("preinstalled")
                    else (apk.get("manifest") or {}).get("versionName")),
        "apk_ok": bool(apk.get("ok")),
        "ran": bool(run.get("launched")) and not run.get("error"),
        "run_error": run.get("error", ""),
        "app_tls": len(tls),
        "app_tls_pq_offered": sum(c["pq_offered"] for c in tls),
        "app_tls_pq_selected": sum(c["pq_selected"] for c in tls),
        "other_tcp": len((rec.get("traffic") or {}).get("other_tcp", [])),
        "third_party_tls": sum(1 for c in allc if c["category"] == "third"),
        "signing_keys": list(keys.values()),
        "pq_code": sorted((apk.get("pq_terms") or {}).keys()),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["fetch", "run", "finish"])
    ap.add_argument("--apps", default="all")
    ap.add_argument("--skip", default="", help="run step: apps to leave for another emulator image")
    a = ap.parse_args()
    if a.step == "fetch":
        apps = list(SOURCES) if a.apps in ("", "all") else [x.strip() for x in a.apps.split(",") if x.strip() in SOURCES]
        cmd_fetch(apps)
    elif a.step == "run":
        if not shutil.which("adb"):
            sys.exit("adb not found: run this step inside the emulator job")
        only = None if a.apps in ("", "all") else {x.strip() for x in a.apps.split(",")}
        cmd_run(only, {x.strip() for x in a.skip.split(",") if x.strip()})
    else:
        cmd_finish()


if __name__ == "__main__":
    main()
