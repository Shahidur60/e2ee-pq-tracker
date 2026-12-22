"""Runs both flavours of the probe app in the emulator and records the key-exchange groups each
flavour offered to each host. Output: experiments/tls-substitution/result.json"""
import json, pathlib, subprocess, sys, time
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scanner"))
import pcap_tls
HERE = pathlib.Path(__file__).resolve().parent
GROUPS = {0x11ec: "X25519MLKEM768", 0x6399: "X25519Kyber768Draft00", 0x001d: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x11eb: "SecP256r1MLKEM768"}
def gname(g): return "" if (0x0A0A <= g <= 0xFAFA and (g & 0x0F0F) == 0x0A0A) else GROUPS.get(g, f"0x{g:04x}")
def adb(*a, timeout=300): return subprocess.run(["adb", *a], capture_output=True, text=True, timeout=timeout)
out = {"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "flavours": {}}
iface = subprocess.run("ip -o -4 route show to default | awk '{print $5}'", shell=True, capture_output=True, text=True).stdout.strip() or "eth0"
for flav in ("platform", "bundled"):
    apk = next(HERE.glob(f"app/build/outputs/apk/{flav}/debug/*.apk"))
    pkg = f"org.pqtracker.tlsprobe.{flav}"
    print("install", apk.name, adb("install", "-r", "-g", str(apk)).stdout.strip()[-60:])
    pcap = HERE / f"{flav}.pcap"
    cap = subprocess.Popen(["sudo", "tcpdump", "-i", iface, "-s", "0", "-U", "-w", str(pcap), "tcp or udp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    adb("logcat", "-c")
    adb("shell", "am", "start", "-n", f"{pkg}/org.pqtracker.tlsprobe.MainActivity")
    for _ in range(60):
        time.sleep(2)
        if "tlsprobe: done" in adb("logcat", "-d", "-s", "tlsprobe").stdout: break
    logs = adb("logcat", "-d", "-s", "tlsprobe").stdout
    time.sleep(2); subprocess.run(["sudo", "pkill", "-INT", "-x", "tcpdump"]); cap.wait(timeout=30)
    adb("uninstall", pkg)
    r = pcap_tls.analyse(pcap)
    conns = {}
    for c in r["connections"]:
        host = c["sni"] or r["dns"].get(c["ip"], "")
        if host:
            conns[host] = {"offered": [gname(g) for g in c["groups"] if gname(g)], "selected": gname(c["selected"]) if c["selected"] is not None else None,
                           "fp": (c.get("fp") or {}).get("hash"), "ext_order": (c.get("fp") or {}).get("ext_order")}
    out["flavours"][flav] = {"provider_log": [l.split("tlsprobe: ")[-1] for l in logs.splitlines() if "provider:" in l][:1], "connections": conns}
    print(flav, json.dumps({h: v["offered"] for h, v in conns.items()}, indent=0))
(HERE / "result.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
