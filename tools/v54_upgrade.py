import hashlib, time, json, sys
from Crypto.Cipher import DES
import mipc

IP = "192.168.1.100"
SN = "YOUR_DEVICE_SN"
# 16-byte md5(password) read from /mnt/mtd/ipc_data/dps/cacs/61646d696e02 (placeholder)
MD5_ADMIN = bytes.fromhex("00000000000000000000000000000000")

def try_login():
    c = mipc.Cam(IP)
    c.dh(tries=3)
    key = hashlib.md5(c.share_key.encode()).digest()[:8]
    enc = DES.new(key, DES.MODE_CBC, iv=b"\x00" * 8).encrypt(MD5_ADMIN).hex()
    for user in (SN, "admin"):
        for seq in (1, 2, 3):
            nid = mipc.make_nid(seq, c.lid, c.share_key, 2)
            r = c.call("cacs_login_req", {"lid": c.lid, "nid": nid, "user": user, "pass": enc,
                                          "session_req": 1, "param": [{"name": "spv", "value": "v1"}]})
            d = r["data"]
            if d.get("result") == "":
                c.sid = d.get("sid"); c.seq = d.get("seq"); c.user = user
                return c
            print("  fail", user, seq, d.get("result"))
    return None

c = None
for i in range(6):
    c = try_login()
    if c:
        break
    time.sleep(1)

print("login ok:", bool(c), flush=True)
if not c:
    sys.exit(1)

def call_auto(typ, data):
    base = c.seq
    for jump in [0, 1, 2, 3, 5, 10, 50, 200, 1000, 3000]:
        for off in range(6):
            seq = base + jump + off
            dd = dict(data)
            dd["sess"] = {"nid": mipc.make_nid(seq, c.sid, c.share_key, 0), "sn": SN}
            try:
                r = c.call(typ, dd)
            except Exception:
                continue
            ret = r.get("data", {}).get("ret", {})
            if ret.get("code") == "":
                c.seq = seq
                return r
            if ret.get("sub") != "InvalidSession":
                return r
    return None

for check in (1, 0):
    r = call_auto("ccm_upgrade_get", {"check": check, "lang": "en"})
    print("== check", check)
    print(json.dumps(r, ensure_ascii=False, indent=1)[:2000] if r else None, flush=True)
    time.sleep(0.5)
