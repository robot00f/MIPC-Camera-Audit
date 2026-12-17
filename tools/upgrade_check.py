import time, json, re, requests
from mipc import Cam, make_nid, obj_2_url

def login(ip, sn, pw="admin"):
    for i in range(10):
        try:
            c = Cam(ip); c.dh(tries=2)
            r = c.login(sn, pw)
            if r.get("result") == "":
                return c
        except Exception:
            pass
        time.sleep(0.8)
    return None

def call_auto(c, typ, data, sn):
    base = c.seq + 1
    for jump in [0, 1, 2, 5, 10, 50, 200, 1000]:
        for off in range(8):
            seq = base + jump + off
            d = dict(data)
            d["sess"] = {"nid": make_nid(seq, c.sid, c.share_key, 0), "sn": sn}
            try:
                r = c.call(typ, d)
            except Exception:
                continue
            ret = r.get("data", {}).get("ret", {})
            if ret.get("code") == "":
                c.seq = seq
                return r
            if ret.get("sub") not in ("InvalidSession",):
                return r
    return None

for ip, sn in [("192.168.1.102", "YOUR_DEVICE_SN_A"), ("192.168.1.103", "YOUR_DEVICE_SN_B")]:
    c = login(ip, sn)
    print("==", ip, "login", bool(c), flush=True)
    if not c:
        continue
    for check in (1, 0):
        r = call_auto(c, "ccm_upgrade_get", {"check": check, "lang": "en"}, sn)
        print("  check=%s:" % check, json.dumps(r, ensure_ascii=False)[:900] if r else "None", flush=True)
        time.sleep(1)
