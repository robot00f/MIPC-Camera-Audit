import hashlib, base64, json, re, sys, time, urllib.parse
import requests
from Crypto.Cipher import DES

IP = "192.168.1.100"
BASE = f"http://{IP}"
PRIME = 791658605174853458830696113306796803
G = 5
Y_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"

# ---------- codec helpers (mirror of mipc.v2n.min.js) ----------
def n_conv(a, c=0):
    """JS codec n(a,c): number or '0x..' hex -> binary string (latin-1), zero-padded to len c"""
    if isinstance(a, str) and a.startswith("0x"):
        h = a  # keep the "0x" prefix: JS indexes the full string and stops at index 1
        out = bytearray()
        r = len(h) - 1
        while r > 1:
            l = 0; d = 0
            while d < 8 and r > 1:
                l += int(h[r], 16) << d
                r -= 1; d += 4
            out.insert(0, l & 0xFF)
        s = bytes(out)
    else:
        v = int(a)
        out = bytearray()
        for r in range(24, -1, -8):
            if v >= (1 << r):
                out.append((v >> r) & 0xFF)
        s = bytes(out)
    while len(s) < c:
        s = b"\x00" + s
    return s

def b64_y(data: bytes) -> str:
    std = base64.b64encode(data).decode().rstrip("=")
    # standard alphabet -> Y_ALPHA (both 64 chars), same order except last two: +/ -> .-
    return std.replace("+", ".").replace("/", "-")

def make_nid(seq, sid_or_lid, share_key, d):
    a = n_conv(seq)
    b = n_conv(sid_or_lid) if sid_or_lid else b""
    dd = n_conv(d) if d else b""
    r = b""
    if a: r += bytes([64 + len(a)]) + a
    if b: r += bytes([96 + len(b)]) + b
    if dd: r += bytes([128 + len(dd)]) + dd
    c = r
    if share_key:
        sk = share_key.encode() if isinstance(share_key, str) else share_key
        c += bytes([len(sk) & 0xFF]) + sk
    md5 = hashlib.md5(c).digest()
    return b64_y(bytes([32 + len(md5)]) + md5 + r)

# ---------- obj_2_url (GET encoding) ----------
def enc_val(s):
    out = []
    for ch in s:
        if ch in "\x00\t\n\r\"\\' #%&+-_./:;=?@":
            out.append("%%%02X" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)

def obj_2_url(obj, c="&"):
    l = "-" if c == "-" else "="
    s = "&" if l == "=" else "-"
    f = "_" if c == "-" else "%"
    def r(b, c):
        is_arr = isinstance(b, list)
        q = (c + "__x_countz_" + l + str(len(b))) if is_arr else ""
        items = enumerate(b) if is_arr else b.items()
        for e, n in items:
            if n is None: continue
            e = str(e)
            y = e.startswith("%")
            if y: e = e[1:]
            zero = (e == "0")
            m = c + (("d" if c == "" else "_") + e if not zero else "")
            if isinstance(n, (dict, list)):
                q += (("" if q == "" else s) + ("" if isinstance(n, list) else m + l + "1" + s) + r(n, m))
            else:
                q += ("" if q == "" else s) + m + l + (str(n) if y else enc_val(str(n)))
        return q
    return r(obj, "")

# ---------- RPC ----------
class Cam:
    def __init__(self, ip=IP):
        self.ip = ip
        self.base = f"http://{ip}"
        self.handle = 0
        self.sess = requests.Session()
        self.sid = None; self.lid = None; self.share_key = None; self.seq = 0
        self.user = None

    def raw_call(self, to, typ, data=None, qid=None):
        self.handle += 1
        url = f"{self.base}/{to}/{typ}.js?hfrom_handle={self.handle}"
        if qid is not None:
            url += f"&hqid={qid}"
        if data:
            url += "&" + obj_2_url(data, "&")
        r = self.sess.get(url, timeout=15)
        txt = r.text.strip()
        m = re.search(r"\((.*)\)\s*;?\s*$", txt, re.S)
        if not m:
            raise RuntimeError(f"bad response: {txt[:300]}")
        body = m.group(1)
        # JS object literal -> JSON-ish: quote keys
        body = re.sub(r'([{,])\s*([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1"\2":', body)
        return json.loads(body)

    def call(self, typ, data=None, to="ccm"):
        return self.raw_call(to, typ, data)

    def dh(self, tries=8):
        last = None
        for i in range(tries):
            priv = int.from_bytes(__import__("os").urandom(8), "big") or 123456789
            pub = pow(G, priv, PRIME)
            resp = self.call("cacs_dh_req", {"bnum_prime": str(PRIME), "root_num": "5", "key_a2b": str(pub), "tid": 0})
            d = resp["data"]
            last = d
            if d.get("result") == "":
                self.share_key = str(pow(int(d["key_b2a"]), priv, PRIME))
                self.lid = d["lid"]
                self.tid = d.get("tid", 0)
                return d
            time.sleep(0.8 + i * 0.4)
        raise RuntimeError(f"dh failed: {last}")

    def login(self, user, password):
        if self.share_key is None:
            self.dh()
        md5_pass = hashlib.md5(password.encode()).digest()
        key = hashlib.md5(self.share_key.encode()).digest()[:8]
        cipher = DES.new(key, DES.MODE_CBC, iv=b"\x00" * 8)
        enc = cipher.encrypt(md5_pass).hex()
        nid = make_nid(1, self.lid, self.share_key, 2)
        data = {"lid": self.lid, "nid": nid, "user": user, "pass": enc, "session_req": 1,
                "param": [{"name": "spv", "value": "v1"}]}
        resp = self.call("cacs_login_req", data)
        d = resp["data"]
        if d.get("result") == "":
            self.sid = d.get("sid")
            self.seq = d.get("seq", 0)
            self.addr = d.get("addr")
            self.user = user
        return d

    def sess_nid(self, sn="YOUR_DEVICE_SN"):
        self.seq += 1
        return make_nid(self.seq, self.sid, self.share_key, 0)

    def scall(self, typ, data=None, sn="YOUR_DEVICE_SN", to="ccm"):
        d = dict(data or {})
        d["sess"] = {"nid": self.sess_nid(sn), "sn": sn}
        return self.call(typ, d, to=to)

if __name__ == "__main__":
    cam = Cam()
    print("info:", json.dumps(cam.call("ccm_info_get"), ensure_ascii=False))
    d = cam.dh()
    print("dh:", d)
    print("share_key:", cam.share_key, "lid:", cam.lid)
    user = sys.argv[1] if len(sys.argv) > 1 else "admin"
    pwd = sys.argv[2] if len(sys.argv) > 2 else ""
    r = cam.login(user, pwd)
    print("login:", json.dumps(r, ensure_ascii=False))
