import hashlib
from Crypto.Cipher import DES
import mipc

IP = "192.168.1.100"
SN = "YOUR_DEVICE_SN"
# 16-byte md5(password) read from /mnt/mtd/ipc_data/dps/cacs/61646d696e02 (placeholder)
MD5_ADMIN = bytes.fromhex("00000000000000000000000000000000")

c = mipc.Cam(IP)
c.dh(tries=3)

key = hashlib.md5(c.share_key.encode()).digest()[:8]
enc = DES.new(key, DES.MODE_CBC, iv=b"\x00" * 8).encrypt(MD5_ADMIN).hex()

for user in (SN, "admin"):
    nid = mipc.make_nid(1, c.lid, c.share_key, 2)
    data = {"lid": c.lid, "nid": nid, "user": user, "pass": enc, "session_req": 1,
            "param": [{"name": "spv", "value": "v1"}]}
    r = c.call("cacs_login_req", data)
    print(user, "->", r)
