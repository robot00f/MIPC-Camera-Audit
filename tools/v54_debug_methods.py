import re

b = open(r"mipc.bin", "rb").read()  # extracted `mipc` ELF

i = b.find(b"update_wireless")
print("update_wireless at", hex(i))
print(re.sub(rb"[^\x20-\x7e]", b".", b[i - 1500:i + 1500]).decode("latin1"))

print("\n=== debug method-ish strings")
for m in re.finditer(rb"[ -~]{4,60}", b):
    s = m.group()
    if any(k in s for k in (b"set_dcm", b"clear_dcm", b"debug_", b"_debug", b"debug_m", b"get_dcm")):
        print(s.decode("latin1"))
