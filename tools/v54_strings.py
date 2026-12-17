import re

b = open(r"mipc.bin", "rb").read()  # extracted `mipc` ELF
print("len", len(b))

pats = [b"version/ipc", b"/version/", b"ipc_project_", b".tar.lzma", b"dcm", b"upgrade", b"firmware", b"9780", b"img_url", b"patch_url", b"valid_ver"]
for p in pats:
    idxs = [m.start() for m in re.finditer(re.escape(p), b)]
    print("\n==", p.decode(), len(idxs))
    for i in idxs[:6]:
        s = b[max(0, i - 120):i + 160]
        s = re.sub(rb"[^\x20-\x7e]", b".", s)
        print("   ", s.decode("latin1"))
