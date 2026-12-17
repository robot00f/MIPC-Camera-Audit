import socket, time, sys, re, os

IP = "192.168.1.100"
OUT = r"out"
os.makedirs(OUT, exist_ok=True)

def grab(path, timeout=120):
    s = socket.create_connection((IP, 9555), timeout=6)
    s.settimeout(2.0)
    time.sleep(0.5)
    try: s.recv(8192)
    except Exception: pass
    cmd = f"hexdump -v -e '1/1 \"%02x\"' {path}; echo __END__\n"
    s.sendall(cmd.encode())
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        try:
            d = s.recv(65536)
            if not d: break
            buf += d
            if buf.count(b"__END__") >= 2: break
        except socket.timeout:
            if buf.count(b"__END__") >= 2: break
    s.close()
    txt = buf.decode("latin1", "replace")
    i = txt.find("echo __END__")
    if i >= 0:
        body = txt[i + len("echo __END__"):]
        j = body.find("__END__")
        if j >= 0:
            body = body[:j]
    else:
        body = txt
    hexs = re.sub(r"[^0-9a-fA-F]", "", body)
    if len(hexs) % 2:
        hexs = hexs[:-1]
    return bytes.fromhex(hexs)

if __name__ == "__main__":
    path = sys.argv[1]
    out = os.path.join(OUT, sys.argv[2])
    t = time.time()
    d = grab(path, timeout=int(sys.argv[3]) if len(sys.argv) > 3 else 120)
    print("got", len(d), "bytes in", round(time.time() - t, 1), "s", flush=True)
    if len(d) > 0:
        open(out, "wb").write(d)
        print("saved", out, flush=True)
