# Case Study: Destroyed UART Pads → Network-Only Root

This document explains the physical constraint that started the whole investigation:
the target camera (`f300`, SoC `fh8626`) has its **UART pads torn off**, so there is no
serial console and no way to read the flash through hardware.

## 1. What broke and what it means

The board's UART pads are three or four copper surfaces (GND, TX, RX and sometimes
VCC 3.3 V) where a connector is soldered to talk to the bootloader.

If they are destroyed:

- **No serial console**: you cannot watch the boot, interrupt U-Boot or enter the
  recovery shell.
- **No UART dump**: you cannot dump the flash with `md`/`dump` from the bootloader.
- **No way to force a recovery mode** without opening the case and soldering to
  another point.

## 2. Alternatives that were evaluated

| Alternative | Feasibility | Risk |
|---|---|---|
| Solder to the UART pads | ❌ pads destroyed | — |
| Look for alternative test points (TX/RX on resistors or chips) | ⚠️ possible with a schematic/continuity | high (shorts) |
| Chip-off: desolder the SPI/NAND flash and read it with a programmer | ⚠️ possible | very high (can brick the camera) |
| **Exploit the HTTP service over the network** | ✅ worked | low (software only) |

The camera is sealed and the flash is board-mounted; chip-off was discarded because of
the risk of leaving the camera unusable.

## 3. Chosen path: network-only

Without UART, the only reasonable vector was the network. The camera exposes the MIPC
framework HTTP service on port 80, and that service has **CVE-2024-39091**:

```http
GET /ccm/ccm_debug_m.js?hfrom_handle=1&password=x&method=update_wireless
    &args__x_countz_=1&args=%3B<command>%3B%23
```

`update_wireless` does not validate the password and runs
`system("echo <args> >> /mnt/mtd/wireless_cfg")`, so a `;` allows injecting commands
as root.

With that it was possible, **without touching the hardware**, to:

1. Open `telnetd` on port 9527 and get a root shell.
2. Read `/etc/shadow`, the account database and the configuration.
3. Dump the full flash (16 MB), kernel, rootfs and the `mipc` binary.
4. Establish persistence (fixed root password and telnet flag).

Full technical detail in [`RE_MIPC.md`](RE_MIPC.md); the `v5.4.1` family case
(SoC `fh885x`) is in [`V54_NOTES.md`](V54_NOTES.md).

## 4. Lessons

- A broken UART **does not make** the research impossible: if the device is on the
  network, the attack surface is still huge.
- The flaw is exploitable **without authentication** and as root; no user interaction
  is required.
- For owners: isolate the camera in a VLAN/guest network and do not expose port 80 to
  the internet.

## 5. Notice

Everything was performed on owned or laboratory devices, with authorization. Do not
apply it to third-party equipment.
