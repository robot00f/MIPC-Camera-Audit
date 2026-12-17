# Firmware Dump — MIPC Camera 192.168.1.100 (fh8626)

Model: f300 | SN: YOUR_DEVICE_SN | FW: v5.3.3.2112111816

Access: root shell (uid=0) via the `ccm_debug_m` password bypass

## Flash map (16 MB)

```
dev:    size   erasesize  name
mtd0: 00010000 00010000 "bootstrap"   @ 0x000000
mtd1: 00010000 00010000 "env"         @ 0x010000
mtd2: 00040000 00010000 "uboot"       @ 0x020000
mtd3: 00f50000 00010000 "user"        @ 0x060000  (jffs2: /mnt/mtd)
mtd4: 00050000 00010000 "board_cfg"   @ 0xFB0000  (jffs2)
mtd5: 01000000 00010000 "total"       @ 0x000000  (full flash)
```

Squashfs images embedded in mtd3 (jffs2): 0x60088 rootfs, 0x3d422c old project, 0xa87188 current project

## Files

| file | bytes | sha256 | description |
|---|---|---|---|
| mtd5_total.bin | 16777216 | d44bf0d5c41fa071da6c23093ca8918b579851bf93107799a0034910801f308d | Full SPI flash dump (16 MB, /dev/mtdblock5) |
| mtd_files/uImage | 2418796 | f3d54321566353a9f8ed145f5e30df77eac46156b2f5c425156707311237d56b | Linux-3.0.8 kernel (uImage, load 0xa0008000, CRC OK) |
| mtd_files/safe_rootfs.bin | 1150976 | 5473107f5d15ab7bb961a02cae3e4c77e632a525b22106fb14a1682de1cbee26 | Rootfs squashfs (loop0, mounted at /) |
| mtd_files/versions/project_00000001/project.squashfs.bin | 4317184 | 9cc4887f27a3e6176c14b3dffb88129a37d15e2c21b9841faf0ee7c5951fcf54 | Project squashfs (loop1, mounted at /project) |
| project_platforms_sys_bin_mipc | 6189304 | 1f14681a7dae9daace193b879727a27f15efa98465c82e96dcf209e340492c6f | Main mipc/mipc_tool binary (identical to the one in the squashfs) |
| mtd_files/dev_id.json | 173 | a1b64cebeddb5faa9d8c3f22819e040cb3fea22e36926bab83c450d856dab84c | dev_id.json |
| mtd_files/versions/project_00000001/dev_data/dev_init.sh | 6700 | dce2388fd02db1ed3fc06b4718b8495421a080414d4a38832adccf3c659ff2ea | Project dev_init.sh |
| mtd_files/versions/project_00000001/dev_data/com.mining.app.patch | 33463 | c5cdbd72911a8a6878c77c94273298486ffd5efae1c7aa59df54b8049ef184c3 | Project binary patch |
| mtd_files/versions/project_00000001/dev_data/system_config | 260 | 47d39afd5dc1e1cb494d23e221bcf8cca81d695d53e0adc3fbdf5e6a857fc028 | system_config |
| live_sys.tar | 4005376 | 499c2e91dcafb245536ed32289f45582d3023d8ef6fcad731852789de486b556 | tar of /etc /tools /project/apps /project/platforms/sys/conf |
| live_data.tar | 1251328 | 46e99418ba384e523e222dd5d44a24247972a90c6e1f097d09ebc663566e2580 | tar of /mnt/mtd/ipc_data, dev_data, server_data, system_data, versions |
| etc_shadow | 304 | 19ef3948c3b75b892773cc66c677d3beeb6f110dbaf1ece93c40275ce1387588 | rootfs shadow |
| etc_passwd | 383 | a68ff5cfc49578df067836fae20cc1c493085ed128270563bf4d6f9ffb9fa0df | rootfs passwd |
