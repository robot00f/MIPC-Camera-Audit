# MIPC Cloud — Protocol and Security Notes

Research on the MIPC cloud endpoints used by the mobile app (`com.mining.app.mipca`).
All tests were benign and used a disposable test account. No credentials, personal
identifiers, firmware links or scanner data are included here.

## Cloud architecture

| Component | Prefix | Role |
|---|---|---|
| Gateway | `cmipcgw` | Bootstraps the client: returns the assigned `signal` server, relay/`https`, `debug`, `license`, `ntp` and feature parameters |
| Signal / account service | `cacs` | `cacs_dh_req`, `cacs_reg_req`, `cacs_login_req`, `cacs_profile_get_req`, `cacs_query_req` |
| Device / session service | `ccm` / `ccms` | Session-authenticated calls such as `ccms_vbox_query_req`, `cms_cloud_replay`, `ccm_upgrade_get` |
| Cloud storage | `vbox` | Subscription/device binding (`cloud_bind_dev`, `cloud_set`, `dev_add`) and recorded-playback lookups |

Endpoints are plain HTTP `.js` resources encoded with the same `obj_2_url` scheme as the
local camera protocol (see `tools/mipc.py`), e.g. `/<prefix>/<msg_type>.js?hfrom_handle=1&...`.

## Unauthenticated `cmipcgw_get_req`

`cmipcgw_get_req` is reachable without any account or device credential. Given a
`dclient_mode` (`user` or `device`) and a `dclient_id` (username or serial), it returns:

- the `signal` URL assigned to that identifier (multiple farms exist),
- a `binnet` relay endpoint and an `https` (`ovca*`) endpoint,
- a `debug` telnet-style endpoint (`telnet://<ip>:<port>`),
- `license`, `ntp` and a `param` list with device feature flags.

The response also echoes the caller's public IP and country. This makes it a free
reconnaissance oracle for server assignment and debug endpoints, and it can be used to
enumerate which signal farm a given account or serial belongs to.

## Unauthenticated CRC oracle in `ccms_crc_seed_get_req`

`ccms_crc_seed_get_req` accepts an arbitrary serial number and `key`/`message` strings
without authentication and returns an 8-bit value plus a `seed`. The value behaves as an
8-bit CRC over `md5(server_pass) || key || message`; `seed` depends on the key.

Consequences:

- The oracle works for arbitrary (including non-existent) serials.
- It leaks one byte of the per-device `server_pass` state at a time and can be used to
  brute-force the expected CRC value in at most 256 requests.
- It does not reveal the full 16-byte `server_pass`; only the 8-bit CRC state.
- No rate limiting was observed during the initial probing.

## Account registration and login

Replicated from the APK (`McldCallRegist`, `McldCallSignIn`):

1. `cacs_dh_req` — Diffie-Hellman with the 120-bit prime
   `791658605174853458830696113306796803`, generator `5`. Returns `key_b2a` and a
   `lid` (session id). The shared key string is the decimal representation of the shared
   secret; `sid`/`lid` are hex strings in the protocol.
2. `cacs_reg_req` — `user`, `pass` (DES-CBC of the password digest), optional `email`.
   Plain usernames (no `@`) were accepted **without e-mail verification** and the
   account was immediately usable.
3. `cacs_login_req` — `lid`, `nid` (optional in the request), `user`, `pass`,
   `session_req: 1`. On success returns `sid`, `seq`, `addr`, `loc` and `uid`.

Credential encryption:

```
key   = md5(share_key_ascii)[:8]
pass  = DES-CBC(key, iv=0, md5(password))
```

Observed error strings:

| Condition | Result |
|---|---|
| Wrong password | `accounts.pass.invalid` |
| Unknown/empty `lid` | `accounts.lid.invalid` |
| Malformed non-empty `nid` | `accounts.nid.invalid` |
| Bad/expired session in `nid` | `accounts.sid.invalid` |
| Empty `nid` in login | accepted (session established) |
| Wrong `nid` in `ccms_*` calls | `nid.err` |

The login is real authentication, not a bypass: invalid passwords are rejected with
`accounts.pass.invalid`.

## Session `nid` format (native `nid_encode`)

The app builds `nid` in the native library `libjni_mencrypt.so`
(`Java_com_mining_util_MEncrypt_nid_encode` / `_nid_encode_by_lid` → `nid_encode` at
`0x39f94`, `basex_encode` at `0xd27a8`). The session `nid` is a custom base64 of:

```
payload = tag(0x40 + len(seq_be)) | seq_be
        | tag(0x60 + len(sid_be)) | sid_be (big-endian integer bytes)
        | tag(0x80 + 1) | 0x02          (only in login/lid nids, field value 2)
        | len(share_key) | share_key_ascii
nid = base64_mining(0x30 || md5(payload) || payload_without_share_key)
```

The last line is a **native quirk** (not a typo): `nid_encode` computes the MD5 over
the whole payload including `len|share_key`, but passes a length to `basex_encode` that
still ends before the share key. The encoded tail therefore contains only the
`seq`/`sid`/`d` fields while the MD5 covers the share key too. This was confirmed by
emulating `nid_encode` with Unicorn: the emulator output matches
`tools/mipc.py::make_nid` byte for byte.

Details recovered from the decompilation:

- Integers are written **big-endian**, minimal length; zero is omitted.
- The tag byte is `base + number_of_value_bytes` (`0x40+len`, `0x60+len`, `0x80+len`).
- `share_key` uses the native alphabet of `basex_encode(flag=1)`:
  `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-`
  i.e. standard base64 with `+ → _` and `/ → .`, no padding.
- `md5` is standard MD5 over the payload (the native `md5_ex_encrypt` is plain MD5).
- `flag = 0x2e` enables fields seq (bit 1), sid/lid (bit 2), type/value 2 (bit 3) and
  share key (bit 5). `nid_encode_by_lid` sets the type field to `2`; `nid_encode`
  leaves it `0` (field omitted).

A Python implementation lives in `tools/mipc.py` (`make_nid`). The base64 alphabet was
the source of earlier `nid.invalid` responses: `+`/`/` map to `_`/`.` in the native
encoder, not to `.`/`-`.

## End-to-end test with a disposable account

With a freshly registered plain-username account (no e-mail verification) the whole
chain works:

| Step | Result |
|---|---|
| `cacs_dh_req` | `result:""`, fresh `key_b2a` / `lid` |
| `cacs_login_req` with the native-format `nid` | `result:""`, `sid` and `seq` issued |
| `cacs_profile_get_req` with a session `nid` (seq+1, `d=0`) | `result:""` → authenticated |
| `ccms_vbox_query_req` (`flag` 1/2/4, any `vbox_sn`) | `user.err` |
| `csmc_get_vbox_info_req` | `trans.fail`, empty `vbox_info` |
| `cms_cloud_replay` with `node_id=0` | `node_id.err` |
| `cms_cloud_replay` with `node_id>0` | `create.err` |

`ccms_vbox_query_req` flags used by the app: `1` device list, `2` segments for a day
(`start_time` .. `start_time + 86400000`), `4` days with recordings
(`start_time` = now − 30 days, `end_time` = 0).

`user.err` is returned for a valid session whose account has **no cloud-storage
provisioning** (no `vbox` user/subscription). The session itself is accepted; the
vbox backend simply has no record for that user. Reaching a real recording requires an
account with an active cloud-storage subscription and a bound `vbox_sn`.

## Provisioning endpoint (`cmall`)

Cloud-storage provisioning is **not** handled by the signal server. In the APK,
`cmall_apply_cloud_stor_req` is sent to a separate mall host:

```
http://js11.mipcm.com:10080/cmall/cmall_apply_cloud_stor_req.js
payload: { nid, user, flag, pass }
```

The host resolves but did not accept TCP connections on any probed port (80/443/8080/
10080/12180) from the test network, so the provisioning/trial path could not be
characterised. Requesting this handler against the signal server returns HTTP 404,
which confirms it is served by the mall backend only.

## Cloud storage (`vbox`) observations

- `ccms_vbox_query_req` without a valid session → `nid.err`.
- `cms_cloud_replay` with `node_id = 0` → `node_id.err`; a non-zero but unknown
  `node_id` → `unfound.cms` (the handler checks the message shape before rejecting the
  unauthenticated session).
- Cloud storage binding is done with `cloud_bind_dev` / `cloud_set` / `dev_add` using
  a `vbox_sn` plus password. Viewing shared storage uses `dev_add` with `vbox_sn` and
  the share password.
- A device that is not bound to a cloud-storage subscription (for example a fresh
  disposable account with no `vbox_sn`) yields `unfound.cms`; recorded-playback queries
  require an active `vbox_sn`.

## Availability note

During the testing the `cacs_dh_req` handler on **every** discovered signal farm stopped
answering for a while: TCP connects in ~0.2 s, the HTTP request is accepted, but the
response never arrives, while `ccm_info_get`, `cacs_reg_req` and `cacs_login_req` on the
same hosts keep replying in ~0.4 s. The handler recovered on its own later, so this looks
like a temporary server-side hang/throttle of the DH/session-creation path rather than a
network block or a ban of the source IP (all farms, including never-probed ones, behaved
identically).

## Limitations

- No `vbox`-enabled device or subscription was available, so a real recording could not
  be fetched; only protocol-level behaviour of `ccms_vbox_query_req` and
  `cms_cloud_replay` could be observed.
- The test account has no cloud-storage provisioning, so the vbox backend answers
  `user.err` even though the session is valid.
