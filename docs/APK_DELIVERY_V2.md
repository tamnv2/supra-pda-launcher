# PDA APK delivery v2 (client contract)

This document defines the client-side preference added for B1. It deliberately
keeps the v1 `apk-chunk` path for older backends; it does not change the relay
contract for metadata, OTP, job status or terminal ACK.

## Negotiation and manifest

A Launcher sync reports `apk_delivery_v2: true` together with `apk_v1` and
`apk_remove_v1`. A job may carry one `delivery` object (aliases `delivery_v2`
and `apk_delivery_v2` are accepted) under the existing `apk_jobs[0]` manifest.
Top-level `job_id`, `package_name`, `version_code`, `byte_size`, `sha256` and
`cert_hash` remain authoritative and are verified before install.

```json
{
  "job_id": "uuid",
  "package_name": "vn.example.report",
  "version_code": 123,
  "byte_size": 83886080,
  "sha256": "<64 hex>",
  "cert_hash": "<64 hex>",
  "remaining_ms": 600000,
  "status": "pending",
  "delivery_required": true,
  "delivery": {
    "mode": "lan",
    "url": "https://192.168.10.20:8443/apk/job.apk",
    "token": "<16-256 url-safe characters>",
    "expires_at": 1790000000000,
    "cert_sha256": "<optional 64-hex leaf certificate pin>"
  }
}
```

- `mode: "lan"`: HTTPS only. The token is sent as
  `X-PDA-Delivery-Token`; redirects are refused. `expires_at` is a Unix epoch
  millisecond deadline supplied by the backend, no more than 15 minutes after
  the server time in the same sync response (the device clock is the fallback
  when the response has no `server_now_ms`). The token is not persisted in the
  local APK journal. Without a pin, standard Android TLS trust and hostname
  checks apply. With `cert_sha256`, the client validates only that leaf
  certificate pin instead of the system trust store and does not perform a
  separate hostname check.
- `mode: "github"`: HTTPS public release asset at
  `https://github.com/<owner>/<repo>/releases/download/<tag>/<asset>`. No token
  is accepted or sent. Standard TLS validation applies.
- Optional `byte_size`, `sha256` and `cert_hash` inside `delivery`, when
  present, must match the authoritative top-level values.

The client accepts delivery jobs up to 512 MiB. The legacy Base64 chunk path
remains capped at 64 MiB. A job larger than 64 MiB, or any job with
`delivery_required: true`, must carry a valid `delivery` object; otherwise it
fails closed with `INVALID_APK_MANIFEST`. This is the mechanism that prevents
large APK bytes from being carried through the metadata relay.

The download is streamed to a private cache file, checked against the declared
size, SHA-256, package name, version code and signing certificate, and only then
handed to the existing Package Installer flow. No token, OTP or APK contents are
included in status or receipt JSON. The normal `apk-result` status updates and
terminal ACKs are unchanged.

## Fallback order and scope

1. Prefer `delivery.mode: "lan"` when the backend can supply a short-lived LAN
   token and the device can reach the Manager over the warehouse LAN.
2. The backend may reissue the same job with `delivery.mode: "github"` for an
   approved public build. The client revalidates the current delivery metadata
   on every attempt; the top-level hash/signer identity must stay identical.
3. The existing Manager ADB install panel / CMD path remains the operator
   fallback. This change does not add automatic Manager-to-ADB orchestration.

If no `delivery` is present, the v1 relay chunk flow is retained for existing
backends and jobs at or below 64 MiB. The backend can explicitly mark a job
`delivery_required` once v2 delivery has been provisioned.

## Integration assumptions and known gaps

- The current Inventory `fe5f595` contract does not define these delivery
  fields. Until the backend emits them, Launcher advertises support but
  receives v1 jobs; this change does not fabricate a LAN endpoint or token.
- The LAN endpoint must be provisioned by the Manager/backend with HTTPS and
  should use the optional certificate pin when its certificate is not issued
  by a device-trusted CA.
- Field-network validation is still required for VLAN isolation, client
  isolation/AP isolation, mDNS or fixed Manager discovery, firewall rules,
  self-signed certificate provisioning, token clock skew, 512 MiB transfers
  over unreliable Wi-Fi, and GitHub redirects/rate limits. None of those are
  claimed as verified by local source or unit checks.
