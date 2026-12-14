# nekoMind
A place for gathering

Every day at 08:00 UTC/GMT, the `Daily verified bundle` workflow runs `daily.mjs` on a GitHub-hosted runner:

1. **Fetch** Shadowsocks, VMess, VLESS and Trojan share links from the V2Nodes pages, the barry-far
   and MatinGhanbari subscriptions, openproxylist, vpn.fail and five public Telegram channels.
2. **Dedupe** by the parsed config, ignoring the display name. Links that sing-box can't run
   (for example Shadowsocks plugins or obfuscated headers) are dropped.
3. **TCP test** each unique host:port with a 3 s connect. Private and reserved addresses are skipped.
4. **Real-delay test** each remaining config through sing-box (Clash API URL test against
   `https://www.gstatic.com/generate_204`, 5 s timeout).
5. **Verify exit country** through each passing proxy using an HTTPS Cloudflare trace.
   Only a successful response with a valid ISO country code qualifies. If none qualify,
   the previous release stays available.
6. **Seal** every qualifying config into `starter.bundle`. It is published as the latest release
   with `stats.json` (aggregate counts only). Releases older than 7 days are deleted.

Logs and `stats.json` never contain links. App integration: [ANDROID.md](ANDROID.md).

## Bundle format (CB01)

The app downloads [starter.bundle](https://github.com/DoctorX12/nekoMind/releases/latest/download/starter.bundle).
Layout: ASCII `CB01`, 12-byte nonce, 16-byte GCM tag, AES-256-GCM ciphertext, then a 64-byte Ed25519
signature over everything before it. Verify the signature with the pinned `verify.pem` before
decrypting with the 32-byte AES key (no associated data). Android's GCM cipher expects ciphertext
followed by the tag.

The decrypted UTF-8 JSON is
`{ "version": 1, "testedAt": ISO-8601, "candidates": [{ "uri", "protocol", "elapsedMs" }], "stats" }`.
Candidates are grouped by protocol and sorted fastest first. `elapsedMs` is the runner's delay, so
re-test on the device.

## Secrets

Set these in Actions secrets: `BUNDLE_AES` (Base64 of 32 random bytes) and `BUNDLE_SIGNING_PEM`
(Ed25519 PKCS#8 PEM whose public key is `verify.pem`). If either is missing or doesn't match, the run
fails and the previous release stays available.

## Local run

```bash
LOCAL_EXAMPLE=1 node daily.mjs /path/to/sing-box ./out   # throwaway keys; writes test-aes.b64 and starter.bundle.pub
```
