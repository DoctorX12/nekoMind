# Android integration (nekoplus)

A new bundle is published every day at about 08:00 UTC, but GitHub can start scheduled runs late.
The GitHub runner requires TCP reachability, a passing sing-box real-delay test,
and a verified exit country for every published config.

## Download

```
https://github.com/DoctorX12/nekoMind/releases/latest/download/starter.bundle
```

This URL always points at the newest successful run. A failed run publishes nothing, so the previous
bundle stays available. Releases older than 7 days are deleted, so don't link to a dated release.
`stats.json` in the same release holds aggregate counts only and doesn't need to be downloaded.

Use a short timeout. If downloading, verifying, decrypting or parsing fails, or none of the
candidates connect, fall back to the app's existing discovery. Cache the last good bundle and use
it when GitHub is unreachable. Its `testedAt` tells you how old it is.

## Keys to build into the app

| Item | Value | Secret? |
|---|---|---|
| Ed25519 public key | `verify.pem` in this repo (or the Base64 DER in `verify.der.b64` from the key folder) | No |
| AES-256 key | 32 bytes, Base64, delivered separately | Yes |

The signing key is stable. A new public key only comes with a deliberate key rotation. The AES key
ships inside the APK, so a determined attacker can extract it. It keeps casual readers out, while the
signature stops anyone else from publishing a bundle the app would accept.

## Binary layout (CB01)

| Offset | Length | Content |
|---|---|---|
| 0 | 4 | ASCII `CB01` |
| 4 | 12 | AES-GCM nonce |
| 16 | 16 | AES-GCM tag |
| 32 | n | AES-256-GCM ciphertext (no associated data) |
| 32 + n | 64 | Ed25519 signature over bytes `0 … 32+n` |

Reject anything shorter than 96 bytes or not starting with `CB01`. **Verify the signature before
decrypting.** Android's `AES/GCM/NoPadding` expects the ciphertext followed by the tag.

```kotlin
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

fun openBundle(bundle: ByteArray, aesKey: ByteArray, publicKeyDer: ByteArray): String {
    require(bundle.size >= 96 && bundle.copyOfRange(0, 4).contentEquals("CB01".toByteArray())) { "bad header" }
    val body = bundle.copyOfRange(0, bundle.size - 64)
    val signature = bundle.copyOfRange(bundle.size - 64, bundle.size)

    // Ed25519 is built in on Android 13 (API 33)+. On older versions use BouncyCastle's
    // Ed25519Signer with the raw key, which is the last 32 bytes of the DER public key.
    val publicKey = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(publicKeyDer))
    val verifier = Signature.getInstance("Ed25519").apply { initVerify(publicKey); update(body) }
    require(verifier.verify(signature)) { "bad signature" }

    val nonce = body.copyOfRange(4, 16)
    val tag = body.copyOfRange(16, 32)
    val ciphertext = body.copyOfRange(32, body.size)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, nonce))
    }
    return String(cipher.doFinal(ciphertext + tag), Charsets.UTF_8)
}
```

## Payload (version 1)

New candidates require an uppercase ISO exit country code. Endpoint country is
optional. Older bundles may omit both fields.

- `endpointCountry` estimates the country of the IP used in the runner's TCP
  and delay checks using IPtoASN country ranges. Use it as a display hint only.
- `exitCountry` comes from an HTTPS Cloudflare trace request routed through
  the passing outbound. Use it to skip a bulk exit lookup after the device
  confirms connectivity. Prefer a newer on-device exit observation if available.

The release summary reports `endpointCountryCount` and `exitCountryCount`.
The counts may differ because the two lookups can fail independently.

The optional top-level `edgeIpv4` array contains unique IPv4 strings from the
latest 20 ippscan posts, newest first. Use these only for Edge address searches.
An empty or missing list permits fallback to bundled addresses. The release
summary reports `edgeIpv4Count` separately from proxy counts.

The decrypted text is UTF-8 JSON:

```json
{
  "version": 1,
  "testedAt": "2026-12-10T16:20:50.325Z",
  "candidates": [
    { "uri": "vless://…", "protocol": "vless", "elapsedMs": 212, "endpointCountry": "DE", "exitCountry": "NL" }
  ],
  "stats": {
    "vless": { "fetched": 12445, "unique": 6637, "tcpPassed": 4641, "delayPassed": 432, "countryVerified": 401, "bundled": 401 }
  }
}
```

- Ignore the bundle if `version` isn't `1`.
- `protocol` is one of `ss`, `vmess`, `vless`, `trojan`. Skip unknown values so later additions
  don't break older app versions.
- `uri` is the original share link, including its `#name`, and can be imported as is.
- `candidates` are grouped by protocol (`ss`, `vmess`, `vless`, `trojan`), fastest first. There's
  **no per-protocol cap**: every config that passed is included. A recent run had 899 candidates
  in about 230 KB.
- `elapsedMs` is the real delay measured from a GitHub runner (a URL test to
  `https://www.gstatic.com/generate_204` through the config). Use it as an ordering hint only and
  re-test on the device, because the phone's network is different.
- `stats` has per-protocol counts for each pipeline stage. It's for diagnostics only.

## Suggested connection strategy

1. Mix protocols in the first probe slots (for example, round-robin the fastest few of each
   protocol), because blocking on the phone's network often affects one protocol at a time.
2. Probe in small parallel batches with an HTTPS check, and widen to the remaining candidates as
   needed.
3. Fall back to existing discovery if nothing connects within a fixed window.

For acceptance testing, measure the time from tapping Connect to the first verified HTTPS response.
Test with GitHub reachable, with GitHub blocked (cached bundle), and with a cached bundle about
24 hours old.
