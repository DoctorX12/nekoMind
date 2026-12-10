# Android starter bundle

Fetch `starter.bundle` from the repository's latest release over HTTPS. Use a short timeout and fall back to existing discovery on download, signature, decryption, schema, or connection failure.

The CB01 binary layout is four ASCII magic bytes, a 12-byte AES-GCM nonce, a 16-byte GCM tag, ciphertext, and a 64-byte Ed25519 signature. Verify the signature over everything except the signature itself with the pinned Ed25519 public key (DER SubjectPublicKeyInfo). Decrypt with AES-256-GCM and no associated data. Android's GCM cipher expects ciphertext followed by the tag.

The UTF-8 JSON payload has `version` (1), `testedAt` (UTC ISO 8601), `candidates` and `stats`. Each candidate has `uri`, `protocol` and `elapsedMs` (runner HTTPS time). There are up to 50 candidates per protocol. Stats include unique input lines, parsed counts, endpoint groups, attempted variants, passing endpoints and second-variant recoveries. Use runner timings as ordering hints and verify the connection on the phone.

Configure `BUNDLE_AES` as Base64 of 32 random bytes and `BUNDLE_SIGNING_PEM` as an Ed25519 PKCS#8 PEM private key in GitHub Actions secrets. Pin the corresponding public key and AES key in Android. Keep the signing private key in Actions. The AES key provides casual concealment.

The benchmark logs aggregate counts and verifies the example in memory. GitHub runs the schedule on the default branch. A manual run on the publishing branch can create its first bundle. The workflow updates the bundle as a versioned release after testing and verification succeed.


## Hosted acceptance run

GitHub Actions run 48564064168 completed successfully on the benchmark branch. The scan, selection, and cryptographic verification step took 422 seconds. The run verifies the bundle in memory and reports aggregate counts in its GitHub Actions job summary. Selection retains up to 50 distinct endpoint groups per protocol and can return fewer when the feed does not yield 50 passing groups.

For device acceptance, test first launch with GitHub reachable, GitHub blocked, and a cached bundle near 24 hours old. Mix protocols in early probe slots, use HTTPS verification on-device, and fall back to existing discovery if the tested candidates fail. Record the network, time from Tap to Connect to first verified HTTPS response, and success within a fixed window. The test signer is ephemeral. Production builds need the repository signing public key and a matching AES key.
