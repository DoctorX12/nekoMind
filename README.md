# nekoMind
A place for gathering

The daily GitHub Actions job collects VLESS, VMess, Shadowsocks and Trojan share links.
It reads the listed V2Nodes index pages and their server details, raw subscriptions,
and up to the newest 100 public posts per Telegram channel. It keeps the first
parseable link for each protocol, lowercased host and port. Connectivity is unverified.

The app can download [starter.bundle](https://github.com/DoctorX12/nekoMind/releases/latest/download/starter.bundle).
Pin verify.pem in the app and provision the 32-byte AES key separately.
The signed body consists of ASCII CB01, a 12-byte nonce, a 16-byte GCM tag and the
AES-256-GCM ciphertext. Verify the trailing 64-byte Ed25519 signature against the
entire body before decrypting. The decrypted UTF-8 text contains one link per line.

Scheduled publication uses Actions secrets BUNDLE_AES (base64) and BUNDLE_SIGNING_PEM
(Ed25519 PKCS#8 PEM matching verify.pem). A failed job leaves the latest release available.
