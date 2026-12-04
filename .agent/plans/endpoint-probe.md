# Endpoint probe (TLS + SSH)

Goal: `vantage probe host[:port]...` inventories the crypto an endpoint offers, including
post-quantum key exchange, and feeds the same findings/writers/baseline/suppression pipeline.

## Steps
1. [ ] `src/probe/wire.rs`: ClientHello builder + ServerHello/HRR/alert parser (pure, tested on bytes).
2. [ ] `src/probe/tls.rs`: versions, per-group support via HelloRetryRequest, TLS 1.2 suite enumeration; loopback tests with a fake server.
3. [ ] `src/probe/ssh.rs`: banner + KEXINIT name-list reader; classify kex, host-key, legacy ciphers.
4. [ ] CLI `probe` (targets, timeout, delay, shared baseline/fail-on/suppress via a common `finish`), findings located at `tls://host:port` / `ssh://host:port`.
5. [ ] Certificates (3b): rustls (ring) handshake with a verifier that accepts everything (inventory, not trust) + x509-parser; leaf and chain key/signature algorithms.
6. [ ] Docs, D-016, manual check against a public PQ host and one classical host.

## Safety
Only explicit targets; no ranges or port scans; sequential; timeout and delay defaults; never sends application data;
docs say: only probe hosts you are authorized to test.

## Risks
Servers that reject empty key_share or big hellos; middleboxes; TLS 1.3-only certs need step 5.
Codepoints: RFC 10024 hybrids (0x11EB, 0x11EC, 0x11ED); pure ML-KEM 0x0200-0x0202 are draft.
