"""QAM node crypto package.

Modules (import explicitly, e.g. ``from qam_node.crypto import keys``):
  kmac    — KMAC256 (SP 800-185) pure-Python reference (draft §2.2 item 3).
  keys    — ML-DSA-65 / SLH-DSA-SHAKE-192s keygen/sign/verify via liboqs,
            19-item ctx table (draft §2.2 item 2), R-DUAL-04 dual verify (F278).
  drbg    — F232 callback injection (F281): drbg_seed -> SHAKE256 stream ->
            OQS_randombytes_custom_algorithm -> generate_keypair -> switch
            back to system RNG. NIST-KAT path is DEAD in liboqs 0.16.0.
  address — 0x01 / 0x04 (+0x02/0x07) address derivation, Bech32m (draft §2.1/§2.2).
"""
