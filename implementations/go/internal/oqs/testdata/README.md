# testdata

`python_vectors.json` — one fresh keypair + signature per algorithm,
produced by the **Python** node (`qam_node.crypto.keys`, liboqs-python
0.16.0.2 / liboqs 0.16.0) over the draft A.5 test message
`QAM-v6-test-message` (ctx `QAM/v6/tx` for ML-DSA-65,
`QAM/v7/nodeid-v2` for SLH-DSA-SHAKE-192s). Used by
`TestVerifyPythonSignatures` in `oqs_test.go`.

Signatures are hedged-randomized, so regenerating changes the bytes —
that is expected. Regenerate with:

```
<qam-node>/.venv/bin/python scripts/gen_python_vectors.py
```

The private keys in this file are **test-only** (generated for the
fixture, never used for real funds or identities). Do not reuse them.
