# Verus Bridge Hack PoC

**"True Proof, Fake Withdrawal" — Signature Domain Separation Vulnerability**

Date: May 18, 2026 | Loss: 5402 VETH (~$11.58M)

## Analysis

Based on Verusbridgekeeper source code (3600+ lines) reverse engineering + VerusDelegator ABI.

### Root Cause

The bridge's `setLatestData()` verifies notary signatures using `ecrecover`, but:
- Signatures cover a batch of cross-chain transfers
- `submitImports()` only checks if the `txid` was previously verified
- No verification that individual transfers within the batch are independently authorized

### Attack Flow

1. Attacker constructs a batch with 1 legit + 5402 VETH forged transfer
2. Notary signs the batch thinking it's valid → "True Proof"
3. `setLatestData()` stores the proof → signature verification passes
4. `submitImports()` extracts only the forged 5402 VETH transfer → "Fake Withdrawal"

## PoC

```
forge test --via-ir -vvv
```

## Cross-Reference

2026 Q2 Bridge Attack Wave:
- KelpDAO rsETH ($293M) — forged cross-chain messages
- Syndicate Commons (-35%) — missing message verification  
- Verus ($11.58M) — signature domain separation

