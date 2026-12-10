# BLS12-381 — Constant-Time Addition Chains for Base & Scalar Field Inversion and Square Root

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25039706.svg)](https://doi.org/10.5281/zenodo.25039706)

Author: **VerifyHash** (<https://verifyhash.com>)  
Date: 2026

Verified, constant-time addition chains for all five core base-field ($\mathbb{F}_p$, 381-bit) and scalar-field ($\mathbb{F}_r$, 255-bit) exponentiations of **BLS12-381** (used in Ethereum consensus, Zcash, Filecoin and Chia):

```text
p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
r - 1 = 2^32 * t
```

## Summary vs. the chains shipped in production libraries

| Exponent | Library chains | **VerifyHash Chain** | **Ops Saved** | `0.80S + M` | `0.92S + M` | Peak Live Regs *(In-Place / SSA)* |
|---|---|---|---:|---:|---:|---:|
| **`Fp` Inv** `(p - 2)` | `blst` `460` (`379S + 81M`) · `zkcrypto` `455` (`382S + 73M`) | **`440` (`378S + 62M`)** | **`-20` vs `blst` · `-15` vs `zkcrypto`** | **364.40** *(vs 384.20 / 378.60)* | **409.76** *(vs 429.68 / 424.44)* | **14 / 15** *(672 B)* |
| **`Fp` Inv-Sqrt** `((p - 3) / 4)` | `blst` `457` (`377S + 80M`) · `zkcrypto` `453` (`381S + 72M`) · `gnark` `449` (`374S + 75M`) | **`437` (`375S + 62M`)** | **`-20` vs `blst` · `-16` vs `zkcrypto` · `-12` vs `gnark`** | **362.00** *(vs 381.60 / 376.80 / 374.20)* | **407.00** *(vs 426.84 / 422.52 / 419.08)* | **13 / 14** *(624 B)* |
| **`Fp` Sqrt** `((p + 1) / 4)` | `zkcrypto` `452` (`381S + 71M`) · `gnark` `449` (`373S + 76M`) | **`437` (`375S + 62M`)** | **`-15` vs `zkcrypto` · `-12` vs `gnark`** | **362.00** *(vs 375.80 / 374.40)* | **407.00** *(vs 421.52 / 419.16)* | **13 / 14** *(624 B)* |
| **`Fr` Inv** `(r - 2)` | `zkcrypto` `300` (`254S + 46M`) | **`292` (`253S + 39M`)** | **`-8` vs `zkcrypto`** | **241.40** *(vs 249.20)* | **271.76** *(vs 279.68)* | **10 / 11** *(320 B)* |
| **`Fr` Sqrt** `((t - 1) / 2)` | `zkcrypto` `263` (`221S + 42M`) · `gnark` `264` (`217S + 47M`) | **`255` (`220S + 35M`)** | **`-8` vs `zkcrypto` · `-9` vs `gnark`** | **211.00** *(vs 218.80 / 220.60)* | **237.40** *(vs 245.32 / 246.64)* | **10 / 11** *(320 B)* |

**Shorter chain since published:** on 10 December 2026, [additionchains.com](https://additionchains.com/LargeChains.html) (Neill Clift, with his Crouton search program) listed a shorter `Fr` inversion chain built from the curve parameter: `281` (`251S + 30M`), against `292` here. We checked it against `r - 2`, and it passes. The other four chains above are listed there as published here.

### Upstream reference sources
- **`supranational/blst`** (commit `4135abf`): `src/recip-addchain.h` (`RECIPROCAL_MOD_BLS12_381_P`, `379S + 81M = 460`) and `src/sqrt-addchain.h` (`RECIP_SQRT_MOD_BLS12_381_P`, `377S + 80M = 457`). Counts obtained by evaluating both macros step by step.
- **`zkcrypto/bls12_381`** v0.9.2 (crates.io; identical to commit `24f6b89`): `src/chains/fp.rs` (`pow_by_p_minus2`: `382S + 73M`, used by `Fp::invert`; `pow_by_p_plus1_over4`: `381S + 71M`, used by `Fp::sqrt`), `src/chains/p_minus3_over4.rs` (`pow_by_p_minus3_over4`: `381S + 72M`, used by `Fp2::sqrt` and hash-to-G1) and `src/chains/scalar.rs` (`pow_by_q_minus2`: `254S + 46M`; `pow_by_t_minus1_over2`: `221S + 42M`).
- **`Consensys/gnark-crypto`** (commit `e2877ae`): `ecc/bls12-381/fp/element_exp.go` (`ExpBySqrtPp1o4`: `373S + 76M`; `ExpBySqrtPm3o4`: `374S + 75M`) and `ecc/bls12-381/fr/element_exp.go` (`ExpBySqrtExp`: `217S + 47M`). These are generated with `mmcloughlin/addchain` v0.4.0.

### Against `mmcloughlin/addchain`

The standard tool for generating addition chains, [`mmcloughlin/addchain`](https://github.com/mmcloughlin/addchain) v0.4.0 (`addchain search`, default settings), finds these chains for the same exponents. Its square-root results are the same chains `gnark-crypto` ships.

| Exponent | `addchain` v0.4.0 | **VerifyHash Chain** | **Length** | `0.80S + M` |
|---|---|---|---:|---:|
| **`Fp` Inv** `(p - 2)` | `450` (`376S + 74M`) | **`440` (`378S + 62M`)** | **`-10`** | **364.40** *(vs 374.80)* |
| **`Fp` Inv-Sqrt** `((p - 3) / 4)` | `449` (`374S + 75M`) | **`437` (`375S + 62M`)** | **`-12`** | **362.00** *(vs 374.20)* |
| **`Fp` Sqrt** `((p + 1) / 4)` | `449` (`373S + 76M`) | **`437` (`375S + 62M`)** | **`-12`** | **362.00** *(vs 374.40)* |
| **`Fr` Inv** `(r - 2)` | `302` (`249S + 53M`) | **`292` (`253S + 39M`)** | **`-10`** | **241.40** *(vs 252.20)* |
| **`Fr` Sqrt** `((t - 1) / 2)` | `264` (`217S + 47M`) | **`255` (`220S + 35M`)** | **`-9`** | **211.00** *(vs 220.60)* |

The VerifyHash chains are shorter in every case. Against `addchain` they trade 1–4 extra squarings for 12–14 fewer multiplications, so they are cheaper whenever a squaring costs less than 3.5 multiplications (in practice it always costs less than one). None of these lengths is proved optimal.

### Highlights
- **Fewer squarings and fewer multiplications than `blst` and `zkcrypto` in every row**, so the VerifyHash chains are cheaper at every `S/M` cost ratio.
- **Against `gnark-crypto`** the square-root chains use 1–3 more squarings but 12–14 fewer multiplications: cheaper for every `S/M` below `4` (`Fr` sqrt), `7` (`Fp` sqrt) and `13` (`Fp` inv-sqrt).
- **Small working set:** `13` live 384-bit values (`624 B`) for both `Fp` square-root chains and `14` (`672 B`) for `Fp` inversion, computed in place. For comparison, `blst`'s macros declare `16` temporaries.

## Files Included

- `bls12_381_fp_inv_378s_62m.acc` & `bls12_381_fp_inv_steps.txt` — `p - 2` (`440 = 378S + 62M`)
- `bls12_381_fp_invsqrt_375s_62m.acc` & `bls12_381_fp_invsqrt_steps.txt` — `(p - 3) / 4` (`437 = 375S + 62M`)
- `bls12_381_fp_sqrt_375s_62m.acc` & `bls12_381_fp_sqrt_steps.txt` — `(p + 1) / 4` (`437 = 375S + 62M`)
- `bls12_381_fr_inv_253s_39m.acc` & `bls12_381_fr_inv_steps.txt` — `r - 2` (`292 = 253S + 39M`)
- `bls12_381_fr_sqrt_220s_35m.acc` & `bls12_381_fr_sqrt_steps.txt` — `(t - 1) / 2` (`255 = 220S + 35M`)
- `verify.py` — standalone zero-dependency verifier

## Quick Verification

```bash
python3 verify.py
```

Verifies all 5 `.acc` schedules and all 5 `*_steps.txt` index files starting strictly from `{1}`, confirms exact `(S, M)` counts and peak live registers, and checks **100/100** random modular exponentiations per chain (`500/500` total).

## Cite

VerifyHash (2026). *BLS12-381: constant-time addition chains for base- and scalar-field inversion and square root.* Zenodo. <https://doi.org/10.5281/zenodo.25039706>

## License

MIT License — free for use in cryptographic libraries with attribution.
