#!/usr/bin/env python3
"""
Zero-trust standalone verifier for VerifyHash's 5 BLS12-381
constant-time addition chains:
  1. bls12_381_fp_inv_378s_62m.acc      (440 ops = 378S + 62M, Fp inv p - 2)
  2. bls12_381_fp_invsqrt_375s_62m.acc  (437 ops = 375S + 62M, Fp inv_sqrt (p - 3) / 4)
  3. bls12_381_fp_sqrt_375s_62m.acc     (437 ops = 375S + 62M, Fp sqrt (p + 1) / 4)
  4. bls12_381_fr_inv_253s_39m.acc      (292 ops = 253S + 39M, Fr inv r - 2)
  5. bls12_381_fr_sqrt_220s_35m.acc     (255 ops = 220S + 35M, Fr sqrt (t - 1) / 2)

Starts strictly from {1}, verifies exact op counts, peak live registers,
100/100 random modular checks per chain (500/500 total), and cross-checks
every corresponding *_steps.txt file.
"""
import random
import re
from pathlib import Path

P_BLS12_381 = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
R_BLS12_381 = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001

TARGETS = [
    ("BLS12-381 Fp inv (p - 2)",            "bls12_381_fp_inv_378s_62m.acc",     "bls12_381_fp_inv_steps.txt",     P_BLS12_381, P_BLS12_381 - 2,                        378, 62),
    ("BLS12-381 Fp inv_sqrt ((p - 3) / 4)", "bls12_381_fp_invsqrt_375s_62m.acc", "bls12_381_fp_invsqrt_steps.txt", P_BLS12_381, (P_BLS12_381 - 3) // 4,                 375, 62),
    ("BLS12-381 Fp sqrt ((p + 1) / 4)",     "bls12_381_fp_sqrt_375s_62m.acc",    "bls12_381_fp_sqrt_steps.txt",    P_BLS12_381, (P_BLS12_381 + 1) // 4,                 375, 62),
    ("BLS12-381 Fr inv (r - 2)",            "bls12_381_fr_inv_253s_39m.acc",     "bls12_381_fr_inv_steps.txt",     R_BLS12_381, R_BLS12_381 - 2,                        253, 39),
    ("BLS12-381 Fr sqrt ((t - 1) / 2)",     "bls12_381_fr_sqrt_220s_35m.acc",    "bls12_381_fr_sqrt_steps.txt",    R_BLS12_381, ((R_BLS12_381 - 1) // (1 << 32) - 1) // 2, 220, 35),
]


def parse_acc(path: Path):
    cur_var = {"x": "x"}
    ssa_ops = []
    ssa_val = {"x": 1}
    n_sq = n_mul = step_id = 0
    last_dst = "x"

    for raw in path.read_text().splitlines():
        line = raw.split("//", 1)[0].split("#", 1)[0].strip()
        if not line:
            continue

        m = re.match(r"^return\s+(\w+)$", line)
        if m:
            last_dst = cur_var[m.group(1)]
            continue

        m = re.match(r"^(\w+)\s*=\s*double\((\w+)\)$", line)
        if m:
            dst, src = m.group(1), m.group(2)
            s_src = cur_var[src]
            step_id += 1
            s_dst = f"r{step_id}"
            ssa_ops.append((s_dst, s_src, s_src))
            ssa_val[s_dst] = ssa_val[s_src] * 2
            cur_var[dst] = s_dst
            last_dst = s_dst
            n_sq += 1
            continue

        m = re.match(r"^(?:(\w+)\s*=\s*|return\s+)shift\((\w+),\s*(\d+)\)$", line)
        if m:
            dst = m.group(1) or "__ret__"
            src, k = m.group(2), int(m.group(3))
            s_cur = cur_var[src]
            for _ in range(k):
                step_id += 1
                s_dst = f"r{step_id}"
                ssa_ops.append((s_dst, s_cur, s_cur))
                ssa_val[s_dst] = ssa_val[s_cur] * 2
                s_cur = s_dst
                n_sq += 1
            cur_var[dst] = s_cur
            last_dst = s_cur
            continue

        m = re.match(r"^(?:(\w+)\s*=\s*|return\s+)add\(shift\((\w+),\s*(\d+)\),\s*(\w+)\)$", line)
        if m:
            dst = m.group(1) or "__ret__"
            src, k, b = m.group(2), int(m.group(3)), m.group(4)
            s_cur = cur_var[src]
            for _ in range(k):
                step_id += 1
                s_dst = f"r{step_id}"
                ssa_ops.append((s_dst, s_cur, s_cur))
                ssa_val[s_dst] = ssa_val[s_cur] * 2
                s_cur = s_dst
                n_sq += 1
            sb = cur_var[b]
            step_id += 1
            s_dst = f"r{step_id}"
            ssa_ops.append((s_dst, s_cur, sb))
            ssa_val[s_dst] = ssa_val[s_cur] + ssa_val[sb]
            cur_var[dst] = s_dst
            last_dst = s_dst
            if s_cur == sb:
                n_sq += 1
            else:
                n_mul += 1
            continue

        m = re.match(r"^(?:(\w+)\s*=\s*|return\s+)add\((\w+),\s*(\w+)\)$", line)
        if m:
            dst = m.group(1) or "__ret__"
            a, b = m.group(2), m.group(3)
            sa, sb = cur_var[a], cur_var[b]
            step_id += 1
            s_dst = f"r{step_id}"
            ssa_ops.append((s_dst, sa, sb))
            ssa_val[s_dst] = ssa_val[sa] + ssa_val[sb]
            cur_var[dst] = s_dst
            last_dst = s_dst
            if sa == sb:
                n_sq += 1
            else:
                n_mul += 1
            continue

        raise ValueError(f"Unrecognized line in {path.name}: {line}")

    return ssa_ops, ssa_val, last_dst, n_sq, n_mul


def peak_live_regs(ops, final_var, input_var="x"):
    last_use = {final_var: len(ops)}
    for i, (dst, a, b) in enumerate(ops):
        last_use[a] = i
        last_use[b] = i

    live = {input_var}
    peak_ssa = 1
    peak_inplace = 1
    for i, (dst, a, b) in enumerate(ops):
        peak_ssa = max(peak_ssa, len(live | {dst}))
        dying = (last_use.get(a, -1) == i) or (last_use.get(b, -1) == i)
        peak_inplace = max(peak_inplace, len(live) + (0 if dying else 1))
        live.add(dst)
        for v in list(live):
            if last_use.get(v, -1) <= i:
                live.discard(v)
    return peak_inplace, peak_ssa


def verify_steps_txt(path: Path, expected_target: int, expected_s: int, expected_m: int):
    vals = [1]
    n_sq = n_mul = 0
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        step_idx, i, j = int(parts[0]), int(parts[1]), int(parts[2])
        assert step_idx == len(vals), f"Non-sequential step {step_idx} != {len(vals)}"
        assert 0 <= i < step_idx and 0 <= j < step_idx, f"Out-of-range indices ({i}, {j}) at step {step_idx}"
        vals.append(vals[i] + vals[j])
        if i == j:
            n_sq += 1
        else:
            n_mul += 1
    assert vals[-1] == expected_target, f"{path.name}: final value mismatch"
    assert n_sq == expected_s and n_mul == expected_m, f"{path.name}: op count {n_sq}S+{n_mul}M != {expected_s}S+{expected_m}M"


def main():
    base_dir = Path(__file__).resolve().parent
    rng = random.Random(20261210)
    total_mod_checks = 0

    for label, acc_name, steps_name, mod, expected_exp, exp_s, exp_m in TARGETS:
        acc_path = base_dir / acc_name
        steps_path = base_dir / steps_name

        ops, ssa_val, final_var, n_sq, n_mul = parse_acc(acc_path)
        assert ssa_val[final_var] == expected_exp, f"{acc_name}: target mismatch"
        assert n_sq == exp_s and n_mul == exp_m, f"{acc_name}: got {n_sq}S+{n_mul}M, expected {exp_s}S+{exp_m}M"

        p_in, p_ssa = peak_live_regs(ops, final_var)
        verify_steps_txt(steps_path, expected_exp, exp_s, exp_m)

        # 100 random modular exponentiation checks starting strictly from x^1
        for _ in range(100):
            x = rng.randrange(2, mod - 1)
            vals = {"x": x}
            for dst, a, b in ops:
                vals[dst] = (vals[a] * vals[b]) % mod
            assert vals[final_var] == pow(x, expected_exp, mod), f"{acc_name}: modexp mismatch"
            total_mod_checks += 1

        b_per_elem = 48 if mod.bit_length() > 256 else 32
        print(
            f"[PASS 100/100] {label:<36} | {n_sq+n_mul:3d} ops = {n_sq:3d}S + {n_mul:2d}M "
            f"| 0.80={0.8*n_sq+n_mul:6.2f} | 0.92={0.92*n_sq+n_mul:6.2f} "
            f"| regs: {p_in:2d} in-place ({p_in*b_per_elem} B) / {p_ssa:2d} SSA"
        )

    print(f"\nALL 5 BLS12-381 CHAINS VERIFIED ({total_mod_checks}/{total_mod_checks} random modular checks + exact steps cross-check).")


if __name__ == "__main__":
    main()
