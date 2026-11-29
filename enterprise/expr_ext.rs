// SPDX-License-Identifier: LicenseRef-CAPHTECH-Enterprise
// Copyright (c) 2026 CAPH TECH Inc. All rights reserved.
// Governed by LICENSE-ENTERPRISE.md.

//! Enterprise contract language extensions:
//! - Bounded sequential `fold acc = init for v in lo..hi: body`
//! - IEEE-754 half/single-precision floating-point builtins (`f16_to_f32`, `f32_to_f16`, `i32_to_f32`,
//!   `f32_add`, `f32_mul`, `f32_close`) with deterministic AArch64 `FPProcessNaNs` rules.

use crate::expr::{CheckCtx, EvalCtx, Expr, MAX_FORALL, Trace, Ty, Value, bvs, ev, expect, tc};

pub fn tc_fold(
    acc: &str,
    init: &Expr,
    v: &str,
    lo: &Expr,
    hi: &Expr,
    body: &Expr,
    cx: &CheckCtx,
    locals: &mut Vec<(String, Ty)>,
) -> Result<Ty, String> {
    if acc == v {
        return Err(format!("fold accumulator and loop variable are both `{acc}`"));
    }
    let init_ty = tc(init, cx, locals)?;
    if !matches!(init_ty, Ty::Bool | Ty::Bv(_)) {
        return Err(format!("fold accumulator must be bool or bitvector, got {init_ty}"));
    }
    expect(tc(lo, cx, locals)?, Ty::Bv(64), "fold bound")?;
    expect(tc(hi, cx, locals)?, Ty::Bv(64), "fold bound")?;
    locals.push((acc.to_string(), init_ty));
    locals.push((v.to_string(), Ty::Bv(64)));
    let body_ty = tc(body, cx, locals);
    locals.pop();
    locals.pop();
    expect(body_ty?, init_ty, "fold body")?;
    Ok(init_ty)
}

pub fn tc_call(
    name: &str,
    args: &[Expr],
    cx: &CheckCtx,
    locals: &mut Vec<(String, Ty)>,
) -> Option<Result<Ty, String>> {
    let n = args.len();
    let arity = |k: usize| -> Result<(), String> {
        if n == k { Ok(()) } else { Err(format!("{name} takes {k} arguments, got {n}")) }
    };
    let res = match name {
        "f16_to_f32" => arity(1)
            .and_then(|_| expect(tc(&args[0], cx, locals)?, Ty::Bv(16), "f16_to_f32"))
            .map(|_| Ty::Bv(32)),
        "f32_to_f16" => arity(1)
            .and_then(|_| expect(tc(&args[0], cx, locals)?, Ty::Bv(32), "f32_to_f16"))
            .map(|_| Ty::Bv(16)),
        "i32_to_f32" => arity(1)
            .and_then(|_| expect(tc(&args[0], cx, locals)?, Ty::Bv(32), "i32_to_f32"))
            .map(|_| Ty::Bv(32)),
        "f32_add" | "f32_mul" => arity(2)
            .and_then(|_| expect(tc(&args[0], cx, locals)?, Ty::Bv(32), name))
            .and_then(|_| expect(tc(&args[1], cx, locals)?, Ty::Bv(32), name))
            .map(|_| Ty::Bv(32)),
        "f32_close" => arity(3)
            .and_then(|_| expect(tc(&args[0], cx, locals)?, Ty::Bv(32), "f32_close"))
            .and_then(|_| expect(tc(&args[1], cx, locals)?, Ty::Bv(32), "f32_close"))
            .and_then(|_| expect(tc(&args[2], cx, locals)?, Ty::Bv(32), "f32_close"))
            .map(|_| Ty::Bool),
        _ => return None,
    };
    Some(res)
}

pub fn ev_fold(
    acc: &str,
    init: &Expr,
    v: &str,
    lo: &Expr,
    hi: &Expr,
    body: &Expr,
    cx: &EvalCtx,
    locals: &mut Vec<(String, Value)>,
    tr: &mut Trace,
) -> Result<Value, String> {
    let mut acc_val = ev(init, cx, locals, tr)?;
    let (_, lo) = bvs(&ev(lo, cx, locals, tr)?)?;
    let (_, hi) = bvs(&ev(hi, cx, locals, tr)?)?;
    if hi > lo && hi - lo > MAX_FORALL {
        return Err(format!("fold range {lo}..{hi} exceeds {MAX_FORALL}"));
    }
    let mut i = lo;
    while i < hi {
        locals.push((acc.to_string(), acc_val));
        locals.push((v.to_string(), Value::Bv(64, i)));
        let r = ev(body, cx, locals, &mut None);
        locals.pop();
        locals.pop();
        acc_val = r?;
        i += 1;
    }
    Ok(acc_val)
}

fn f16_bits_to_f32_bits(bits: u16) -> u32 {
    let sign = ((bits >> 15) as u32) << 31;
    let exp = ((bits >> 10) & 0x1f) as u32;
    let frac = (bits & 0x3ff) as u32;
    if exp == 0 {
        if frac == 0 {
            sign
        } else {
            let mut m = frac;
            let mut e: u32 = 127 - 14;
            while (m & 0x400) == 0 {
                m <<= 1;
                e -= 1;
            }
            sign | (e << 23) | ((m & 0x3ff) << 13)
        }
    } else if exp == 31 {
        if frac == 0 {
            sign | 0x7f80_0000
        } else {
            sign | 0x7fc0_0000 | (frac << 13)
        }
    } else {
        sign | ((exp + (127 - 15)) << 23) | (frac << 13)
    }
}

/// AArch64 `FCVT` single to half with FPCR.DN = 0, FZ16 = 0 and round to nearest, ties to even (NEON
/// `fcvtn`): a NaN keeps its sign and the top 9 payload bits and is quietened; overflow is infinity;
/// subnormal results are kept.
fn f32_bits_to_f16_bits(bits: u32) -> u16 {
    let f = f32::from_bits(bits);
    let sign = ((bits >> 16) & 0x8000) as u16;
    if f.is_nan() {
        return sign | 0x7e00 | ((bits >> 13) & 0x3ff) as u16;
    }
    let a = f.abs() as f64;
    if a >= 65520.0 {
        return sign | 0x7c00;
    }
    // Quantum 2^(e - 10), e the exponent of `a` but at least -14; the rounded significand q is in 0..=2048 and
    // (e + 14) * 1024 + q is the encoding (q = 2048 carries into the exponent). The scaling is exact in f64.
    let e = ((a.to_bits() >> 52) as i32 - 1023).max(-14);
    let q = (a * 2f64.powi(10 - e)).round_ties_even() as u16;
    sign | ((e + 14) as u16 * 1024 + q)
}

/// The NaN a two-operand f32 operation returns, by the AArch64 rules with FPCR.DN=0 (`FPProcessNaNs`):
/// a signalling operand first, then a quiet one, each returned quietened; a NaN made from non-NaN
/// operands is the default NaN. Host CPU NaN bits are never exposed.
fn f32_nan_rules(x: u32, y: u32, r: u32) -> u32 {
    const QUIET: u32 = 0x0040_0000;
    let nan = |b: u32| f32::from_bits(b).is_nan();
    let snan = |b: u32| nan(b) && b & QUIET == 0;
    if snan(x) || (nan(x) && !snan(y)) {
        x | QUIET
    } else if nan(y) {
        y | QUIET
    } else if nan(r) {
        0x7fc0_0000
    } else {
        r
    }
}

fn f32_bits_close(a_bits: u32, b_bits: u32, tol_bits: u32) -> bool {
    let a = f32::from_bits(a_bits);
    let b = f32::from_bits(b_bits);
    let tol = f32::from_bits(tol_bits);
    if tol.is_nan() || tol < 0.0 || a.is_nan() || b.is_nan() {
        return false;
    }
    if a.is_infinite() || b.is_infinite() {
        return a == b;
    }
    let diff = (a as f64 - b as f64).abs();
    let scale = 1.0f64.max((a as f64).abs()).max((b as f64).abs());
    diff <= (tol as f64) * scale
}

pub fn call(name: &str, a: &[Value]) -> Option<Result<Value, String>> {
    let res = match name {
        "f16_to_f32" => bvs(&a[0]).map(|(_, x)| Value::Bv(32, f16_bits_to_f32_bits(x as u16) as u64)),
        "f32_to_f16" => bvs(&a[0]).map(|(_, x)| Value::Bv(16, f32_bits_to_f16_bits(x as u32) as u64)),
        "i32_to_f32" => bvs(&a[0]).map(|(_, x)| Value::Bv(32, ((x as u32 as i32) as f32).to_bits() as u64)),
        "f32_add" | "f32_mul" => bvs(&a[0]).and_then(|(_, x)| {
            bvs(&a[1]).map(|(_, y)| {
                let (x, y) = (x as u32, y as u32);
                let (fx, fy) = (f32::from_bits(x), f32::from_bits(y));
                let r = if name == "f32_add" { fx + fy } else { fx * fy };
                Value::Bv(32, f32_nan_rules(x, y, r.to_bits()) as u64)
            })
        }),
        "f32_close" => bvs(&a[0]).and_then(|(_, x)| {
            bvs(&a[1]).and_then(|(_, y)| {
                bvs(&a[2]).map(|(_, t)| Value::Bool(f32_bits_close(x as u32, y as u32, t as u32)))
            })
        }),
        _ => return None,
    };
    Some(res)
}

#[cfg(test)]
mod tests {
    use super::{f16_bits_to_f32_bits, f32_bits_to_f16_bits};
    use crate::expr::{CheckCtx, EvalCtx, TypeEnv, ValEnv, Value, eval, parse, typecheck};
    use std::collections::BTreeMap;

    fn ev_str(src: &str, vars: &[(&str, Value)]) -> Value {
        let e = parse(src).unwrap();
        let env: ValEnv = vars.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        let tenv: TypeEnv = vars.iter().map(|(k, v)| (k.to_string(), v.ty())).collect();
        typecheck(&e, &CheckCtx { vars: &tenv, allow_addr: false, regions: &[] }).unwrap();
        eval(&e, &EvalCtx { vars: &env, region_addrs: &BTreeMap::new() }).unwrap()
    }

    #[test]
    fn fold_computes_ieee_crc32_and_checks_types() {
        let crc_expr = r#"~(fold crc = bv32(0xffffffff) for i in bv64(0)..len(buf): fold c = (crc ^ zext(buf[i], 32)) for bit in bv64(0)..bv64(8): ite((c & bv32(1)) == bv32(1), lshr(c, bv32(1)) ^ bv32(0xedb88320), lshr(c, bv32(1))))"#;
        assert_eq!(ev_str(crc_expr, &[("buf", Value::Bytes(b"123456789".to_vec()))]), Value::Bv(32, 0xcbf43926));
        assert_eq!(ev_str(crc_expr, &[("buf", Value::Bytes(Vec::new()))]), Value::Bv(32, 0x00000000));
        assert_eq!(ev_str("fold ok = true for i in bv64(0)..bv64(4): ok and ult(i, bv64(4))", &[]), Value::Bool(true));
        let tv = TypeEnv::new();
        let cx = CheckCtx { vars: &tv, allow_addr: false, regions: &[] };
        assert!(typecheck(&parse("fold acc = b\"\" for i in bv64(0)..bv64(2): acc").unwrap(), &cx).is_err());
        assert!(typecheck(&parse("fold acc = bv32(0) for i in bv64(0)..bv64(2): bv64(1)").unwrap(), &cx).is_err());
        assert!(typecheck(&parse("fold i = bv64(0) for i in bv64(0)..bv64(2): i").unwrap(), &cx).is_err());
    }

    #[test]
    fn ieee754_fp16_fp32_builtins() {
        assert_eq!(ev_str("f16_to_f32(bv16(0x3c00))", &[]), Value::Bv(32, 0x3f80_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0xbc00))", &[]), Value::Bv(32, 0xbf80_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0xc000))", &[]), Value::Bv(32, 0xc000_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0x0000))", &[]), Value::Bv(32, 0x0000_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0x8000))", &[]), Value::Bv(32, 0x8000_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0x7c00))", &[]), Value::Bv(32, 0x7f80_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0xfc00))", &[]), Value::Bv(32, 0xff80_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0x0001))", &[]), Value::Bv(32, 0x3380_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0x03ff))", &[]), Value::Bv(32, 0x387f_c000));
        assert_eq!(ev_str("f16_to_f32(bv16(0x0400))", &[]), Value::Bv(32, 0x3880_0000));
        assert_eq!(ev_str("f16_to_f32(bv16(0x7bff))", &[]), Value::Bv(32, 0x477f_e000));
        let Value::Bv(32, nan_bits) = ev_str("f16_to_f32(bv16(0x7e01))", &[]) else { panic!() };
        assert!(f32::from_bits(nan_bits as u32).is_nan());

        // f32_to_f16: exact values, ties to even (1 + 2^-11 -> 1, 1 + 3 * 2^-11 -> 1 + 2^-9), subnormals,
        // underflow to zero, overflow at 65520 (65519.996 still rounds to 65504), NaN payload and sign.
        for (f, h) in [(0x3f80_0000u32, 0x3c00u16), (0xc000_0000, 0xc000), (0x8000_0000, 0x8000), (0x3f80_1000, 0x3c00), (0x3f80_3000, 0x3c02),
            (0x3f80_1001, 0x3c01), (0x3380_0000, 0x0001), (0x3300_0000, 0x0000), (0x3300_0001, 0x0001), (0x387f_c000, 0x03ff), (0x3880_0000, 0x0400),
            (0x477f_e000, 0x7bff), (0x477f_efff, 0x7bff), (0x477f_f000, 0x7c00), (0xff80_0000, 0xfc00), (0x7f80_0001, 0x7e00), (0xffc1_2000, 0xfe09)] {
            assert_eq!(ev_str(&format!("f32_to_f16(bv32(0x{f:08x}))"), &[]), Value::Bv(16, h as u64), "0x{f:08x}");
        }
        // Every finite f16 survives the round trip.
        for h in (0..=0xffffu32).filter(|h| h & 0x7c00 != 0x7c00) {
            assert_eq!(f32_bits_to_f16_bits(f16_bits_to_f32_bits(h as u16)), h as u16);
        }
        assert_eq!(ev_str("i32_to_f32(bv32(0))", &[]), Value::Bv(32, 0.0f32.to_bits() as u64));
        assert_eq!(ev_str("i32_to_f32(bv32(42))", &[]), Value::Bv(32, 42.0f32.to_bits() as u64));
        assert_eq!(ev_str("i32_to_f32(bv32(-7))", &[]), Value::Bv(32, (-7.0f32).to_bits() as u64));

        let one = format!("bv32(0x{:08x})", 1.5f32.to_bits());
        let two = format!("bv32(0x{:08x})", (-2.25f32).to_bits());
        assert_eq!(ev_str(&format!("f32_add({one}, {two})"), &[]), Value::Bv(32, (1.5f32 + -2.25f32).to_bits() as u64));
        assert_eq!(ev_str(&format!("f32_mul({one}, {two})"), &[]), Value::Bv(32, (1.5f32 * -2.25f32).to_bits() as u64));
        assert_eq!(ev_str("f32_add(bv32(0x7f800000), bv32(0xff800000))", &[]), Value::Bv(32, 0x7fc0_0000));
        assert_eq!(ev_str("f32_mul(bv32(0x00000000), bv32(0x7f800000))", &[]), Value::Bv(32, 0x7fc0_0000));
        assert_eq!(ev_str("f32_add(bv32(0xffc00001), bv32(0x7f800001))", &[]), Value::Bv(32, 0x7fc0_0001));
        assert_eq!(ev_str("f32_mul(bv32(0xffc00001), bv32(0x3f800000))", &[]), Value::Bv(32, 0xffc0_0001));
        assert_eq!(ev_str("f32_add(bv32(0x3f800000), bv32(0x7f800002))", &[]), Value::Bv(32, 0x7fc0_0002));

        let tol = format!("bv32(0x{:08x})", 1e-4f32.to_bits());
        let a = format!("bv32(0x{:08x})", 100.0f32.to_bits());
        let b_near = format!("bv32(0x{:08x})", 100.005f32.to_bits());
        let b_far = format!("bv32(0x{:08x})", 100.05f32.to_bits());
        assert_eq!(ev_str(&format!("f32_close({a}, {b_near}, {tol})"), &[]), Value::Bool(true));
        assert_eq!(ev_str(&format!("f32_close({a}, {b_far}, {tol})"), &[]), Value::Bool(false));
        assert_eq!(ev_str(&format!("f32_close(bv32(0x7f800000), bv32(0x7f800000), {tol})"), &[]), Value::Bool(true));
        assert_eq!(ev_str(&format!("f32_close(bv32(0x7f800000), bv32(0xff800000), {tol})"), &[]), Value::Bool(false));
        assert_eq!(ev_str(&format!("f32_close(bv32(0x7fc00000), bv32(0x7fc00000), {tol})"), &[]), Value::Bool(false));

        let tv = TypeEnv::new();
        let cx = CheckCtx { vars: &tv, allow_addr: false, regions: &[] };
        assert!(typecheck(&parse("f16_to_f32(bv32(0))").unwrap(), &cx).is_err());
        assert!(typecheck(&parse("i32_to_f32(bv64(0))").unwrap(), &cx).is_err());
        assert!(typecheck(&parse("f32_to_f16(bv16(0))").unwrap(), &cx).is_err());
        assert!(typecheck(&parse("f32_add(bv32(0), bv16(0))").unwrap(), &cx).is_err());
        assert!(typecheck(&parse("f32_close(bv32(0), bv32(0), bv64(0))").unwrap(), &cx).is_err());
    }
}
