//! Bit-blasting of contract claims at one concrete case, for `mukoz consistency` (ADR-35).
//!
//! A claim is first reduced at the case: every subterm free of unknowns (`result.*`, `after.*`)
//! is evaluated by the expression evaluator, an `ite` with a known condition becomes the branch
//! the evaluator would take, and a `forall` with known bounds is unrolled. What remains is
//! encoded into CNF with Tseitin gates: bool and bit-vector logic exactly; everything else
//! (bytes, `*`, division, shifts by an unknown amount, `count`, `join`, an evaluation error, a
//! `forall` without known small bounds) becomes a fresh, unconstrained variable.
//!
//! The encoder is trusted in one direction only. If a claim evaluates to `Ok(v)` under some
//! values of the unknowns, then giving every gate its computed value and every fresh variable the
//! value of the subterm it replaces is a model of the claim's clauses in which its root literal
//! has the value `v`. So an unsatisfiable CNF means that no values of the unknowns make every
//! claim `Ok(true)`. A fresh variable loses precision, never a solution.

use crate::expr::{self, BinOp, CheckCtx, EvalCtx, Expr, Ty, TypeEnv, UnOp, ValEnv, Value};
use std::collections::BTreeMap;
use std::fmt::Write;

/// Encoder version; recorded in every certificate.
pub const ENCODER: &str = "mukoz-bitblast/1";

/// A DIMACS literal.
pub type Lit = i32;
/// Variable 1 is constant true: every CNF starts with the unit clause `1 0`.
pub const TRUE: Lit = 1;
pub const FALSE: Lit = -1;

/// Per case: clauses of all claims together, and nodes of the reduced claims.
pub const MAX_CLAUSES: usize = 200_000;
const MAX_RESIDUAL_NODES: usize = 1_000_000;
/// Per case: expression nodes evaluated while reducing (about 0.3 s). Known subterms are evaluated
/// eagerly, even in an `ite` branch the case does not take, so this bounds the encoding time.
pub const MAX_EVAL_STEPS: u64 = 10_000_000;
/// A `forall` with more iterations becomes a fresh variable.
const MAX_UNROLL: u64 = 4096;

pub struct Group {
    /// The claim reduced at the case (diagnostic only).
    pub residual: Expr,
    pub root: Lit,
    /// Gate definitions; the root is asserted by [`dimacs`].
    pub clauses: Vec<Vec<Lit>>,
    /// Whether a fresh variable stands for some subterm.
    pub abstracted: bool,
}

pub struct Encoded {
    pub vars: i32,
    /// One per claim, in the order given.
    pub groups: Vec<Group>,
    /// Bits, least significant first, of every bool / bit-vector unknown used; shared by all groups.
    pub unknowns: BTreeMap<String, Vec<Lit>>,
}

impl Encoded {
    /// Values of the unknowns under a model (`lit` gives each literal's value).
    pub fn decode(&self, lit: impl Fn(Lit) -> bool) -> ValEnv {
        let value = |bits: &Vec<Lit>| match bits.len() {
            1 => Value::Bool(lit(bits[0])),
            w => Value::Bv(w as u8, bits.iter().enumerate().map(|(i, l)| (lit(*l) as u64) << i).sum()),
        };
        self.unknowns.iter().map(|(k, b)| (k.clone(), value(b))).collect()
    }
}

/// Encode `claims` at the case whose `input.*` / `before.*` values are `known`; `types` is the
/// contract's post-execution type environment. Err means a size limit was exceeded.
pub fn encode(claims: &[&Expr], known: &ValEnv, types: &TypeEnv) -> Result<Encoded, String> {
    let mut b = Blaster { known, types: types.clone(), vars: 1, clauses: Vec::new(), total: 0, nodes: 0, holes: 0, abstracted: false, over: false, unknowns: BTreeMap::new() };
    let (groups, exhausted) = expr::with_step_budget(MAX_EVAL_STEPS, || {
        let mut groups = Vec::new();
        for e in claims {
            b.abstracted = false;
            let residual = b.reduce(e, &mut Vec::new());
            let root = b.enc(&residual).expect("a claim is bool")[0];
            groups.push(Group { residual, root, clauses: std::mem::take(&mut b.clauses), abstracted: b.abstracted });
        }
        groups
    });
    if b.over || exhausted {
        return Err(format!("the claims at this case exceed {MAX_CLAUSES} clauses, {MAX_RESIDUAL_NODES} reduced nodes or {MAX_EVAL_STEPS} evaluation steps"));
    }
    Ok(Encoded { vars: b.vars, groups, unknowns: b.unknowns })
}

/// DIMACS text of the groups `which`, each with its root asserted.
pub fn dimacs(enc: &Encoded, which: &[usize]) -> String {
    let n = 1 + which.iter().map(|&i| enc.groups[i].clauses.len() + 1).sum::<usize>();
    let mut s = format!("p cnf {} {n}\n{TRUE} 0\n", enc.vars);
    for &i in which {
        let g = &enc.groups[i];
        for c in g.clauses.iter().chain([&vec![g.root]]) {
            for l in c {
                let _ = write!(s, "{l} ");
            }
            s.push_str("0\n");
        }
    }
    s
}

#[cfg(test)]
thread_local! {
    /// Mutation switch for the differential test: drop the propagate term of the adder's carry.
    pub(crate) static BREAK_CARRY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Blaster<'a> {
    known: &'a ValEnv,
    /// Post-execution types plus the fresh variables `?n` of the reduction.
    types: TypeEnv,
    vars: i32,
    clauses: Vec<Vec<Lit>>,
    total: usize,
    nodes: usize,
    holes: usize,
    abstracted: bool,
    over: bool,
    unknowns: BTreeMap<String, Vec<Lit>>,
}

fn conj(mut v: Vec<Expr>) -> Expr {
    match v.len() {
        0 => Expr::Lit(Value::Bool(true)),
        1 => v.pop().unwrap(),
        n => {
            let r = v.split_off(n / 2);
            Expr::Binary(BinOp::And, Box::new(conj(v)), Box::new(conj(r)))
        }
    }
}

impl Blaster<'_> {
    fn depends(&self, e: &Expr) -> bool {
        let mut p = Vec::new();
        crate::plan::collect_paths(e, &mut p);
        p.iter().any(|k| self.types.contains_key(k) && !self.known.contains_key(k))
    }

    fn eval(&self, e: &Expr, locals: &mut Vec<(String, Value)>) -> Result<Value, String> {
        expr::ev(e, &EvalCtx { vars: self.known, region_addrs: &BTreeMap::new() }, locals, &mut None)
    }

    fn ty(&self, e: &Expr, locals: &[(String, Value)]) -> Ty {
        let mut lt: Vec<(String, Ty)> = locals.iter().map(|(n, v)| (n.clone(), v.ty())).collect();
        expr::tc(e, &CheckCtx { vars: &self.types, allow_addr: false, regions: &[] }, &mut lt).expect("claims are type-checked when the contract is loaded")
    }

    /// A fresh variable `?n` standing for `e`.
    fn hole(&mut self, e: &Expr, locals: &[(String, Value)]) -> Expr {
        let ty = self.ty(e, locals);
        self.holes += 1;
        let name = format!("?{}", self.holes);
        self.types.insert(name.clone(), ty);
        Expr::Path(vec![name])
    }

    fn known_bv(&self, e: &Expr, locals: &mut Vec<(String, Value)>) -> Option<u64> {
        match self.depends(e) {
            false => match self.eval(e, locals) {
                Ok(Value::Bv(_, n)) => Some(n),
                _ => None,
            },
            true => None,
        }
    }

    fn reduce(&mut self, e: &Expr, locals: &mut Vec<(String, Value)>) -> Expr {
        self.nodes += 1;
        self.over |= self.nodes > MAX_RESIDUAL_NODES;
        if !self.depends(e) {
            if matches!(e, Expr::Int(_)) {
                return e.clone();
            }
            // Bytes are never encoded exactly (their parent gets a fresh variable either way), and
            // a copy at every occurrence would make the residual's size unbounded.
            return match self.eval(e, locals) {
                Ok(Value::Bytes(_)) | Err(_) => self.hole(e, locals),
                Ok(v) => Expr::Lit(v),
            };
        }
        if self.over {
            return self.hole(e, locals);
        }
        let mut r = |s: &mut Self, x: &Expr| Box::new(s.reduce(x, locals));
        match e {
            Expr::Path(_) => e.clone(),
            Expr::Unary(op, a) => Expr::Unary(*op, r(self, a)),
            Expr::Binary(op, a, b) => Expr::Binary(*op, r(self, a), r(self, b)),
            Expr::Index(a, b) => Expr::Index(r(self, a), r(self, b)),
            Expr::Call(n, a) if n == "ite" => match *r(self, &a[0]) {
                Expr::Lit(Value::Bool(c)) => *r(self, &a[if c { 1 } else { 2 }]),
                c => Expr::Call(n.clone(), vec![c, *r(self, &a[1]), *r(self, &a[2])]),
            },
            Expr::Call(n, a) => Expr::Call(n.clone(), a.iter().map(|x| *r(self, x)).collect()),
            Expr::Forall(v, lo, hi, body) => match (self.known_bv(lo, locals), self.known_bv(hi, locals)) {
                (Some(lo), Some(hi)) if hi.saturating_sub(lo) <= MAX_UNROLL => {
                    let mut parts = Vec::new();
                    for i in lo..hi {
                        locals.push((v.clone(), Value::Bv(64, i)));
                        parts.push(self.reduce(body, locals));
                        locals.pop();
                    }
                    conj(parts)
                }
                _ => self.hole(e, locals),
            },
            _ => self.hole(e, locals),
        }
    }

    fn var(&mut self) -> Lit {
        self.vars += 1;
        self.vars
    }

    fn clause(&mut self, c: Vec<Lit>) {
        if self.total >= MAX_CLAUSES {
            self.over = true;
            return;
        }
        self.total += 1;
        self.clauses.push(c);
    }

    fn and(&mut self, a: Lit, b: Lit) -> Lit {
        if a == FALSE || b == FALSE {
            return FALSE;
        }
        if a == TRUE {
            return b;
        }
        if b == TRUE {
            return a;
        }
        let o = self.var();
        self.clause(vec![-o, a]);
        self.clause(vec![-o, b]);
        self.clause(vec![o, -a, -b]);
        o
    }

    fn or(&mut self, a: Lit, b: Lit) -> Lit {
        -self.and(-a, -b)
    }

    fn xor(&mut self, a: Lit, b: Lit) -> Lit {
        match (a, b) {
            (FALSE, x) | (x, FALSE) => x,
            (TRUE, x) | (x, TRUE) => -x,
            _ => {
                let o = self.var();
                self.clause(vec![-o, a, b]);
                self.clause(vec![-o, -a, -b]);
                self.clause(vec![o, -a, b]);
                self.clause(vec![o, a, -b]);
                o
            }
        }
    }

    fn mux(&mut self, c: Lit, t: Lit, f: Lit) -> Lit {
        match c {
            TRUE => t,
            FALSE => f,
            _ => {
                let o = self.var();
                self.clause(vec![-c, -t, o]);
                self.clause(vec![-c, t, -o]);
                self.clause(vec![c, -f, o]);
                self.clause(vec![c, f, -o]);
                o
            }
        }
    }

    fn eq(&mut self, x: &[Lit], y: &[Lit]) -> Lit {
        let mut r = TRUE;
        for (a, b) in x.iter().zip(y) {
            let d = self.xor(*a, *b);
            r = self.and(r, -d);
        }
        r
    }

    /// Ripple-carry `x + y + c`: the sum and the carry out.
    fn add(&mut self, x: &[Lit], y: &[Lit], mut c: Lit) -> (Vec<Lit>, Lit) {
        let mut s = Vec::with_capacity(x.len());
        for (a, b) in x.iter().zip(y) {
            let t = self.xor(*a, *b);
            s.push(self.xor(t, c));
            let g = self.and(*a, *b);
            let p = self.and(c, t);
            c = self.or(g, p);
            #[cfg(test)]
            if BREAK_CARRY.with(|m| m.get()) {
                c = g;
            }
        }
        (s, c)
    }

    /// `x <u y`: no carry out of `x + ~y + 1`.
    fn ult(&mut self, x: &[Lit], y: &[Lit]) -> Lit {
        let ny: Vec<Lit> = y.iter().map(|l| -l).collect();
        -self.add(x, &ny, TRUE).1
    }

    /// Bits of a bool / bit-vector node; None for a bytes node.
    fn enc(&mut self, e: &Expr) -> Option<Vec<Lit>> {
        match self.exact(e) {
            Some(b) => Some(b),
            None => {
                let w = match self.ty(e, &[]) {
                    Ty::Bool => 1,
                    Ty::Bv(w) => w,
                    Ty::Bytes => return None,
                };
                self.abstracted = true;
                Some((0..w).map(|_| self.var()).collect())
            }
        }
    }

    /// The exact encoding, or None when `e` (or an operand) is not encoded exactly.
    fn exact(&mut self, e: &Expr) -> Option<Vec<Lit>> {
        Some(match e {
            Expr::Lit(Value::Bool(b)) => vec![if *b { TRUE } else { FALSE }],
            Expr::Lit(Value::Bv(w, x)) => (0..*w).map(|i| if x >> i & 1 == 1 { TRUE } else { FALSE }).collect(),
            Expr::Path(p) if !p[0].starts_with('?') => {
                let k = p.join(".");
                let w = match self.types[&k] {
                    Ty::Bool => 1,
                    Ty::Bv(w) => w,
                    Ty::Bytes => return None,
                };
                if let Some(b) = self.unknowns.get(&k) {
                    return Some(b.clone());
                }
                let b: Vec<Lit> = (0..w).map(|_| self.var()).collect();
                self.unknowns.insert(k, b.clone());
                b
            }
            Expr::Unary(UnOp::Not, a) => vec![-self.enc(a)?[0]],
            Expr::Unary(UnOp::BitNot, a) => self.enc(a)?.iter().map(|l| -l).collect(),
            Expr::Binary(op, a, b) if *op != BinOp::Mul => {
                let (x, y) = (self.enc(a)?, self.enc(b)?);
                let bitwise = |s: &mut Self, f: fn(&mut Self, Lit, Lit) -> Lit| x.iter().zip(&y).map(|(p, q)| f(s, *p, *q)).collect();
                match op {
                    BinOp::Or | BinOp::BitOr => bitwise(self, Self::or),
                    BinOp::And | BinOp::BitAnd => bitwise(self, Self::and),
                    BinOp::BitXor => bitwise(self, Self::xor),
                    BinOp::Eq => vec![self.eq(&x, &y)],
                    BinOp::Ne => vec![-self.eq(&x, &y)],
                    BinOp::Add => self.add(&x, &y, FALSE).0,
                    _ => {
                        let ny: Vec<Lit> = y.iter().map(|l| -l).collect();
                        self.add(&x, &ny, TRUE).0
                    }
                }
            }
            Expr::Call(n, a) => match n.as_str() {
                "ite" => {
                    let c = self.enc(&a[0])?[0];
                    let (t, f) = (self.enc(&a[1])?, self.enc(&a[2])?);
                    t.iter().zip(&f).map(|(t, f)| self.mux(c, *t, *f)).collect()
                }
                "ult" | "ugt" | "ule" | "uge" | "slt" | "sgt" | "sle" | "sge" => {
                    let (mut x, mut y) = (self.enc(&a[0])?, self.enc(&a[1])?);
                    if n.starts_with('s') {
                        // Signed order is unsigned order with the sign bits flipped.
                        let m = x.len() - 1;
                        x[m] = -x[m];
                        y[m] = -y[m];
                    }
                    vec![match &n[1..] {
                        "lt" => self.ult(&x, &y),
                        "gt" => self.ult(&y, &x),
                        "le" => -self.ult(&y, &x),
                        _ => -self.ult(&x, &y),
                    }]
                }
                "shl" | "lshr" | "ashr" => {
                    let Expr::Lit(Value::Bv(_, s)) = a[1] else { return None };
                    let x = self.enc(&a[0])?;
                    let w = x.len();
                    let s = s.min(w as u64) as usize;
                    let fill = if n == "ashr" { x[w - 1] } else { FALSE };
                    (0..w)
                        .map(|i| match n.as_str() {
                            "shl" if i >= s => x[i - s],
                            "shl" => FALSE,
                            _ if i + s < w => x[i + s],
                            _ => fill,
                        })
                        .collect()
                }
                "zext" | "sext" => {
                    let Expr::Int(to) = a[1] else { return None };
                    let mut x = self.enc(&a[0])?;
                    let fill = if n == "sext" { x[x.len() - 1] } else { FALSE };
                    x.resize(to as usize, fill);
                    x
                }
                "extract" => {
                    let (Expr::Int(hi), Expr::Int(lo)) = (&a[1], &a[2]) else { return None };
                    self.enc(&a[0])?[*lo as usize..=*hi as usize].to_vec()
                }
                _ => return None,
            },
            _ => return None,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::plan::SplitMix64;

    const WIDTHS: [u8; 4] = [8, 16, 32, 64];

    /// Random claims. `wild` adds operators that are not encoded exactly (`*`, division, shifts by
    /// an unknown amount) and `forall` bounds that depend on unknowns.
    pub(crate) struct Gen(SplitMix64, bool);

    impl Gen {
        pub(crate) fn new(seed: u64, wild: bool) -> Self {
            Gen(SplitMix64::new(seed), wild)
        }
        fn pick(&mut self, n: u64) -> u64 {
            self.0.below(n)
        }
        fn value(&mut self, w: u8) -> u64 {
            let m = expr::mask(w);
            let v = [0, 1, m, m >> 1, (m >> 1) + 1, 2, self.0.next(), self.0.next()][self.pick(8) as usize];
            v & m
        }
        fn lit(&mut self, w: u8) -> String {
            format!("bv{w}(0x{:x})", self.value(w))
        }
        /// A random bit-vector expression of width `w` over the exactly encoded operators.
        fn bv(&mut self, w: u8, d: u32, local: bool) -> String {
            if d == 0 || self.pick(10) < 2 {
                return match self.pick(if local && w == 64 { 4 } else { 3 }) {
                    0 => format!("result.{}{w}", ["a", "b"][self.pick(2) as usize]),
                    1 => format!("input.k{w}"),
                    2 => self.lit(w),
                    _ => "i".into(),
                };
            }
            let x = |g: &mut Self| g.bv(w, d - 1, local);
            if self.1 && self.pick(4) == 0 {
                let op = ["udiv", "urem", "sdiv", "srem", "shl", "lshr", "ashr"][self.pick(7) as usize];
                return match self.pick(2) {
                    0 => format!("({} * {})", x(self), x(self)),
                    _ => format!("{op}({}, {})", x(self), x(self)),
                };
            }
            match self.pick(13) {
                0 => format!("({} & {})", x(self), x(self)),
                1 => format!("({} | {})", x(self), x(self)),
                2 => format!("({} ^ {})", x(self), x(self)),
                3 => format!("~{}", x(self)),
                4 => format!("({} + {})", x(self), x(self)),
                5 => format!("({} - {})", x(self), x(self)),
                6 => format!("ite({}, {}, {})", self.bool(d - 1, local), x(self), x(self)),
                7..=9 => {
                    let op = ["shl", "lshr", "ashr"][self.pick(3) as usize];
                    let s = self.pick(w as u64 + 2);
                    format!("{op}({}, bv{w}({s}))", x(self))
                }
                10 | 11 if w > 8 => {
                    let from = WIDTHS[self.pick(WIDTHS.iter().position(|v| *v == w).unwrap() as u64) as usize];
                    format!("{}({}, {w})", ["zext", "sext"][self.pick(2) as usize], self.bv(from, d - 1, local))
                }
                12 if w < 64 => {
                    let from = WIDTHS[3 - self.pick(3 - WIDTHS.iter().position(|v| *v == w).unwrap() as u64) as usize];
                    let lo = self.pick((from - w) as u64 + 1);
                    format!("extract({}, {}, {lo})", self.bv(from, d - 1, local), lo + w as u64 - 1)
                }
                _ => x(self),
            }
        }
        /// A `forall` bound: a literal, a value of a known input, or (wild) of an unknown; at most 7.
        fn bound(&mut self) -> String {
            match self.pick(if self.1 { 3 } else { 2 }) {
                0 => format!("bv64({})", self.pick(5)),
                1 => format!("(zext(input.k{}, 64) & bv64(7))", WIDTHS[self.pick(3) as usize]),
                _ => format!("(zext(result.a{}, 64) & bv64(7))", WIDTHS[self.pick(3) as usize]),
            }
        }
        pub(crate) fn bool(&mut self, d: u32, local: bool) -> String {
            if d == 0 || self.pick(10) < 2 {
                return ["result.p", "input.q", "true", "false"][self.pick(4) as usize].into();
            }
            let w = WIDTHS[self.pick(4) as usize];
            match self.pick(10) {
                0 => format!("({} and {})", self.bool(d - 1, local), self.bool(d - 1, local)),
                1 => format!("({} or {})", self.bool(d - 1, local), self.bool(d - 1, local)),
                2 => format!("not {}", self.bool(d - 1, local)),
                3 => format!("({} == {})", self.bv(w, d - 1, local), self.bv(w, d - 1, local)),
                4 => format!("({} != {})", self.bv(w, d - 1, local), self.bv(w, d - 1, local)),
                5 | 6 => {
                    let op = ["ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"][self.pick(8) as usize];
                    format!("{op}({}, {})", self.bv(w, d - 1, local), self.bv(w, d - 1, local))
                }
                7 => format!("ite({}, {}, {})", self.bool(d - 1, local), self.bool(d - 1, local), self.bool(d - 1, local)),
                8 => format!("(({}) {} ({}))", self.bool(d - 1, local), ["==", "!="][self.pick(2) as usize], self.bool(d - 1, local)),
                _ => format!("(forall i in {}..{}: {})", self.bound(), self.bound(), self.bool(d - 1, true)),
            }
        }
    }

    pub(crate) fn types() -> TypeEnv {
        let mut t = TypeEnv::new();
        for w in WIDTHS {
            for n in ["result.a", "result.b", "input.k"] {
                t.insert(format!("{n}{w}"), Ty::Bv(w));
            }
        }
        t.insert("result.p".into(), Ty::Bool);
        t.insert("input.q".into(), Ty::Bool);
        t
    }

    /// Unit propagation from the given literals over full gate definitions: the value of every
    /// literal it reaches, or None on a conflict.
    pub(crate) fn propagate(vars: i32, clauses: &[Vec<Lit>], given: &[Lit]) -> Option<Vec<i8>> {
        let mut val = vec![0i8; vars as usize + 1];
        for l in given {
            val[l.unsigned_abs() as usize] = l.signum() as i8;
        }
        let get = |val: &[i8], l: Lit| val[l.unsigned_abs() as usize] * l.signum() as i8;
        loop {
            let mut changed = false;
            for c in clauses {
                if c.iter().any(|l| get(&val, *l) == 1) {
                    continue;
                }
                let open: Vec<Lit> = c.iter().copied().filter(|l| get(&val, *l) == 0).collect();
                match open.len() {
                    0 => return None,
                    1 => {
                        val[open[0].unsigned_abs() as usize] = open[0].signum() as i8;
                        changed = true;
                    }
                    _ => {}
                }
            }
            if !changed {
                return Some(val);
            }
        }
    }

    /// A parsed, type-checked random claim.
    pub(crate) fn claim(g: &mut Gen, types: &TypeEnv) -> Expr {
        let src = g.bool(4, false);
        let e = expr::parse(&src).unwrap_or_else(|m| panic!("{src}: {m}"));
        assert_eq!(expr::typecheck(&e, &CheckCtx { vars: types, allow_addr: false, regions: &[] }), Ok(Ty::Bool), "{src}");
        e
    }

    /// Random values of the inputs (`known`) of a case.
    pub(crate) fn known(g: &mut Gen) -> ValEnv {
        let mut known: ValEnv = WIDTHS.iter().map(|&w| (format!("input.k{w}"), Value::Bv(w, g.value(w)))).collect();
        known.insert("input.q".into(), Value::Bool(g.pick(2) == 1));
        known
    }

    /// Random values of the unknowns: the full environment, and the literals giving the values of
    /// the unknowns' bits in `enc` (with `TRUE`).
    pub(crate) fn assign(g: &mut Gen, known: &ValEnv, types: &TypeEnv, enc: &Encoded) -> (ValEnv, Vec<Lit>) {
        let mut env = known.clone();
        let mut given = vec![TRUE];
        for (k, ty) in types.iter().filter(|(k, _)| !known.contains_key(*k)) {
            let v = match ty {
                Ty::Bv(w) => Value::Bv(*w, g.value(*w)),
                _ => Value::Bool(g.pick(2) == 1),
            };
            if let Some(bits) = enc.unknowns.get(k) {
                let x = match v {
                    Value::Bv(_, x) => x,
                    _ => (v == Value::Bool(true)) as u64,
                };
                given.extend(bits.iter().enumerate().map(|(i, l)| if x >> i & 1 == 1 { *l } else { -*l }));
            }
            env.insert(k.clone(), v);
        }
        (env, given)
    }

    /// Queries of 1 to 3 random claims encoded together (sharing unknowns) and random values of the
    /// unknowns: the number of (claim, values) pairs on which the encoding, over the clauses of
    /// that claim alone or of the whole query, disagrees with `expr::eval` (or is not exact).
    fn differential(queries: usize, assignments: usize, seed: u64) -> usize {
        let mut g = Gen::new(seed, false);
        let types = types();
        let mut bad = 0;
        for _ in 0..queries {
            let claims: Vec<Expr> = (0..=g.pick(3)).map(|_| claim(&mut g, &types)).collect();
            let known = known(&mut g);
            let enc = encode(&claims.iter().collect::<Vec<_>>(), &known, &types).unwrap();
            let all: Vec<Vec<Lit>> = enc.groups.iter().flat_map(|grp| grp.clauses.iter().cloned()).collect();
            for _ in 0..assignments {
                let (env, given) = assign(&mut g, &known, &types, &enc);
                for (e, grp) in claims.iter().zip(&enc.groups) {
                    let want = Some(match expr::eval(e, &EvalCtx { vars: &env, region_addrs: &BTreeMap::new() }).unwrap() {
                        Value::Bool(true) => 1,
                        _ => -1,
                    });
                    let root = |clauses: &[Vec<Lit>]| propagate(enc.vars, clauses, &given).map(|val| val[grp.root.unsigned_abs() as usize] * grp.root.signum() as i8);
                    if grp.abstracted || root(&grp.clauses) != want || root(&all) != want {
                        bad += 1;
                    }
                }
            }
        }
        bad
    }

    #[test]
    fn encoding_agrees_with_the_evaluator_on_random_claims() {
        assert_eq!(differential(600, 16, 20_261_212), 0);
    }

    /// The differential test is not vacuous: an adder without carry propagation is caught.
    #[test]
    fn differential_test_catches_a_broken_adder() {
        BREAK_CARRY.with(|m| m.set(true));
        let bad = differential(600, 16, 20_261_212);
        BREAK_CARRY.with(|m| m.set(false));
        assert!(bad > 0, "the mutant adder went unnoticed");
    }

    /// A known subterm in a branch the case does not take is still evaluated; that is bounded.
    #[test]
    fn eager_evaluation_is_bounded() {
        let e = expr::parse("ite(result.p, (forall i in bv64(0)..bv64(65536): forall j in bv64(0)..bv64(1024): ule(i, j) or ugt(i, j)), true)").unwrap();
        let err = encode(&[&e], &ValEnv::new(), &types()).err().expect("the step budget is exceeded");
        assert!(err.contains("evaluation steps"), "{err}");
    }

    /// A known bytes value becomes a fresh variable, not a copy in the residual at every occurrence.
    #[test]
    fn known_bytes_are_not_copied_into_the_residual() {
        let mut types = types();
        types.insert("input.buf".into(), Ty::Bytes);
        let known: ValEnv = [("input.buf".to_string(), Value::Bytes(vec![0xab; 1024]))].into();
        let e = expr::parse("forall i in bv64(0)..bv64(64): ite(result.p, input.buf, input.buf) == input.buf").unwrap();
        let enc = encode(&[&e], &known, &types).unwrap();
        let residual = enc.groups[0].residual.to_string();
        assert!(enc.groups[0].abstracted && residual.len() < 64 * 200, "{} bytes of residual", residual.len());
    }
}
