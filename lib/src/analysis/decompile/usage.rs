use super::*;

impl<'a> Decomp<'a> {
    pub(super) fn collectTempsExpr(&self, e: &Expr, out: &mut HashSet<String>) {
        match e {
            Expr::Reg(n) => {
                if self.tempNames.contains(n) {
                    out.insert(n.clone());
                }
            }
            Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => self.collectTempsExpr(a, out),
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => {
                self.collectTempsExpr(a, out);
                self.collectTempsExpr(b, out);
            }
            Expr::Cond(a, b, c) => {
                self.collectTempsExpr(a, out);
                self.collectTempsExpr(b, out);
                self.collectTempsExpr(c, out);
            }
            Expr::Call(_, args) => {
                for a in args {
                    self.collectTempsExpr(a, out);
                }
            }
            Expr::CallIndirect(target, args) => {
                self.collectTempsExpr(target, out);
                for a in args {
                    self.collectTempsExpr(a, out);
                }
            }
            _ => {}
        }
    }

    pub(super) fn collectTempsStmt(&self, s: &Stmt, out: &mut HashSet<String>) {
        match s {
            Stmt::Assign(lv, e) => {
                if let LVal::Mem(m, _) = lv {
                    self.collectTempsExpr(m, out);
                }

                self.collectTempsExpr(e, out);
            }
            Stmt::Call(_, args) => {
                for a in args {
                    self.collectTempsExpr(a, out);
                }
            }
            Stmt::CallIndirect(target, args) => {
                self.collectTempsExpr(target, out);
                for a in args {
                    self.collectTempsExpr(a, out);
                }
            }
            Stmt::Return(Some(e)) => self.collectTempsExpr(e, out),
            Stmt::If(c, inner) => {
                self.collectTempsExpr(c, out);
                for s in inner {
                    self.collectTempsStmt(s, out);
                }
            }
            _ => {}
        }
    }

    pub(super) fn collectLocalsExpr(&self, e: &Expr, out: &mut HashSet<i64>) {
        match e {
            Expr::Local(c) | Expr::StackArg(c) => {
                if *c < 0 || !self.isArgCoord(*c) {
                    out.insert(*c);
                }
            }
            Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => self.collectLocalsExpr(a, out),
            Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => {
                self.collectLocalsExpr(a, out);
                self.collectLocalsExpr(b, out);
            }
            Expr::Cond(a, b, c) => {
                self.collectLocalsExpr(a, out);
                self.collectLocalsExpr(b, out);
                self.collectLocalsExpr(c, out);
            }
            Expr::Call(_, args) => {
                for a in args {
                    self.collectLocalsExpr(a, out);
                }
            }
            Expr::CallIndirect(target, args) => {
                self.collectLocalsExpr(target, out);
                for a in args {
                    self.collectLocalsExpr(a, out);
                }
            }
            _ => {}
        }
    }

    pub(super) fn collectLocalsStmt(&self, s: &Stmt, out: &mut HashSet<i64>) {
        match s {
            Stmt::Assign(lv, e) => {
                match lv {
                    LVal::Frame(c) => {
                        if *c < 0 || !self.isArgCoord(*c) {
                            out.insert(*c);
                        }
                    }
                    LVal::Mem(m, _) => self.collectLocalsExpr(m, out),
                    _ => {}
                }

                self.collectLocalsExpr(e, out);
            }
            Stmt::Call(_, args) => {
                for a in args {
                    self.collectLocalsExpr(a, out);
                }
            }
            Stmt::CallIndirect(target, args) => {
                self.collectLocalsExpr(target, out);
                for a in args {
                    self.collectLocalsExpr(a, out);
                }
            }
            Stmt::Return(Some(e)) => self.collectLocalsExpr(e, out),
            Stmt::If(c, inner) => {
                self.collectLocalsExpr(c, out);
                for s in inner {
                    self.collectLocalsStmt(s, out);
                }
            }
            _ => {}
        }
    }

    pub(super) fn collectAllTemps(&self, stmtsOut: &[Vec<TrackedStmt>], terms: &[Term], out: &mut HashSet<String>) {
        for stmts in stmtsOut {
            for s in stmts {
                self.collectTempsStmt(&s.stmt, out);
            }
        }

        for t in terms {
            match t {
                Term::Cond(e, _, _) => self.collectTempsExpr(e, out),
                Term::Switch(e, _, _) => self.collectTempsExpr(e, out),
                _ => {}
            }
        }
    }

    pub(super) fn cleanupDeadVec(&self, list: &mut Vec<TrackedStmt>, used: &HashSet<String>) -> bool {
        let mut changed = false;

        for t in list.iter_mut() {
            if let Stmt::If(_, inner) = &mut t.stmt {
                if self.cleanupDeadPlain(inner, used) {
                    changed = true;
                }
            }
        }

        for t in list.iter_mut() {
            if let Stmt::Assign(LVal::Named(n), rhs) = &t.stmt {
                if self.tempNames.contains(n) && !used.contains(n) {
                    match rhs {
                        Expr::Call(cn, args) => {
                            let (cn, args) = (cn.clone(), args.clone());
                            t.stmt = Stmt::Call(cn, args);
                            changed = true;
                        }
                        Expr::CallIndirect(target, args) => {
                            let (target, args) = (target.clone(), args.clone());
                            t.stmt = Stmt::CallIndirect(target, args);
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
        }

        let names = &self.tempNames;
        let before = list.len();
        list.retain(|t| !matches!(&t.stmt, Stmt::Assign(LVal::Named(n), _) if names.contains(n) && !used.contains(n)));
        changed || list.len() != before
    }

    pub(super) fn cleanupDeadPlain(&self, list: &mut Vec<Stmt>, used: &HashSet<String>) -> bool {
        let mut changed = false;

        for s in list.iter_mut() {
            if let Stmt::If(_, inner) = s {
                if self.cleanupDeadPlain(inner, used) {
                    changed = true;
                }
            }

            if let Stmt::Assign(LVal::Named(n), rhs) = s {
                if self.tempNames.contains(n) && !used.contains(n) {
                    match rhs {
                        Expr::Call(cn, args) => {
                            let (cn, args) = (cn.clone(), args.clone());
                            *s = Stmt::Call(cn, args);
                            changed = true;
                        }
                        Expr::CallIndirect(target, args) => {
                            let (target, args) = (target.clone(), args.clone());
                            *s = Stmt::CallIndirect(target, args);
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
        }

        let before = list.len();
        list.retain(|s| !matches!(s, Stmt::Assign(LVal::Named(n), _) if self.tempNames.contains(n) && !used.contains(n)));
        changed || list.len() != before
    }

    pub(super) fn cleanupDeadEdge(&self, edge: &mut [HashMap<usize, Vec<TrackedStmt>>], used: &HashSet<String>) -> bool {
        let mut changed = false;
        let names = &self.tempNames;

        for map in edge.iter_mut() {
            for list in map.values_mut() {
                for t in list.iter_mut() {
                    if let Stmt::Assign(LVal::Named(n), rhs) = &t.stmt {
                        if names.contains(n) && !used.contains(n) {
                            match rhs {
                                Expr::Call(cn, args) => {
                                    let (cn, args) = (cn.clone(), args.clone());
                                    t.stmt = Stmt::Call(cn, args);
                                    changed = true;
                                }
                                Expr::CallIndirect(target, args) => {
                                    let (target, args) = (target.clone(), args.clone());
                                    t.stmt = Stmt::CallIndirect(target, args);
                                    changed = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }

                let before = list.len();
                list.retain(|t| !matches!(&t.stmt, Stmt::Assign(LVal::Named(n), _) if names.contains(n) && !used.contains(n)));

                if list.len() != before {
                    changed = true;
                }
            }

            let before = map.len();
            map.retain(|_, list| !list.is_empty());

            if map.len() != before {
                changed = true;
            }
        }

        changed
    }

    pub(super) fn collectEdgeTemps(&self, edge: &[HashMap<usize, Vec<TrackedStmt>>], out: &mut HashSet<String>) {
        for map in edge {
            for list in map.values() {
                for s in list {
                    self.collectTempsStmt(&s.stmt, out);
                }
            }
        }
    }

    pub(super) fn inlineTemps(&mut self, stmtsOut: &mut Vec<Vec<TrackedStmt>>, edgeOut: &[HashMap<usize, Vec<TrackedStmt>>], terms: &mut Vec<Term>, edgeTemps: &HashSet<String>) -> bool {
        let tempNames = &self.tempNames;
        let mut assignCount: HashMap<String, usize> = HashMap::new();
        let mut topAssign: HashMap<String, (usize, usize)> = HashMap::new();
        let mut topPure: HashMap<String, bool> = HashMap::new();

        for (bi, list) in stmtsOut.iter().enumerate() {
            for (si, t) in list.iter().enumerate() {
                countAssignsStmt(&t.stmt, &tempNames, &mut assignCount);

                if let Stmt::Assign(LVal::Named(n), rhs) = &t.stmt {
                    if tempNames.contains(n) {
                        topAssign.insert(n.clone(), (bi, si));
                        topPure.insert(n.clone(), pureExpr(rhs));
                    }
                }
            }
        }

        let mut useCount: HashMap<String, usize> = HashMap::new();

        for list in stmtsOut.iter() {
            for s in list {
                countUsesStmt(&s.stmt, &tempNames, &mut useCount);
            }
        }

        for t in terms.iter() {
            match t {
                Term::Cond(e, _, _) => countUsesExpr(e, &tempNames, &mut useCount),
                Term::Switch(e, _, _) => countUsesExpr(e, &tempNames, &mut useCount),
                _ => {}
            }
        }

        for map in edgeOut {
            for list in map.values() {
                for s in list {
                    countUsesStmt(&s.stmt, &tempNames, &mut useCount);
                }
            }
        }

        let mut changed = false;

        for bi in 0..stmtsOut.len() {
            let mut idx = 0usize;

            while idx < stmtsOut[bi].len() {
                let cand = match &stmtsOut[bi][idx].stmt {
                    Stmt::Assign(LVal::Named(n), rhs) => {
                        if tempNames.contains(n) && !edgeTemps.contains(n) && assignCount.get(n).copied().unwrap_or(0) == 1 && topAssign.get(n) == Some(&(bi, idx)) {
                            Some((n.clone(), rhs.clone(), topPure.get(n).copied().unwrap_or(false)))
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                let Some((n, rhs, pure)) = cand else {
                    idx += 1;
                    continue;
                };
                let totalUses = useCount.get(&n).copied().unwrap_or(0);

                if totalUses == 0 || (!pure && totalUses != 1) || (pure && totalUses > 64) {
                    idx += 1;
                    continue;
                }
                let mut usesHere = 0usize;

                for s in &stmtsOut[bi][idx + 1..] {
                    countUsesStmtName(&s.stmt, &n, &mut usesHere);
                }

                match &terms[bi] {
                    Term::Cond(e, _, _) | Term::Switch(e, _, _) => countUsesExprName(e, &n, &mut usesHere),
                    _ => {}
                }

                if usesHere == 0 {
                    idx += 1;
                    continue;
                }
                let srcAddrs = stmtsOut[bi][idx].addrs.clone();
                let mut folded = false;

                if pure {
                    let nodes = Decomp::exprNodes(&rhs, 48);
                    let limit = if usesHere <= 1 { 24 } else if usesHere == 2 { 10 } else { 4 };

                    if nodes > limit || nodes.saturating_mul(usesHere) > 64 {
                        idx += 1;
                        continue;
                    }

                    if totalUses != usesHere || rhsClobbered(&rhs, &stmtsOut[bi][idx + 1..]) {
                        idx += 1;
                        continue;
                    }
                    for t in stmtsOut[bi][idx + 1..].iter_mut() {
                        let before = t.stmt.clone();
                        substStmt(&mut t.stmt, &n, &rhs);

                        if t.stmt != before {
                            t.mergeAddrs(&srcAddrs);
                        }
                    }

                    match &mut terms[bi] {
                        Term::Cond(e, _, _) | Term::Switch(e, _, _) => *e = substExpr(e, &n, &rhs),
                        _ => {}
                    }

                    folded = true;
                } else if usesHere == 1 && totalUses == 1 && idx + 1 < stmtsOut[bi].len() {
                    let before = stmtsOut[bi][idx + 1].stmt.clone();
                    let direct = matches!(&before, Stmt::Assign(_, e) if *e == Expr::Reg(n.clone()));

                    if direct {
                        if let Stmt::Assign(_, e) = &mut stmtsOut[bi][idx + 1].stmt {
                            *e = rhs.clone();
                        }

                        stmtsOut[bi][idx + 1].mergeAddrs(&srcAddrs);
                        folded = true;
                    }
                }

                if !folded {
                    idx += 1;
                    continue;
                }

                stmtsOut[bi].remove(idx);
                changed = true;
            }
        }

        changed
    }

    pub(super) fn markLiveTemps(&self, e: &Expr, live: &mut HashSet<String>, queue: &mut Vec<String>) {
        let mut used = HashSet::new();

        self.collectTempsExpr(e, &mut used);
        for n in used {
            if live.insert(n.clone()) {
                queue.push(n);
            }
        }
    }

    pub(super) fn scanLiveStmt<'s>(&self, s: &'s Stmt, live: &mut HashSet<String>, queue: &mut Vec<String>, defs: &mut HashMap<String, Vec<&'s Expr>>) {
        match s {
            Stmt::Assign(LVal::Named(n), rhs) if self.tempNames.contains(n) => {
                defs.entry(n.clone()).or_default().push(rhs);
                match rhs {
                    Expr::Call(_, args) => {
                        for a in args {
                            self.markLiveTemps(a, live, queue);
                        }
                    }
                    Expr::CallIndirect(target, args) => {
                        self.markLiveTemps(target, live, queue);
                        for a in args {
                            self.markLiveTemps(a, live, queue);
                        }
                    }
                    _ => {}
                }
            }
            Stmt::Assign(lv, e) => {
                if let LVal::Mem(m, _) = lv {
                    self.markLiveTemps(m, live, queue);
                }
                self.markLiveTemps(e, live, queue);
            }
            Stmt::Call(_, args) => {
                for a in args {
                    self.markLiveTemps(a, live, queue);
                }
            }
            Stmt::CallIndirect(target, args) => {
                self.markLiveTemps(target, live, queue);
                for a in args {
                    self.markLiveTemps(a, live, queue);
                }
            }
            Stmt::Return(Some(e)) => self.markLiveTemps(e, live, queue),
            Stmt::If(c, inner) => {
                self.markLiveTemps(c, live, queue);
                for s in inner {
                    self.scanLiveStmt(s, live, queue, defs);
                }
            }
            _ => {}
        }
    }

    pub(super) fn computeLiveTemps<'s>(&self, stmtsOut: &'s [Vec<TrackedStmt>], edgeOut: &'s [HashMap<usize, Vec<TrackedStmt>>], terms: &[Term]) -> HashSet<String> {
        let mut live: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = Vec::new();
        let mut defs: HashMap<String, Vec<&'s Expr>> = HashMap::new();

        for stmts in stmtsOut {
            for s in stmts {
                self.scanLiveStmt(&s.stmt, &mut live, &mut queue, &mut defs);
            }
        }
        for map in edgeOut {
            for list in map.values() {
                for s in list {
                    self.scanLiveStmt(&s.stmt, &mut live, &mut queue, &mut defs);
                }
            }
        }
        for t in terms {
            match t {
                Term::Cond(e, _, _) | Term::Switch(e, _, _) => self.markLiveTemps(e, &mut live, &mut queue),
                _ => {}
            }
        }

        while let Some(n) = queue.pop() {
            if let Some(list) = defs.get(&n) {
                for rhs in list {
                    self.markLiveTemps(rhs, &mut live, &mut queue);
                }
            }
        }

        live
    }

}

#[derive(Default)]
pub(super) struct RhsDeps {
    regs: HashSet<String>,
    frames: HashSet<i64>,
    stackArgs: HashSet<i64>,
    globals: HashSet<u64>,
    memory: bool,
}

impl RhsDeps {
    fn hasMemory(&self) -> bool {
        self.memory || !self.frames.is_empty() || !self.stackArgs.is_empty() || !self.globals.is_empty()
    }
}

pub(super) fn collectRhsDeps(e: &Expr, d: &mut RhsDeps) {
    match e {
        Expr::Reg(n) => { d.regs.insert(n.clone()); }
        Expr::Local(c) => { d.frames.insert(*c); }
        Expr::StackArg(c) => { d.stackArgs.insert(*c); }
        Expr::Global(a) | Expr::Str(a) => { d.globals.insert(*a); }
        Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => {
            if matches!(e, Expr::Deref(_, _)) { d.memory = true; }
            collectRhsDeps(a, d);
        }
        Expr::Div(_, a, b) | Expr::Mod(_, a, b) => {
            d.memory = true;
            collectRhsDeps(a, d);
            collectRhsDeps(b, d);
        }
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => {
            collectRhsDeps(a, d);
            collectRhsDeps(b, d);
        }
        Expr::Cond(a, b, c) => {
            collectRhsDeps(a, d);
            collectRhsDeps(b, d);
            collectRhsDeps(c, d);
        }
        Expr::Call(_, args) => {
            d.memory = true;
            for a in args { collectRhsDeps(a, d); }
        }
        Expr::CallIndirect(target, args) => {
            d.memory = true;
            collectRhsDeps(target, d);
            for a in args { collectRhsDeps(a, d); }
        }
        _ => {}
    }
}

pub(super) fn exprHasCall(e: &Expr) -> bool {
    match e {
        Expr::Call(name, args) if name == "movd" || name == "movq" => args.iter().any(exprHasCall),
        Expr::Call(_, _) | Expr::CallIndirect(_, _) => true,
        Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => exprHasCall(a),
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => exprHasCall(a) || exprHasCall(b),
        Expr::Cond(a, b, c) => exprHasCall(a) || exprHasCall(b) || exprHasCall(c),
        _ => false,
    }
}

pub(super) fn stmtClobbersRhs(s: &Stmt, d: &RhsDeps) -> bool {
    match s {
        Stmt::Assign(lv, e) => {
            let rhsCall = exprHasCall(e) && d.hasMemory();
            match lv {
                LVal::Named(n) => d.regs.contains(n) || rhsCall,
                LVal::Frame(c) => d.frames.contains(c) || (exprHasCall(e) && d.hasMemory()),
                LVal::Global(a) => d.globals.contains(a) || rhsCall,
                LVal::Mem(m, _) => d.hasMemory() || exprHasCall(m) || exprHasCall(e),
            }
        }
        Stmt::Call(_, args) => d.hasMemory() || args.iter().any(exprHasCall),
        Stmt::CallIndirect(target, args) => d.hasMemory() || exprHasCall(target) || args.iter().any(exprHasCall),
        Stmt::Return(Some(e)) => exprHasCall(e) && d.hasMemory(),
        Stmt::If(c, inner) => (exprHasCall(c) && d.hasMemory()) || inner.iter().any(|x| stmtClobbersRhs(x, d)),
        Stmt::Opaque(_) => d.hasMemory(),
        _ => false,
    }
}

pub(super) fn rhsClobbered(rhs: &Expr, stmts: &[TrackedStmt]) -> bool {
    let mut deps = RhsDeps::default();
    collectRhsDeps(rhs, &mut deps);
    if deps.regs.is_empty() && !deps.hasMemory() { return false; }
    stmts.iter().any(|t| stmtClobbersRhs(&t.stmt, &deps))
}

pub(super) fn pureExpr(e: &Expr) -> bool {
    match e {
        Expr::Deref(_, _) | Expr::Div(_, _, _) | Expr::Mod(_, _, _) | Expr::CallIndirect(_, _) => false,
        Expr::Call(name, args) if name == "movd" || name == "movq" => args.iter().all(pureExpr),
        Expr::Call(_, _) => false,
        Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpMem(a) => pureExpr(a),
        Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => pureExpr(a),
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => pureExpr(a) && pureExpr(b),
        Expr::Cond(a, b, c) => pureExpr(a) && pureExpr(b) && pureExpr(c),
        _ => true,
    }
}

pub(super) fn repeatableExpr(e: &Expr) -> bool {
    match e {
        Expr::Deref(addr, _) => pureExpr(addr),
        Expr::Trunc(_, a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Neg(a) | Expr::BitNot(a) | Expr::Not(a) => repeatableExpr(a),
        _ => pureExpr(e),
    }
}

pub(super) fn substExpr(e: &Expr, name: &str, repl: &Expr) -> Expr {
    match e {
        Expr::Reg(n) if n == name => repl.clone(),
        Expr::Deref(a, s) => Expr::Deref(Box::new(substExpr(a, name, repl)), *s),
        Expr::FpMem(a) => Expr::FpMem(Box::new(substExpr(a, name, repl))),
        Expr::Not(a) => Expr::Not(Box::new(substExpr(a, name, repl))),
        Expr::BitNot(a) => Expr::BitNot(Box::new(substExpr(a, name, repl))),
        Expr::FpBin(op, w, a, b) => Expr::FpBin(*op, *w, Box::new(substExpr(a, name, repl)), Box::new(substExpr(b, name, repl))),
        Expr::FpUn(op, w, a) => Expr::FpUn(*op, *w, Box::new(substExpr(a, name, repl))),
        Expr::FpConv(w, a) => Expr::FpConv(*w, Box::new(substExpr(a, name, repl))),
        Expr::FpFromInt { fp_w, int_w, signed, inner } => Expr::FpFromInt { fp_w: *fp_w, int_w: *int_w, signed: *signed, inner: Box::new(substExpr(inner, name, repl)) },
        Expr::FpToInt { int_w, signed, trunc, inner } => Expr::FpToInt { int_w: *int_w, signed: *signed, trunc: *trunc, inner: Box::new(substExpr(inner, name, repl)) },
        Expr::FpConst(w, b) => Expr::FpConst(*w, *b),
        Expr::Neg(a) => Expr::Neg(Box::new(substExpr(a, name, repl))),
        Expr::Zx(a) => Expr::Zx(Box::new(substExpr(a, name, repl))),
        Expr::Sx(a) => Expr::Sx(Box::new(substExpr(a, name, repl))),
        Expr::Trunc(w, a) => Decomp::mkTrunc(*w, substExpr(a, name, repl)),
        Expr::Add(a, b) => Decomp::mkAdd(substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Sub(a, b) => Decomp::mkSub(substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Mul(a, b) => Decomp::mkMul(substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Div(s, a, b) => Expr::Div(*s, Box::new(substExpr(a, name, repl)), Box::new(substExpr(b, name, repl))),
        Expr::Mod(s, a, b) => Expr::Mod(*s, Box::new(substExpr(a, name, repl)), Box::new(substExpr(b, name, repl))),
        Expr::And(a, b) => Decomp::mkAnd(substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Or(a, b) => Decomp::mkOr(substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Xor(a, b) => Decomp::mkXor(substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Shl(a, b) => Decomp::mkShift(Expr::Shl, substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Shr(a, b) => Decomp::mkShift(Expr::Shr, substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Sar(a, b) => Decomp::mkShift(Expr::Sar, substExpr(a, name, repl), substExpr(b, name, repl)),
        Expr::Rol(a, b) => Expr::Rol(Box::new(substExpr(a, name, repl)), Box::new(substExpr(b, name, repl))),
        Expr::Ror(a, b) => Expr::Ror(Box::new(substExpr(a, name, repl)), Box::new(substExpr(b, name, repl))),
        Expr::Cmp(op, a, b) => Expr::Cmp(op, Box::new(substExpr(a, name, repl)), Box::new(substExpr(b, name, repl))),
        Expr::Cond(a, b, c) => Decomp::mkCond(substExpr(a, name, repl), substExpr(b, name, repl), substExpr(c, name, repl)),
        Expr::Call(n, args) => Expr::Call(n.clone(), args.iter().map(|a| substExpr(a, name, repl)).collect()),
        Expr::CallIndirect(target, args) => Expr::CallIndirect(
            Box::new(substExpr(target, name, repl)),
            args.iter().map(|a| substExpr(a, name, repl)).collect(),
        ),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(n: &str) -> Expr { Expr::Reg(n.into()) }
    fn c(v: u64) -> Expr { Expr::Const(v) }

    #[test]
    fn subst_folds_repeated_scaled_add() {
        let e = Expr::Add(Box::new(reg("t")), Box::new(Expr::Mul(Box::new(reg("t")), Box::new(c(2)))));
        let r = substExpr(&e, "t", &reg("x"));
        assert_eq!(r, Expr::Mul(Box::new(reg("x")), Box::new(c(3))), "{:?}", r);
        let e2 = Expr::Add(
            Box::new(Expr::Mul(Box::new(reg("t")), Box::new(c(2)))),
            Box::new(Expr::Mul(Box::new(reg("t")), Box::new(c(4)))),
        );
        let r2 = substExpr(&e2, "t", &reg("x"));
        assert_eq!(r2, Expr::Mul(Box::new(reg("x")), Box::new(c(6))), "{:?}", r2);
    }

    #[test]
    fn subst_does_not_duplicate_side_effects() {
        let load = Expr::Deref(Box::new(reg("p")), 4);
        let e = Expr::Add(Box::new(reg("t")), Box::new(Expr::Mul(Box::new(reg("t")), Box::new(c(2)))));
        let r = substExpr(&e, "t", &load);
        assert!(matches!(r, Expr::Add(_, _)), "{:?}", r);
    }

    #[test]
    fn subst_folds_boolean_condition_select() {
        let cond = Expr::Cmp("<", Box::new(reg("a")), Box::new(reg("b")));
        let boolCond = Expr::Cond(Box::new(cond.clone()), Box::new(c(1)), Box::new(c(0)));
        let sel = Expr::Cond(Box::new(reg("t")), Box::new(c(7)), Box::new(c(9)));
        let r = substExpr(&sel, "t", &boolCond);
        assert_eq!(r, Expr::Cond(Box::new(cond), Box::new(c(7)), Box::new(c(9))), "{:?}", r);
        let neg = Expr::Cond(Box::new(reg("t")), Box::new(c(9)), Box::new(c(7)));
        let rn = substExpr(&neg, "t", &boolCond);
        assert!(matches!(rn, Expr::Cond(_, _, _)), "{:?}", rn);
    }

    #[test]
    fn subst_folds_static_select() {
        let e = Expr::Cond(Box::new(c(1)), Box::new(c(4)), Box::new(c(5)));
        let r = substExpr(&e, "unused", &reg("x"));
        assert_eq!(r, c(4));
    }

    #[test]
    fn pure_and_call_detection() {
        let load = Expr::Deref(Box::new(reg("p")), 8);
        let call = Expr::Call("f".into(), vec![reg("a")]);
        assert!(!pureExpr(&load));
        assert!(!pureExpr(&call));
        assert!(pureExpr(&Expr::Add(Box::new(reg("a")), Box::new(c(1)))));
        assert!(exprHasCall(&Expr::Add(Box::new(call.clone()), Box::new(c(1)))));
        assert!(!exprHasCall(&load));
    }

    #[test]
    fn count_uses_tracks_nested_expressions() {
        let temps: HashSet<String> = ["t1".to_string(), "t2".to_string()].into_iter().collect();
        let e = Expr::Add(
            Box::new(Expr::Trunc(4, Box::new(reg("t1")))),
            Box::new(Expr::Cond(Box::new(reg("t2")), Box::new(reg("t1")), Box::new(c(0)))),
        );
        let mut out = HashMap::new();
        countUsesExpr(&e, &temps, &mut out);
        assert_eq!(out.get("t1"), Some(&2));
        assert_eq!(out.get("t2"), Some(&1));
    }
}

pub(super) fn substStmt(s: &mut Stmt, name: &str, repl: &Expr) {
    match s {
        Stmt::Assign(LVal::Mem(m, _), e) => {
            *m = substExpr(m, name, repl);
            *e = substExpr(e, name, repl);
        }
        Stmt::Assign(_, e) => *e = substExpr(e, name, repl),
        Stmt::Call(_, args) => {
            for a in args.iter_mut() {
                *a = substExpr(a, name, repl);
            }
        }
        Stmt::CallIndirect(target, args) => {
            **target = substExpr(target, name, repl);
            for a in args.iter_mut() {
                *a = substExpr(a, name, repl);
            }
        }
        Stmt::Return(Some(e)) => *e = substExpr(e, name, repl),
        Stmt::If(c, inner) => {
            *c = substExpr(c, name, repl);
            for s in inner {
                substStmt(s, name, repl);
            }
        }
        _ => {}
    }
}

pub(super) fn countAssignsStmt(s: &Stmt, temps: &HashSet<String>, out: &mut HashMap<String, usize>) {
    match s {
        Stmt::Assign(LVal::Named(n), _) if temps.contains(n) => {
            *out.entry(n.clone()).or_default() += 1;
        }
        Stmt::If(_, inner) => {
            for x in inner {
                countAssignsStmt(x, temps, out);
            }
        }
        _ => {}
    }
}

pub(super) fn countUsesExpr(e: &Expr, temps: &HashSet<String>, out: &mut HashMap<String, usize>) {
    match e {
        Expr::Reg(n) if temps.contains(n) => {
            *out.entry(n.clone()).or_default() += 1;
        }
        Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => countUsesExpr(a, temps, out),
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => {
            countUsesExpr(a, temps, out);
            countUsesExpr(b, temps, out);
        }
        Expr::Cond(a, b, c) => {
            countUsesExpr(a, temps, out);
            countUsesExpr(b, temps, out);
            countUsesExpr(c, temps, out);
        }
        Expr::Call(_, args) => {
            for a in args {
                countUsesExpr(a, temps, out);
            }
        }
        Expr::CallIndirect(target, args) => {
            countUsesExpr(target, temps, out);
            for a in args {
                countUsesExpr(a, temps, out);
            }
        }
        _ => {}
    }
}

pub(super) fn countUsesStmt(s: &Stmt, temps: &HashSet<String>, out: &mut HashMap<String, usize>) {
    match s {
        Stmt::Assign(LVal::Mem(m, _), e) => {
            countUsesExpr(m, temps, out);
            countUsesExpr(e, temps, out);
        }
        Stmt::Assign(_, e) => countUsesExpr(e, temps, out),
        Stmt::Call(_, args) => {
            for a in args {
                countUsesExpr(a, temps, out);
            }
        }
        Stmt::CallIndirect(target, args) => {
            countUsesExpr(target, temps, out);
            for a in args {
                countUsesExpr(a, temps, out);
            }
        }
        Stmt::Return(Some(e)) => countUsesExpr(e, temps, out),
        Stmt::If(c, inner) => {
            countUsesExpr(c, temps, out);
            for s in inner {
                countUsesStmt(s, temps, out);
            }
        }
        _ => {}
    }
}

pub(super) fn countUsesExprName(e: &Expr, name: &str, out: &mut usize) {
    match e {
        Expr::Reg(n) if n == name => *out += 1,
        Expr::Deref(a, _) | Expr::FpMem(a) | Expr::Not(a) | Expr::BitNot(a) | Expr::Neg(a) | Expr::Zx(a) | Expr::Sx(a) | Expr::Trunc(_, a) | Expr::FpUn(_, _, a) | Expr::FpConv(_, a) | Expr::FpFromInt { inner: a, .. } | Expr::FpToInt { inner: a, .. } => countUsesExprName(a, name, out),
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) | Expr::Div(_, a, b) | Expr::Mod(_, a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) | Expr::Shl(a, b) | Expr::Shr(a, b) | Expr::Sar(a, b) | Expr::Rol(a, b) | Expr::Ror(a, b) | Expr::Cmp(_, a, b) | Expr::FpBin(_, _, a, b) => {
            countUsesExprName(a, name, out);
            countUsesExprName(b, name, out);
        }
        Expr::Cond(a, b, c) => {
            countUsesExprName(a, name, out);
            countUsesExprName(b, name, out);
            countUsesExprName(c, name, out);
        }
        Expr::Call(_, args) => {
            for a in args {
                countUsesExprName(a, name, out);
            }
        }
        Expr::CallIndirect(target, args) => {
            countUsesExprName(target, name, out);
            for a in args {
                countUsesExprName(a, name, out);
            }
        }
        _ => {}
    }
}

pub(super) fn countUsesStmtName(s: &Stmt, name: &str, out: &mut usize) {
    match s {
        Stmt::Assign(LVal::Mem(m, _), e) => {
            countUsesExprName(m, name, out);
            countUsesExprName(e, name, out);
        }
        Stmt::Assign(_, e) => countUsesExprName(e, name, out),
        Stmt::Call(_, args) => {
            for a in args {
                countUsesExprName(a, name, out);
            }
        }
        Stmt::CallIndirect(target, args) => {
            countUsesExprName(target, name, out);
            for a in args {
                countUsesExprName(a, name, out);
            }
        }
        Stmt::Return(Some(e)) => countUsesExprName(e, name, out),
        Stmt::If(c, inner) => {
            countUsesExprName(c, name, out);
            for s in inner {
                countUsesStmtName(s, name, out);
            }
        }
        _ => {}
    }
}

