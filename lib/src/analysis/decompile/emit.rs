use super::*;
use super::usage::{countUsesExprName, pureExpr};
use std::cell::RefCell;

thread_local! {
    static SWITCH_OUTER_LOOPS: RefCell<Vec<usize>> = RefCell::new(Vec::new());
}

struct SwitchScope;

impl SwitchScope {
    fn enter(outer_loop: Option<usize>) -> Self {
        SWITCH_OUTER_LOOPS.with(|s| s.borrow_mut().push(outer_loop.unwrap_or(usize::MAX)));
        SwitchScope
    }
}

impl Drop for SwitchScope {
    fn drop(&mut self) {
        SWITCH_OUTER_LOOPS.with(|s| {
            s.borrow_mut().pop();
        });
    }
}

fn loop_exit_break_allowed(li: usize) -> bool {
    SWITCH_OUTER_LOOPS.with(|s| s.borrow().last().map(|&outer| outer != li).unwrap_or(true))
}

const MAX_LINEAR_SWITCH_CASES: usize = 256;

#[derive(Clone)]
pub(super) struct LoopInfo {
    pub(super) header: usize,
    pub(super) body: HashSet<usize>,
    pub(super) latches: Vec<usize>,
    pub(super) exits: Vec<usize>,
    pub(super) exit: Option<usize>,
}

pub(super) fn computeLoops(terms: &[Term], n: usize) -> Vec<LoopInfo> {
    if n == 0 {
        return Vec::new();
    }

    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];

    for i in 0..n {
        match &terms[i] {
            Term::Jump(t) => {
                if *t < n {
                    succ[i].push(*t);
                }
            }
            Term::Cond(_, t, f) => {
                if let Some(x) = t {
                    if *x < n && !succ[i].contains(x) {
                        succ[i].push(*x);
                    }
                }
                if let Some(x) = f {
                    if *x < n && !succ[i].contains(x) {
                        succ[i].push(*x);
                    }
                }
            }
            Term::Switch(_, cases, d) => {
                for &(_, x) in cases {
                    if x < n && !succ[i].contains(&x) {
                        succ[i].push(x);
                    }
                }
                if let Some(x) = d {
                    if *x < n && !succ[i].contains(x) {
                        succ[i].push(*x);
                    }
                }
            }
            _ => {}
        }
    }

    for (i, list) in succ.iter().enumerate() {
        for &s in list {
            if !preds[s].contains(&i) {
                preds[s].push(i);
            }
        }
    }

    let dom = super::graph::dominators(n, 0, &succ, &preds);
    let mut groups: Vec<(usize, Vec<usize>)> = Vec::new();

    for u in 0..n {
        if !dom.reach[u] {
            continue;
        }

        for &v in &succ[u] {
            if v < n && dom.reach[v] && dom.dominates(v, u) {
                match groups.iter_mut().find(|(h, _)| *h == v) {
                    Some(entry) => {
                        if !entry.1.contains(&u) {
                            entry.1.push(u);
                        }
                    }
                    None => groups.push((v, vec![u])),
                }
            }
        }
    }

    let mut out: Vec<LoopInfo> = Vec::new();

    for (header, latches) in groups {
        let mut body: HashSet<usize> = HashSet::new();
        body.insert(header);

        for &latch in &latches {
            if body.contains(&latch) {
                continue;
            }

            body.insert(latch);
            let mut st = vec![latch];

            while let Some(x) = st.pop() {
                for &p in &preds[x] {
                    if p < n && dom.reach[p] && p != header && !body.contains(&p) {
                        body.insert(p);
                        st.push(p);
                    }
                }
            }
        }

        let mut exits: Vec<usize> = Vec::new();

        for &b in &body {
            for &s in &succ[b] {
                if !body.contains(&s) && !exits.contains(&s) {
                    exits.push(s);
                }
            }
        }

        exits.sort();
        exits.dedup();
        let exit = if exits.len() == 1 { exits.first().copied() } else { None };
        out.push(LoopInfo { header, body, latches, exits, exit });
    }

    out.sort_by_key(|l| l.body.len());
    out
}

pub(super) struct PseudoEmit<'a, 'b> {
    pub(super) d: &'a mut Decomp<'b>,
    pub(super) stmts: &'a [Vec<TrackedStmt>],
    pub(super) terms: &'a [Term],
    pub(super) edges: &'a [HashMap<usize, Vec<TrackedStmt>>],
    pub(super) ipdom: &'a [Option<usize>],
    pub(super) visited: Vec<bool>,
    pub(super) loops: Vec<LoopInfo>,
    pub(super) loopAt: HashMap<usize, usize>,
    pub(super) loopDone: Vec<bool>,
    pub(super) activeLoops: Vec<usize>,
    pub(super) steps: usize,
}

impl<'a, 'b> PseudoEmit<'a, 'b> {
    fn termAddr(&self, b: usize) -> Option<u64> {
        self.d.blockTermAddrs.get(b).copied().flatten().or_else(|| self.d.f.blocks.get(b).map(|x| x.start))
    }

    fn mkNode(&self, kind: &str, text: String, block: Option<usize>, addrs: &[u64]) -> PseudoStmt {
        let termA = block.and_then(|b| self.termAddr(b));
        let condKind = matches!(kind, "while" | "dowhile" | "for" | "switch");
        let mut addresses: Vec<u64> = Vec::new();

        if condKind {
            if let Some(b) = block {
                if let Some(condAddrs) = self.d.blockCondAddrs.get(b) {
                    for &x in condAddrs {
                        if !addresses.contains(&x) {
                            addresses.push(x);
                        }
                    }
                }
            }
        }
        if let Some(x) = termA {
            if !addresses.contains(&x) {
                addresses.push(x);
            }
        }
        for &x in addrs {
            if !addresses.contains(&x) {
                addresses.push(x);
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        let address = if condKind { addresses.first().copied().or(termA) } else { termA.or_else(|| addrs.first().copied()) };

        PseudoStmt {
            kind: kind.to_string(), text, address, addresses,
            block, blockStart: block.and_then(|b| self.d.f.blocks.get(b).map(|x| x.start)),
            ..Default::default()
        }
    }

    fn addBlockAddrs(&self, n: &mut PseudoStmt, blocks: &[usize]) {
        let mut addresses = n.addresses.clone();

        for &b in blocks {
            if let Some(condAddrs) = self.d.blockCondAddrs.get(b) {
                for &x in condAddrs {
                    if !addresses.contains(&x) {
                        addresses.push(x);
                    }
                }
            }
            if let Some(t) = self.termAddr(b) {
                if !addresses.contains(&t) {
                    addresses.push(t);
                }
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        if let Some(a) = addresses.first() {
            n.address = Some(*a);
        }
        n.addresses = addresses;
    }

    fn nodeFromStmt(&self, s: &Stmt, addr: Option<u64>, addrs: &[u64], block: usize) -> PseudoStmt {
        match s {
            Stmt::If(c, inner) => {
                let cond = self.d.pp(c, 0);
                let mut n = self.mkNode("if", format!("if ({})", cond), Some(block), addrs);

                n.address = addr.or(n.address);
                n.condition = Some(cond);
                n.children = inner.iter().map(|x| self.nodeFromStmt(x, addr, addrs, block)).collect();
                n
            }
            Stmt::Opaque(t) => {
                let mut n = self.mkNode("unsupported", t.clone(), Some(block), addrs);
                n.address = addr.or(n.address);
                n
            }
            _ => {
                let kind = match s {
                    Stmt::Assign(_, Expr::Call(..) | Expr::CallIndirect(..)) => "call",
                    Stmt::Assign(..) => "assign",
                    Stmt::Call(..) | Stmt::CallIndirect(..) => "call",
                    Stmt::Return(_) => "return",
                    _ => "stmt",
                };
                let mut n = self.mkNode(kind, self.d.stmtText(s), Some(block), addrs);

                n.address = addr.or(n.address);
                n
            }
        }
    }

    fn nodeFromTracked(&self, t: &TrackedStmt) -> PseudoStmt {
        let mut addrs = t.addrs.clone();

        if let Some(a) = t.addr {
            if !addrs.contains(&a) {
                addrs.insert(0, a);
            }
        }

        let mut n = self.nodeFromStmt(&t.stmt, t.addr, &addrs, t.block);

        n.block = Some(t.block);
        n.blockStart = self.d.f.blocks.get(t.block).map(|b| b.start);
        n
    }

    fn edgeNodes(&self, from: usize, to: usize) -> Vec<PseudoStmt> {
        let mut nodes = Vec::new();

        if let Some(list) = self.edges.get(from).and_then(|m| m.get(&to)) {
            for t in list {
                nodes.push(self.nodeFromTracked(t));
            }
        }

        nodes
    }

    fn hasEdge(&self, from: usize, to: Option<usize>) -> bool {
        to.map(|t| self.edges.get(from).and_then(|m| m.get(&t)).map(|v| !v.is_empty()).unwrap_or(false)).unwrap_or(false)
    }

    fn resolveGotoTarget(&self, target: usize) -> usize {
        let mut cur = target;
        let mut seen: HashSet<usize> = HashSet::new();

        for _ in 0..64 {
            if !seen.insert(cur) || cur >= self.terms.len() {
                break;
            }
            if !self.stmts.get(cur).map(|s| s.is_empty()).unwrap_or(false) {
                break;
            }
            let Term::Jump(next) = self.terms[cur] else { break; };
            if next == cur || next >= self.terms.len() {
                break;
            }
            if self.edges.get(cur).map(|m| !m.is_empty()).unwrap_or(false) {
                break;
            }
            cur = next;
        }
        cur
    }

    fn gotoNode(&self, target: usize, src: Option<usize>) -> PseudoStmt {
        let target = self.resolveGotoTarget(target);
        let start = self.d.f.blocks.get(target).map(|b| b.start).unwrap_or(0);
        let origin = src.or(Some(target));
        let mut n = self.mkNode("goto", format!("goto loc_{:x};", start), origin, &[]);

        n.targetBlock = Some(target);
        n.target = Some(start);
        n
    }

    fn hasExternalPred(&self, target: usize, tail: &[usize], body: &HashSet<usize>) -> bool {
        for (i, t) in self.terms.iter().enumerate() {
            if i == target || body.contains(&i) || tail.contains(&i) {
                continue;
            }
            let hits = match t {
                Term::Jump(x) => *x == target,
                Term::Cond(_, a, b) => *a == Some(target) || *b == Some(target),
                Term::Switch(_, cases, d) => cases.iter().any(|&(_, x)| x == target) || *d == Some(target),
                _ => false,
            };
            if hits {
                return true;
            }
        }
        false
    }

    fn exitInfo(&self, li: usize, start: usize) -> (usize, Vec<usize>) {
        if start >= self.terms.len() || start >= self.stmts.len() {
            return (start, Vec::new());
        }
        let Some(lp) = self.loops.get(li) else { return (start, Vec::new()); };
        let mut tail: Vec<usize> = Vec::new();
        let mut cur = start;
        let mut seen: HashSet<usize> = HashSet::new();

        for _ in 0..64 {
            if cur >= self.terms.len() || cur >= self.stmts.len() {
                break;
            }
            if lp.body.contains(&cur) || self.loopAt.contains_key(&cur) {
                break;
            }
            if self.visited.get(cur).copied().unwrap_or(false) || !seen.insert(cur) {
                break;
            }
            if self.hasExternalPred(cur, &tail, &lp.body) {
                break;
            }
            let Term::Jump(next) = self.terms[cur] else { break; };
            if next == cur || next >= self.terms.len() || lp.body.contains(&next) || self.loopAt.contains_key(&next) {
                break;
            }
            if self.visited.get(next).copied().unwrap_or(false) {
                break;
            }
            let pure = self.stmts[cur].is_empty() && !self.hasEdge(cur, Some(next));
            let inOtherActiveLoop = self.activeLoops.iter().any(|&other| {
                other != li && self.loops.get(other).map(|l| l.body.contains(&cur)).unwrap_or(false)
            });
            if inOtherActiveLoop && !pure {
                break;
            }
            tail.push(cur);
            cur = next;
        }
        (cur, tail)
    }

    fn headerExitTarget(&self, li: usize) -> Option<usize> {
        let lp = self.loops.get(li)?;
        match self.terms.get(lp.header)? {
            Term::Cond(_, t, f) => {
                let tOut = t.map(|x| x < self.terms.len() && !lp.body.contains(&x)).unwrap_or(false);
                let fOut = f.map(|x| x < self.terms.len() && !lp.body.contains(&x)).unwrap_or(false);
                if tOut && !fOut {
                    *t
                } else if fOut && !tOut {
                    *f
                } else {
                    None
                }
            }
            Term::Jump(t) if *t < self.terms.len() && !lp.body.contains(t) => Some(*t),
            _ => None,
        }
    }

    fn loopNormalJoin(&self, li: usize) -> Option<usize> {
        if let Some(e) = self.headerExitTarget(li) {
            let (join, _) = self.exitInfo(li, e);
            if join < self.terms.len() && !self.loops[li].body.contains(&join) {
                return Some(join);
            }
            return Some(e);
        }
        let lp = self.loops.get(li)?;
        let mut join: Option<usize> = None;
        for &e in &lp.exits {
            let (j, _) = self.exitInfo(li, e);
            match join {
                None => join = Some(j),
                Some(prev) if prev != j => return None,
                _ => {}
            }
        }
        join
    }

    fn exitTailIsPure(&self, li: usize, target: usize) -> bool {
        let (_, tail) = self.exitInfo(li, target);
        tail.iter().all(|&b| {
            self.stmts.get(b).map(|s| s.is_empty()).unwrap_or(true)
                && match self.terms.get(b) {
                    Some(Term::Jump(next)) => !self.hasEdge(b, Some(*next)),
                    _ => true,
                }
        })
    }

    fn allExitsJoin(&self, li: usize) -> Option<usize> {
        let lp = self.loops.get(li)?;
        let mut join: Option<usize> = None;
        for &e in &lp.exits {
            let (j, _) = self.exitInfo(li, e);
            match join {
                None => join = Some(j),
                Some(prev) if prev != j => return None,
                _ => {}
            }
        }
        join
    }

    fn exitBranchNodes(&self, li: usize, target: usize, normalJoin: Option<usize>, src: Option<usize>) -> Vec<PseudoStmt> {
        let mut nodes = src.map(|s| self.edgeNodes(s, target)).unwrap_or_default();
        let (join, tail) = self.exitInfo(li, target);
        let canBreak = self.allExitsJoin(li) == Some(join) && loop_exit_break_allowed(li);
        if normalJoin == Some(join) && canBreak {
            for &b in &tail {
                if let Some(list) = self.stmts.get(b) {
                    for st in list {
                        nodes.push(self.nodeFromTracked(st));
                    }
                }
                if let Some(Term::Jump(next)) = self.terms.get(b) {
                    nodes.extend(self.edgeNodes(b, *next));
                }
            }
            nodes.push(self.breakNode(src, Some(join)));
        } else if matches!(self.terms.get(join), Some(Term::Return)) {
            for &b in &tail {
                if let Some(list) = self.stmts.get(b) {
                    for st in list {
                        nodes.push(self.nodeFromTracked(st));
                    }
                }
                if let Some(Term::Jump(next)) = self.terms.get(b) {
                    nodes.extend(self.edgeNodes(b, *next));
                }
            }
            if let Some(list) = self.stmts.get(join) {
                for st in list {
                    nodes.push(self.nodeFromTracked(st));
                }
            }
        } else {
            nodes.push(self.gotoNode(target, src));
        }
        nodes
    }

    fn duplicateVisitedLinear(&self, start: usize, stops: &[usize]) -> Option<Vec<PseudoStmt>> {
        if start >= self.terms.len() || start >= self.stmts.len() {
            return None;
        }
        if self.stmts[start].iter().any(|t| matches!(t.stmt, Stmt::Opaque(_))) { return None; }
        if self.loopAt.contains_key(&start) || stops.contains(&start) {
            return None;
        }
        let mut out: Vec<PseudoStmt> = Vec::new();
        let mut b = start;
        let mut seen: HashSet<usize> = HashSet::new();

        for _ in 0..16 {
            if b >= self.terms.len() || b >= self.stmts.len() || !seen.insert(b) {
                return None;
            }
            if self.loopAt.contains_key(&b) || !self.visited.get(b).copied().unwrap_or(false) {
                return None;
            }
            if self.stmts[b].iter().any(|t| matches!(t.stmt, Stmt::Opaque(_))) { return None; }
            for st in &self.stmts[b] {
                out.push(self.nodeFromTracked(st));
            }
            match self.terms[b].clone() {
                Term::Return | Term::Stop => {
                    if out.is_empty() {
                        out.push(self.gotoNode(b, None));
                    }
                    return Some(out);
                }
                Term::Jump(next) => {
                    if next >= self.terms.len() {
                        return Some(out);
                    }
                    out.extend(self.edgeNodes(b, next));
                    if stops.contains(&next) {
                        return Some(out);
                    }
                    if self.loopAt.contains_key(&next) {
                        return None;
                    }
                    b = next;
                }
                _ => return None,
            }
        }
        None
    }

    fn breakNode(&self, block: Option<usize>, targetBlock: Option<usize>) -> PseudoStmt {
        let mut n = self.mkNode("break", "break;".to_string(), block, &[]);

        n.targetBlock = targetBlock;
        n.target = targetBlock.and_then(|b| self.d.f.blocks.get(b).map(|x| x.start));
        n
    }

    fn continueNode(&self, block: Option<usize>, targetBlock: Option<usize>) -> PseudoStmt {
        let mut n = self.mkNode("continue", "continue;".to_string(), block, &[]);

        n.targetBlock = targetBlock;
        n.target = targetBlock.and_then(|b| self.d.f.blocks.get(b).map(|x| x.start));
        n
    }

    fn returnNode(&self, block: Option<usize>) -> PseudoStmt {
        self.mkNode("return", "return;".to_string(), block, &[])
    }

    fn ifNode(&self, condText: &str, block: usize, children: Vec<PseudoStmt>, elseChildren: Vec<PseudoStmt>) -> PseudoStmt {
        let mut n = self.mkNode("if", format!("if ({})", condText), Some(block), &[]);

        self.addBlockAddrs(&mut n, &[block]);
        n.condition = Some(condText.to_string());
        n.children = children;
        n.elseChildren = elseChildren;
        n
    }

    fn duplicateVisitedGraph(&self, start: usize, stops: &[usize], depth: usize, stack: &mut HashSet<usize>, budget: &mut usize) -> Option<Vec<PseudoStmt>> {
        if depth > 8 || *budget == 0 || start >= self.terms.len() || start >= self.stmts.len() {
            return None;
        }
        if stops.contains(&start) || self.loopAt.contains_key(&start) || !self.visited.get(start).copied().unwrap_or(false) {
            return None;
        }
        if self.stmts[start].iter().any(|t| matches!(t.stmt, Stmt::Opaque(_))) { return None; }
        if !stack.insert(start) {
            return None;
        }
        *budget -= 1;
        let mut out: Vec<PseudoStmt> = self.stmts[start].iter().map(|t| self.nodeFromTracked(t)).collect();
        let result = match self.terms[start].clone() {
            Term::Return | Term::Stop => {
                if out.is_empty() {
                    out.push(self.gotoNode(start, None));
                }
                Some(out)
            }
            Term::Jump(next) => {
                if next >= self.terms.len() {
                    Some(out)
                } else {
                    out.extend(self.edgeNodes(start, next));
                    if stops.contains(&next) {
                        Some(out)
                    } else if let Some(mut tail) = self.duplicateVisitedGraph(next, stops, depth + 1, stack, budget) {
                        out.append(&mut tail);
                        Some(out)
                    } else {
                        None
                    }
                }
            }
            Term::Cond(cond, tOpt, fOpt) => {
                let buildArm = |succ: Option<usize>, stack: &mut HashSet<usize>, budget: &mut usize| -> Option<Vec<PseudoStmt>> {
                    let Some(s) = succ else { return None; };
                    if s >= self.terms.len() {
                        return None;
                    }
                    let mut arm = self.edgeNodes(start, s);
                    if stops.contains(&s) {
                        return Some(arm);
                    }
                    if !self.visited.get(s).copied().unwrap_or(false) {
                        return None;
                    }
                    let mut body = self.duplicateVisitedGraph(s, stops, depth + 1, stack, budget)?;
                    arm.append(&mut body);
                    Some(arm)
                };
                let thenBody = buildArm(tOpt, stack, budget);
                let elseBody = buildArm(fOpt, stack, budget);
                match (thenBody, elseBody) {
                    (Some(thenBody), Some(elseBody)) => {
                        if thenBody.is_empty() && elseBody.is_empty() {
                            Some(out)
                        } else {
                            let condText = self.d.pp(&cond, 0);
                            let ifn = self.ifNode(&condText, start, thenBody, elseBody);
                            out.push(ifn);
                            Some(out)
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        stack.remove(&start);
        result
    }

    fn branchNodes(&mut self, from: usize, toOpt: Option<usize>, stops: &[usize], depth: usize) -> Vec<PseudoStmt> {
        let Some(to) = toOpt else { return Vec::new(); };
        let mut nodes = self.edgeNodes(from, to);

        if self.visited.get(to).copied().unwrap_or(false) {
            let dup = self.duplicateVisitedLinear(to, stops).or_else(|| {
                let mut stack = HashSet::new();
                let mut budget = 48usize;
                self.duplicateVisitedGraph(to, stops, depth, &mut stack, &mut budget)
            });
            match dup {
                Some(mut dup) => nodes.append(&mut dup),
                None => nodes.push(self.gotoNode(to, Some(from))),
            }
        } else if !stops.contains(&to) {
            let mut body = self.capture(to, stops, depth);

            nodes.append(&mut body);
        }

        nodes
    }

    fn capture(&mut self, start: usize, stops: &[usize], depth: usize) -> Vec<PseudoStmt> {
        let mut out = Vec::new();

        self.emitFrom(start, stops, &mut out, depth);
        out
    }

    pub(super) fn emitFrom(&mut self, mut cur: usize, stops: &[usize], out: &mut Vec<PseudoStmt>, depth: usize) {
        let mut guard = 0;
        let mut from: Option<usize> = None;

        loop {
            guard += 1;
            self.steps += 1;
            if self.steps > 500_000 {
                self.d.truncate("statement budget exceeded");
                return;
            }
            if self.steps & 63 == 0 && self.d.budgetExpired() { return; }
            if guard > 20000 || depth > 64 || stops.contains(&cur) { return; }
            if let Some(&li) = self.loopAt.get(&cur) {
                if !self.loopDone[li] && !self.visited[cur] && !self.activeLoops.contains(&li) {
                    if let Some(next) = self.emitLoop(li, out, depth) {
                        match next {
                            Some(e) => { from = Some(cur); cur = e; continue; }
                            None => return,
                        }
                    }
                }
            }
            if self.visited[cur] {
                let dup = self.duplicateVisitedLinear(cur, stops).or_else(|| {
                    let mut stack = HashSet::new();
                    let mut budget = 48usize;
                    self.duplicateVisitedGraph(cur, stops, depth, &mut stack, &mut budget)
                });
                if let Some(mut dup) = dup {
                    out.append(&mut dup);
                } else {
                    out.push(self.gotoNode(cur, from.or(Some(cur))));
                }
                return;
            }
            self.visited[cur] = true;
            let curStmts = self.stmts[cur].clone();

            for t in &curStmts {
                out.push(self.nodeFromTracked(t));
            }
            match self.terms[cur].clone() {
                Term::Return | Term::Stop => return,
                Term::Jump(t) => {
                    if let Some(&li) = self.activeLoops.last() {
                        let lp = self.loops[li].clone();

                        if t == lp.header {
                            let e = self.edgeNodes(cur, t);

                            out.extend(e);
                            return;
                        }
                        if !lp.body.contains(&t) {
                            let normalJoin = self.loopNormalJoin(li);

                            out.extend(self.exitBranchNodes(li, t, normalJoin, Some(cur)));
                            return;
                        }
                    }
                    let e = self.edgeNodes(cur, t);

                    out.extend(e);
                    from = Some(cur);
                    cur = t;
                }
                Term::Switch(index, cases, default) => {
                    if let Some(res) = self.tryJumpSwitch(cur, &index, &cases, default, out, depth) {
                        match res {
                            Some(e) => { from = Some(cur); cur = e; continue; }
                            None => return,
                        }
                    }
                    let mut caseNodes: Vec<PseudoCase> = Vec::new();
                    let addr = self.termAddr(cur);
                    let _switch_scope = SwitchScope::enter(self.activeLoops.last().copied());
                    for (val, tgt) in cases {
                        let mut statements = if tgt < self.terms.len() && !self.visited[tgt] {
                            let mut nodes = self.edgeNodes(cur, tgt);
                            let mut body = self.capture(tgt, &[cur], depth + 1);
                            nodes.append(&mut body);
                            nodes
                        } else {
                            let mut nodes = self.edgeNodes(cur, tgt);
                            nodes.push(self.gotoNode(tgt, Some(cur)));
                            nodes
                        };
                        if !nodesEndWithTerm(&statements) {
                            statements.push(self.breakNode(Some(tgt), None));
                        }
                        caseNodes.push(PseudoCase {
                            label: format!("case {}", Decomp::fmtConst(val)), value: Some(val),
                            address: addr, block: Some(tgt), statements,
                        });
                    }
                    if let Some(d) = default {
                        let mut statements = if d < self.terms.len() && !self.visited[d] {
                            let mut nodes = self.edgeNodes(cur, d);
                            let mut body = self.capture(d, &[cur], depth + 1);
                            nodes.append(&mut body);
                            nodes
                        } else {
                            let mut nodes = self.edgeNodes(cur, d);
                            nodes.push(self.gotoNode(d, Some(cur)));
                            nodes
                        };
                        if !nodesEndWithTerm(&statements) {
                            statements.push(self.breakNode(Some(d), None));
                        }
                        caseNodes.push(PseudoCase {
                            label: "default".to_string(), value: None, address: addr, block: Some(d), statements,
                        });
                    }
                    let exprText = self.d.pp(&index, 0);
                    let mut node = self.mkNode("switch", format!("switch ({})", exprText), Some(cur), &[]);

                    node.condition = Some(exprText);
                    node.cases = caseNodes;
                    out.push(node);
                    return;
                }
                Term::Cond(cond, tOpt, fOpt) => {
                    if let Some(&li) = self.activeLoops.last() {
                        let lp = self.loops[li].clone();
                        let normalJoin = self.loopNormalJoin(li);
                        let tHead = tOpt == Some(lp.header);
                        let fHead = fOpt == Some(lp.header);

                        if tHead || fHead {
                            let (backCond, other) = if tHead { (cond.clone(), fOpt) } else { (Decomp::negate(&cond), tOpt) };

                            if let Some(o) = other {
                                if !lp.body.contains(&o) {
                                    let exitCond = Decomp::negate(&backCond);
                                    let ex = self.exitBranchNodes(li, o, normalJoin, Some(cur));
                                    let ifn = self.ifNode(&self.d.pp(&exitCond, 0), cur, ex, Vec::new());

                                    out.push(ifn);
                                    let back = self.edgeNodes(cur, lp.header);

                                    out.extend(back);
                                    return;
                                }
                                let be = self.edgeNodes(cur, lp.header);
                                let mut body = be;

                                body.push(self.continueNode(Some(cur), Some(lp.header)));
                                let ifn = self.ifNode(&self.d.pp(&backCond, 0), cur, body, Vec::new());

                                out.push(ifn);
                                let oe = self.edgeNodes(cur, o);

                                out.extend(oe);
                                from = Some(cur);
                                cur = o;
                                continue;
                            }
                            return;
                        }
                        let tOut = tOpt.map(|x| !lp.body.contains(&x)).unwrap_or(false);
                        let fOut = fOpt.map(|x| !lp.body.contains(&x)).unwrap_or(false);

                        if tOut != fOut {
                            let (exitT, insideT, exitCond) = if tOut { (tOpt.unwrap(), fOpt, cond.clone()) } else { (fOpt.unwrap(), tOpt, Decomp::negate(&cond)) };
                            let ex = self.exitBranchNodes(li, exitT, normalJoin, Some(cur));
                            let ifn = self.ifNode(&self.d.pp(&exitCond, 0), cur, ex, Vec::new());

                            out.push(ifn);
                            match insideT {
                                Some(x) => {
                                    let ie = self.edgeNodes(cur, x);

                                    out.extend(ie);
                                    from = Some(cur);
                                    cur = x;
                                    continue;
                                }
                                None => return,
                            }
                        }
                    }
                    if let Some(res) = self.trySwitch(cur, &cond, tOpt, fOpt, out, depth) {
                        match res {
                            Some(e) => { from = Some(cur); cur = e; continue; }
                            None => return,
                        }
                    }
                    let condText = self.d.pp(&cond, 0);
                    let m = self.ipdom[cur];
                    let mut innerStops = stops.to_vec();

                    if let Some(mm) = m { innerStops.push(mm); }
                    let thenIsM = m.is_some() && tOpt == m;
                    let elseIsM = m.is_some() && fOpt == m;

                    if thenIsM && elseIsM {
                        let e = self.edgeNodes(cur, tOpt.unwrap_or(cur));

                        out.extend(e);
                    } else if thenIsM {
                        let thenE = self.hasEdge(cur, tOpt);
                        let elseE = self.hasEdge(cur, fOpt);
                        let edgeT = self.edgeNodes(cur, tOpt.unwrap());
                        let edgeF = match fOpt { Some(ff) => self.edgeNodes(cur, ff), None => Vec::new() };
                        let mut body = match fOpt { Some(ff) => self.capture(ff, &innerStops, depth + 1), None => Vec::new() };

                        if !thenE && !elseE {
                            if !body.is_empty() {
                                let neg = Decomp::negate(&cond);
                                let ifn = self.ifNode(&self.d.pp(&neg, 0), cur, body, Vec::new());

                                out.push(ifn);
                            } else if fOpt.is_none() {
                                let neg = Decomp::negate(&cond);
                                let ifn = self.ifNode(&self.d.pp(&neg, 0), cur, vec![self.returnNode(Some(cur))], Vec::new());

                                out.push(ifn);
                            }
                        } else {
                            if edgeT.is_empty() && fOpt.is_none() {
                                body.push(self.returnNode(Some(cur)));
                            }
                            let mut el = edgeF;

                            el.append(&mut body);
                            out.push(self.ifNode(&condText, cur, edgeT, el));
                        }
                    } else if elseIsM {
                        let thenE = self.hasEdge(cur, tOpt);
                        let elseE = self.hasEdge(cur, fOpt);
                        let edgeT = self.edgeNodes(cur, tOpt.unwrap_or(cur));
                        let edgeF = match fOpt { Some(ff) => self.edgeNodes(cur, ff), None => Vec::new() };
                        let mut body = match tOpt { Some(tt) => self.capture(tt, &innerStops, depth + 1), None => Vec::new() };

                        if !thenE && !elseE {
                            if !body.is_empty() {
                                let ifn = self.ifNode(&condText, cur, body, Vec::new());

                                out.push(ifn);
                            } else if tOpt.is_none() {
                                let ifn = self.ifNode(&condText, cur, vec![self.returnNode(Some(cur))], Vec::new());

                                out.push(ifn);
                            }
                        } else {
                            let mut thenBody = edgeT;

                            thenBody.append(&mut body);
                            let elseBody = if edgeF.is_empty() && fOpt.is_none() { vec![self.returnNode(Some(cur))] } else { edgeF };

                            out.push(self.ifNode(&condText, cur, thenBody, elseBody));
                        }
                    } else {
                        let thenBody = self.branchNodes(cur, tOpt, &innerStops, depth + 1);
                        let elseBody = self.branchNodes(cur, fOpt, &innerStops, depth + 1);

                        if elseBody.is_empty() {
                            if !thenBody.is_empty() {
                                let ifn = self.ifNode(&condText, cur, thenBody, Vec::new());

                                out.push(ifn);
                            }
                        } else {
                            out.push(self.ifNode(&condText, cur, thenBody, elseBody));
                        }
                        if fOpt.is_none() { return; }
                    }
                    match m {
                        Some(mm) => {
                            if let Some(&li) = self.activeLoops.last() {
                                if !self.loops[li].body.contains(&mm) {
                                    return;
                                }
                            }
                            from = Some(cur);
                            cur = mm;
                        }
                        None => return,
                    }
                }
            }
        }
    }

    fn tryBottomTestedLoop(&mut self, li: usize, depth: usize) -> Option<(PseudoStmt, usize)> {
        let lp = self.loops.get(li)?.clone();
        let header = lp.header;
        let latch = *lp.latches.first()?;
        if lp.latches.len() != 1 || lp.exits.len() != 1 {
            return None;
        }
        let exit = lp.exits[0];
        if latch == header || latch >= self.terms.len() || latch >= self.stmts.len() {
            return None;
        }
        if exit >= self.terms.len() || lp.body.contains(&exit) || self.loopAt.contains_key(&exit) {
            return None;
        }
        if lp.body.len() > 64 {
            return None;
        }
        for &b in &lp.body {
            if self.visited.get(b).copied().unwrap_or(false) {
                return None;
            }
            if b != header && self.loopAt.contains_key(&b) {
                return None;
            }
        }
        if self.visited.get(exit).copied().unwrap_or(false) {
            return None;
        }
        let Term::Cond(lcond, a, b) = self.terms[latch].clone() else { return None; };
        let (exitT, backIsTrue) = if a == Some(header) {
            (b, true)
        } else if b == Some(header) {
            (a, false)
        } else {
            return None;
        };
        if exitT != Some(exit) || self.hasEdge(latch, Some(exit)) {
            return None;
        }
        for &blk in &lp.body {
            if blk == latch {
                continue;
            }
            let succs: Vec<usize> = match &self.terms[blk] {
                Term::Jump(x) => vec![*x],
                Term::Cond(_, t, f) => t.iter().chain(f.iter()).copied().collect(),
                Term::Switch(_, cs, d) => cs.iter().map(|&(_, x)| x).chain(d.iter().copied()).collect(),
                _ => Vec::new(),
            };
            if succs.iter().any(|s| !lp.body.contains(s)) {
                return None;
            }
        }
        let backEdge = self.edges.get(latch).and_then(|m| m.get(&header)).map(|v| v.clone()).unwrap_or_default();
        let rewritten = rewriteCondAfterEdge(&lcond, &backEdge)?;
        let backCond = if backIsTrue { rewritten } else { Decomp::negate(&rewritten) };
        let condText = self.d.pp(&backCond, 0);
        self.visited[latch] = true;
        self.loopDone[li] = true;
        self.activeLoops.push(li);
        let mut stops = lp.exits.clone();
        stops.push(latch);
        let mut body = Vec::new();
        self.emitFrom(header, &stops, &mut body, depth + 1);
        self.activeLoops.pop();
        let covered = lp.body.iter().all(|&b| self.visited.get(b).copied().unwrap_or(false));
        if !covered {
            for &b in &lp.body {
                self.visited[b] = false;
            }
            self.loopDone[li] = false;
            return None;
        }
        let latchStmts = self.stmts[latch].clone();
        for t in &latchStmts {
            body.push(self.nodeFromTracked(t));
        }
        for t in &backEdge {
            body.push(self.nodeFromTracked(t));
        }
        let mut node = self.mkNode("dowhile", format!("do {{ ... }} while ({})", condText), Some(header), &[]);

        node.condition = Some(condText);
        node.children = body;
        self.addBlockAddrs(&mut node, &[latch]);
        Some((node, exit))
    }

    fn emitLoop(&mut self, li: usize, out: &mut Vec<PseudoStmt>, depth: usize) -> Option<Option<usize>> {
        let lp = self.loops[li].clone();
        let header = lp.header;

        if header >= self.terms.len() || self.visited[header] { return None; }
        let hterm = self.terms[header].clone();
        let headerStmts = self.stmts[header].clone();
        let headerNodes: Vec<PseudoStmt> = headerStmts.iter().map(|t| self.nodeFromTracked(t)).collect();

        match hterm {
            Term::Cond(cond, tOpt, fOpt) => {
                let tIn = tOpt.map(|x| lp.body.contains(&x)).unwrap_or(false);
                let fIn = fOpt.map(|x| lp.body.contains(&x)).unwrap_or(false);
                let tBack = tOpt == Some(header);
                let fBack = fOpt == Some(header);
                let normalJoin = self.loopNormalJoin(li);

                if tBack || fBack {
                    let exit = if tBack { fOpt } else { tOpt };
                    let back = if tBack { cond.clone() } else { Decomp::negate(&cond) };
                    let backText = self.d.pp(&back, 0);
                    let backEdge = self.edgeNodes(header, header);
                    let exitHasEdge = exit.map(|e| self.hasEdge(header, Some(e))).unwrap_or(false);
                    let exitTailPure = exit.map(|e| self.exitTailIsPure(li, e)).unwrap_or(false);

                    self.visited[header] = true;
                    self.loopDone[li] = true;
                    self.activeLoops.push(li);
                    if exit.is_none() {
                        let mut node = self.mkNode("while", "while (1)".to_string(), Some(header), &[]);

                        node.condition = Some("1".to_string());
                        let mut body = headerNodes;
                        body.extend(backEdge);
                        node.children = body;
                        out.push(node);
                    } else if headerStmts.is_empty() && !exitHasEdge && exitTailPure {
                        let mut node = self.mkNode("while", format!("while ({})", backText), Some(header), &[]);

                        node.condition = Some(backText);
                        node.children = backEdge;
                        out.push(node);
                    } else if backEdge.is_empty() && !exitHasEdge && exitTailPure {
                        let mut node = self.mkNode("dowhile", format!("do {{ ... }} while ({})", backText), Some(header), &[]);

                        node.condition = Some(backText);
                        node.children = headerNodes;
                        out.push(node);
                    } else {
                        let mut node = self.mkNode("while", "while (1)".to_string(), Some(header), &[]);

                        node.condition = Some("1".to_string());
                        let mut body = headerNodes;
                        let neg = Decomp::negate(&back);
                        if let Some(e) = exit {
                            let ex = self.exitBranchNodes(li, e, normalJoin, Some(header));
                            body.push(self.ifNode(&self.d.pp(&neg, 0), header, ex, Vec::new()));
                        }
                        body.extend(backEdge);
                        node.children = body;
                        out.push(node);
                    }
                    self.activeLoops.pop();
                    return Some(normalJoin.or(exit));
                }
                if tIn && fIn {
                    if let Some((node, next)) = self.tryBottomTestedLoop(li, depth) {
                        out.push(node);
                        return Some(Some(next));
                    }
                    self.loopDone[li] = true;
                    self.activeLoops.push(li);
                    let mut body = Vec::new();
                    self.emitFrom(header, &lp.exits, &mut body, depth + 1);
                    self.activeLoops.pop();
                    let mut node = self.mkNode("while", "while (1)".to_string(), Some(header), &[]);

                    node.condition = Some("1".to_string());
                    node.children = body;
                    out.push(node);
                    return Some(normalJoin);
                }
                if tIn == fIn { return None; }
                let inner = if tIn { tOpt.unwrap() } else { fOpt.unwrap() };
                let exit = if tIn { fOpt } else { tOpt };
                let cont = if tIn { cond.clone() } else { Decomp::negate(&cond) };
                let mut bodyStops = lp.exits.clone();

                bodyStops.push(header);
                if headerStmts.is_empty() && lp.latches.len() == 1 && lp.exits.len() == 1 && exit.is_some() && exit.map(|e| self.exitTailIsPure(li, e)).unwrap_or(false) {
                    let latch = lp.latches[0];

                    if latch != header && latch < self.terms.len() && !self.visited[latch] && matches!(self.terms.get(latch), Some(Term::Jump(x)) if *x == header) {
                        let latchStmts = self.stmts[latch].clone();
                        let latchEdgeStmts = self.edges.get(latch).and_then(|m| m.get(&header)).cloned().unwrap_or_default();
                        let latchPreds = self.terms.iter().filter(|tm| match tm {
                            Term::Jump(x) => *x == latch,
                            Term::Cond(_, a, b) => *a == Some(latch) || *b == Some(latch),
                            _ => false,
                        }).count();
                        let mut bodyStmts = latchStmts.clone();
                        let mut step: Option<Stmt> = None;

                        if latchEdgeStmts.is_empty() {
                            if let Some(last) = bodyStmts.last().cloned() {
                                if let Stmt::Assign(LVal::Named(v), rhs) = last.stmt.clone() {
                                    let mut condUses = 0usize;
                                    let mut rhsUses = 0usize;

                                    countUsesExprName(&cont, &v, &mut condUses);
                                    countUsesExprName(&rhs, &v, &mut rhsUses);
                                    if condUses > 0 && rhsUses > 0 && pureExpr(&rhs) {
                                        step = Some(Stmt::Assign(LVal::Named(v), rhs));
                                        bodyStmts.pop();
                                    }
                                }
                            }
                        } else if latchEdgeStmts.iter().all(|s| matches!(s.stmt, Stmt::Assign(LVal::Named(_), _))) {
                            if let Some(last) = latchEdgeStmts.last() {
                                if let Stmt::Assign(LVal::Named(v), rhs) = last.stmt.clone() {
                                    let mut condUses = 0usize;
                                    let mut rhsUses = 0usize;

                                    countUsesExprName(&cont, &v, &mut condUses);
                                    countUsesExprName(&rhs, &v, &mut rhsUses);
                                    if condUses > 0 && rhsUses > 0 && pureExpr(&rhs) {
                                        step = Some(Stmt::Assign(LVal::Named(v), rhs));
                                        let mut extra: Vec<TrackedStmt> = latchEdgeStmts[..latchEdgeStmts.len() - 1].to_vec();

                                        bodyStmts.append(&mut extra);
                                    }
                                }
                            }
                        }
                        if let (Some(stepStmt), true) = (step, latchPreds == 1) {
                            self.loopDone[li] = true;
                            self.visited[header] = true;
                            self.visited[latch] = true;
                            self.activeLoops.push(li);
                            let mut forStops = lp.exits.clone();

                            forStops.push(header);
                            forStops.push(latch);
                            let mut thenNodes = self.edgeNodes(header, inner);

                            if inner != latch {
                                let mut b = self.capture(inner, &forStops, depth + 1);

                                thenNodes.append(&mut b);
                            }
                            for t in &bodyStmts {
                                thenNodes.push(self.nodeFromTracked(t));
                            }
                            self.activeLoops.pop();
                            let stepText = self.d.stmtText(&stepStmt);
                            let trimmed = stepText.trim_end_matches(';').trim().to_string();
                            let condText = self.d.pp(&cont, 0);
                            let mut node = self.mkNode("for", format!("for (; {}; {})", condText, trimmed), Some(header), &[]);

                            node.condition = Some(condText);
                            node.step = Some(trimmed);
                            node.children = thenNodes;
                            out.push(node);
                            return Some(normalJoin.or(exit));
                        }
                    }
                }
                let exitTailPure = exit.map(|e| self.exitTailIsPure(li, e)).unwrap_or(true);
                if headerStmts.is_empty() && exitTailPure && !self.hasEdge(header, Some(inner)) && !self.hasEdge(header, exit) {
                    let mut node = self.mkNode("while", format!("while ({})", self.d.pp(&cont, 0)), Some(header), &[]);

                    node.condition = Some(self.d.pp(&cont, 0));
                    self.visited[header] = true;
                    self.loopDone[li] = true;
                    self.activeLoops.push(li);
                    let mut body = self.edgeNodes(header, inner);
                    let mut b = self.capture(inner, &bodyStops, depth + 1);

                    body.append(&mut b);
                    self.activeLoops.pop();
                    node.children = body;
                    out.push(node);
                    return Some(normalJoin.or(exit));
                }
                let mut node = self.mkNode("while", "while (1)".to_string(), Some(header), &[]);

                node.condition = Some("1".to_string());
                self.visited[header] = true;
                self.loopDone[li] = true;
                self.activeLoops.push(li);
                let mut body = headerNodes;
                if let Some(e) = exit {
                    let ex = self.exitBranchNodes(li, e, normalJoin, Some(header));
                    let neg = Decomp::negate(&cont);
                    let ifn = self.ifNode(&self.d.pp(&neg, 0), header, ex, Vec::new());
                    body.push(ifn);
                }
                let mut innerN = self.edgeNodes(header, inner);
                let mut ib = self.capture(inner, &bodyStops, depth + 1);

                innerN.append(&mut ib);
                body.append(&mut innerN);
                self.activeLoops.pop();
                node.children = body;
                out.push(node);
                Some(normalJoin.or(exit))
            }
            Term::Jump(inner) if lp.body.contains(&inner) => {
                self.loopDone[li] = true;
                self.visited[header] = true;
                self.activeLoops.push(li);
                let mut bodyStops = lp.exits.clone();

                bodyStops.push(header);
                if let Some(latch) = lp.latches.first() { bodyStops.push(*latch); }
                let mut result = lp.exit;
                let mut handled = false;
                let inEdge = self.edgeNodes(header, inner);
                let mut body = headerNodes.clone();

                body.extend(inEdge.clone());
                if lp.latches.len() == 1 && lp.exits.len() == 1 {
                    let latch = lp.latches[0];
                    let ex = lp.exits[0];
                    let latchStmts = self.stmts[latch].clone();
                    let latchEdge = self.edges[latch].get(&header).cloned().unwrap_or_default();
                    let exitEdge = self.edges[latch].get(&ex).cloned().unwrap_or_default();

                    if depth < 8 && !self.visited.get(latch).copied().unwrap_or(false) {
                        if let Term::Cond(latchCond, a, b) = self.terms[latch].clone() {
                            let toHeader = a == Some(header) || b == Some(header);
                            let toExit = a == Some(ex) || b == Some(ex);

                            if toHeader && toExit {
                                let back = if a == Some(header) { latchCond.clone() } else { Decomp::negate(&latchCond) };
                                let backText = self.d.pp(&back, 0);
                                let mut innerNodes = headerNodes.clone();

                                innerNodes.extend(inEdge.clone());
                                if inner != latch {
                                    let mut b = self.capture(inner, &bodyStops, depth + 1);

                                    innerNodes.append(&mut b);
                                }
                                for t in &latchStmts { innerNodes.push(self.nodeFromTracked(t)); }
                                if latchEdge.is_empty() && exitEdge.is_empty() {
                                    let mut node = self.mkNode("dowhile", format!("do {{ ... }} while ({})", backText), Some(header), &[]);

                                    node.condition = Some(backText);
                                    node.children = innerNodes;
                                    self.addBlockAddrs(&mut node, &[latch]);
                                    out.push(node);
                                } else {
                                    let mut node = self.mkNode("dowhile", "do { ... } while (1)".to_string(), Some(header), &[]);

                                    node.condition = Some("1".to_string());
                                    let neg = Decomp::negate(&back);
                                    let mut breakBody = exitEdge.iter().map(|t| self.nodeFromTracked(t)).collect::<Vec<_>>();

                                    breakBody.push(self.breakNode(Some(latch), Some(ex)));
                                    innerNodes.push(self.ifNode(&self.d.pp(&neg, 0), latch, breakBody, Vec::new()));
                                    for t in &latchEdge { innerNodes.push(self.nodeFromTracked(t)); }
                                    node.children = innerNodes;
                                    self.addBlockAddrs(&mut node, &[latch]);
                                    out.push(node);
                                }
                                result = Some(ex);
                                handled = true;
                                self.visited[latch] = true;
                            }
                        }
                    }
                }
                if !handled {
                    let mut tail = if inner != header {
                        self.capture(inner, &bodyStops, depth + 1)
                    } else {
                        Vec::new()
                    };

                    body.append(&mut tail);
                    let mut node = self.mkNode("while", "while (1)".to_string(), Some(header), &[]);

                    node.condition = Some("1".to_string());
                    node.children = body;
                    out.push(node);
                }
                self.activeLoops.pop();
                Some(result)
            }
            _ => None,
        }
    }

    fn switchCmp(terms: &[Term], b: usize) -> Option<(Expr, u64, usize, Option<usize>)> {
        let Term::Cond(cond, t, f) = terms.get(b)? else { return None; };
        let (base, c, eq) = match cond {
            Expr::Cmp(op, a, b2) if *op == "==" || *op == "!=" => {
                if let (Expr::Const(v), other) = (a.as_ref(), b2.as_ref()) {
                    (other.clone(), *v, *op == "==")
                } else if let (other, Expr::Const(v)) = (a.as_ref(), b2.as_ref()) {
                    (other.clone(), *v, *op == "==")
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let (body, next) = if eq { (*t, *f) } else { (*f, *t) };
        Some((base, c, body?, next))
    }

    fn bodyRegion(&self, body: usize, bodySet: &HashSet<usize>, chain: &[usize], exit: Option<usize>) -> Option<(Vec<usize>, bool)> {
        if Some(body) == exit { return Some((Vec::new(), true)); }
        let mut seen: HashSet<usize> = HashSet::new();
        let mut stack = vec![body];
        let mut fts: Vec<usize> = Vec::new();
        let mut reachesExit = false;

        while let Some(b) = stack.pop() {
            if b != body && bodySet.contains(&b) { continue; }
            if Some(b) == exit { reachesExit = true; continue; }
            if chain.contains(&b) || b >= self.terms.len() { return None; }
            if !seen.insert(b) { continue; }
            let pushTarget = |t: usize, fts: &mut Vec<usize>, reachesExit: &mut bool, stack: &mut Vec<usize>| {
                if t == body { return; }
                if bodySet.contains(&t) {
                    if !fts.contains(&t) { fts.push(t); }
                } else if Some(t) == exit {
                    *reachesExit = true;
                } else {
                    stack.push(t);
                }
            };

            match self.terms.get(b) {
                Some(Term::Jump(t)) => pushTarget(*t, &mut fts, &mut reachesExit, &mut stack),
                Some(Term::Cond(_, t, f)) => {
                    if let Some(x) = t { pushTarget(*x, &mut fts, &mut reachesExit, &mut stack); }
                    if let Some(x) = f { pushTarget(*x, &mut fts, &mut reachesExit, &mut stack); }
                }
                _ => {}
            }
        }
        Some((fts, reachesExit))
    }

    fn trySwitch(&mut self, start: usize, _cond: &Expr, _t: Option<usize>, _f: Option<usize>, out: &mut Vec<PseudoStmt>, depth: usize) -> Option<Option<usize>> {
        if depth > 32 || self.activeLoops.len() > 4 { return None; }
        let first = Self::switchCmp(self.terms, start)?;
        let base = first.0.clone();
        let exit = self.ipdom[start];

        if exit == Some(start) { return None; }
        let mut cases: Vec<(u64, usize, usize)> = vec![(first.1, first.2, start)];
        let mut next = first.3;
        let mut chain: Vec<usize> = vec![start];

        loop {
            let Some(nb) = next else { break; };

            if nb >= self.terms.len() || chain.contains(&nb) || self.visited[nb] || !self.stmts[nb].is_empty() { break; }
            if self.ipdom[nb] != exit { break; }
            let Some(c2) = Self::switchCmp(self.terms, nb) else { break; };

            if c2.0 != base || cases.iter().any(|(c, _, _)| *c == c2.1) { break; }
            cases.push((c2.1, c2.2, nb));
            chain.push(nb);
            next = c2.3;
            if cases.len() > MAX_LINEAR_SWITCH_CASES { return None; }
        }
        if cases.len() < 2 { return None; }
        let default = match next {
            Some(d) if d < self.terms.len() && Some(d) != exit && !chain.contains(&d) => {
                if self.visited[d] { return None; }
                Some(d)
            }
            _ => None,
        };
        self.finishSwitch(start, base, cases, default, chain, out, depth)
    }

    fn tryJumpSwitch(&mut self, start: usize, index: &Expr, raw: &[(u64, usize)], default: Option<usize>, out: &mut Vec<PseudoStmt>, depth: usize) -> Option<Option<usize>> {
        if depth > 32 || self.activeLoops.len() > 4 { return None; }
        let mut cases: Vec<(u64, usize, usize)> = Vec::new();

        for &(val, body) in raw {
            if body >= self.terms.len() || body == start { return None; }
            cases.push((val, body, start));
        }
        if cases.is_empty() { return None; }
        let def = default.filter(|d| *d < self.terms.len() && *d != start);
        if cases.len() < 2 && def.is_none() { return None; }
        self.finishSwitch(start, index.clone(), cases, def, vec![start], out, depth)
    }

    fn finishSwitch(&mut self, start: usize, base: Expr, cases: Vec<(u64, usize, usize)>, default: Option<usize>, chain: Vec<usize>, out: &mut Vec<PseudoStmt>, depth: usize) -> Option<Option<usize>> {
        if depth > 32 || self.activeLoops.len() > 4 { return None; }
        let exit = self.ipdom[start];
        if exit == Some(start) { return None; }
        let mut bodyLabels: Vec<usize> = Vec::new();

        for (_, body, _) in &cases {
            if *body >= self.terms.len() || chain.contains(body) { return None; }
            if self.visited[*body] && Some(*body) != exit { return None; }
            if !bodyLabels.contains(body) { bodyLabels.push(*body); }
        }
        if let Some(d) = default {
            if !bodyLabels.contains(&d) { bodyLabels.push(d); }
        }
        let bodySet: HashSet<usize> = bodyLabels.iter().copied().collect();
        let mut ftMap: HashMap<usize, usize> = HashMap::new();

        for &body in &bodyLabels {
            if Some(body) == exit { continue; }
            let (fts, reachesExit) = self.bodyRegion(body, &bodySet, &chain, exit)?;

            if fts.len() > 1 { return None; }
            if let Some(&ft) = fts.first() {
                if reachesExit || Some(ft) == exit || ft == body { return None; }
                ftMap.insert(body, ft);
            }
        }
        let mut labelEdges: HashMap<usize, Vec<Vec<PseudoStmt>>> = HashMap::new();

        for &(_, body, src) in &cases {
            labelEdges.entry(body).or_default().push(self.edgeNodes(src, body));
        }
        if let Some(d) = default {
            let src = *chain.last().unwrap_or(&start);
            labelEdges.entry(d).or_default().push(self.edgeNodes(src, d));
        }
        let mut groups: HashMap<usize, Vec<(Option<u64>, usize)>> = HashMap::new();

        for &(val, body, src) in &cases {
            groups.entry(body).or_default().push((Some(val), src));
        }
        if let Some(d) = default {
            let src = *chain.last().unwrap_or(&start);
            groups.entry(d).or_default().push((None, src));
        }
        for &body in &bodyLabels {
            let labels = groups.get(&body).map(|v| v.len()).unwrap_or(0);
            let hasIncomingFt = ftMap.values().any(|t| *t == body);
            let edges = labelEdges.get(&body);
            let hasDispatchEdge = edges.map(|v| v.iter().any(|e| !e.is_empty())).unwrap_or(false);

            if (labels > 1 || hasIncomingFt) && hasDispatchEdge { return None; }
        }
        let mut order: Vec<usize> = Vec::new();

        if ftMap.is_empty() {
            order = bodyLabels.clone();
        } else {
            let mut indeg: HashMap<usize, usize> = HashMap::new();

            for &b in &bodyLabels { indeg.insert(b, 0); }
            for &t in ftMap.values() {
                let e = indeg.entry(t).or_insert(0);
                *e += 1;
                if *e > 1 { return None; }
            }
            let mut remaining: HashSet<usize> = bodyLabels.iter().copied().collect();
            let heads: Vec<usize> = bodyLabels.iter().copied().filter(|b| indeg.get(b).copied().unwrap_or(0) == 0).collect();

            for head in heads {
                let mut cur = Some(head);

                while let Some(b) = cur {
                    if !remaining.remove(&b) { return None; }
                    order.push(b);
                    if let Some(&ft) = ftMap.get(&b) {
                        if !remaining.contains(&ft) { return None; }
                        cur = Some(ft);
                    } else {
                        cur = None;
                    }
                }
            }
            if !remaining.is_empty() || order.len() != bodyLabels.len() { return None; }
        }
        for &c in &chain {
            self.visited[c] = true;
        }
        let _switch_scope = SwitchScope::enter(self.activeLoops.last().copied());
        let mut caseNodes: Vec<PseudoCase> = Vec::new();

        for &body in &order {
            let labels = groups.get(&body).cloned().unwrap_or_default();

            if labels.is_empty() { return None; }
            let mut bodyStmts = Vec::new();

            if Some(body) != exit && !self.visited[body] {
                let mut stops = chain.clone();

                if let Some(e) = exit { stops.push(e); }
                for &other in &bodyLabels {
                    if other != body { stops.push(other); }
                }
                bodyStmts = self.capture(body, &stops, depth + 1);
            }
            if !ftMap.contains_key(&body) && !nodesEndWithTerm(&bodyStmts) {
                bodyStmts.push(self.breakNode(Some(body), exit));
            }
            let mut combined: Vec<PseudoStmt> = if labels.len() == 1 {
                labelEdges.get(&body).and_then(|v| v.first()).cloned().unwrap_or_default()
            } else {
                Vec::new()
            };

            combined.append(&mut bodyStmts);
            for (i, (val, src)) in labels.iter().enumerate() {
                let last = i + 1 == labels.len();
                let statements = if last { std::mem::take(&mut combined) } else { Vec::new() };

                caseNodes.push(PseudoCase {
                    label: match val {
                        Some(v) => format!("case {}", Decomp::fmtConst(*v)),
                        None => "default".to_string(),
                    },
                    value: *val,
                    address: self.termAddr(*src),
                    block: Some(body),
                    statements,
                });
            }
        }
        let exprText = self.d.pp(&base, 0);
        let mut node = self.mkNode("switch", format!("switch ({})", exprText), Some(start), &[]);

        self.addBlockAddrs(&mut node, &chain);
        node.condition = Some(exprText);
        node.cases = caseNodes;
        out.push(node);
        Some(exit)
    }
}

fn rewriteCondAfterEdge(cond: &Expr, edge: &[TrackedStmt]) -> Option<Expr> {
    let mut assigns: Vec<(String, Expr)> = Vec::new();

    for t in edge {
        match &t.stmt {
            Stmt::Assign(LVal::Named(v), rhs) if pureExpr(rhs) => assigns.push((v.clone(), rhs.clone())),
            Stmt::Assign(LVal::Named(v), _) => {
                let _ = v;
                return None;
            }
            _ => return None,
        }
    }

    fn go(e: &Expr, assigns: &[(String, Expr)]) -> Option<Expr> {
        if let Some((v, _)) = assigns.iter().find(|(_, rhs)| rhs == e) {
            return Some(Expr::Reg(v.clone()));
        }

        match e {
            Expr::Reg(n) => {
                if assigns.iter().any(|(v, _)| v == n) { None } else { Some(e.clone()) }
            }
            Expr::Deref(a, s) => Some(Expr::Deref(Box::new(go(a, assigns)?), *s)),
            Expr::FpMem(a) => Some(Expr::FpMem(Box::new(go(a, assigns)?))),
            Expr::Not(a) => Some(Expr::Not(Box::new(go(a, assigns)?))),
            Expr::BitNot(a) => Some(Expr::BitNot(Box::new(go(a, assigns)?))),
            Expr::Neg(a) => Some(Expr::Neg(Box::new(go(a, assigns)?))),
            Expr::Zx(a) => Some(Expr::Zx(Box::new(go(a, assigns)?))),
            Expr::Sx(a) => Some(Expr::Sx(Box::new(go(a, assigns)?))),
            Expr::Trunc(w, a) => Some(Expr::Trunc(*w, Box::new(go(a, assigns)?))),
            Expr::FpBin(op, w, a, b) => Some(Expr::FpBin(*op, *w, Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::FpUn(op, w, a) => Some(Expr::FpUn(*op, *w, Box::new(go(a, assigns)?))),
            Expr::FpConv(w, a) => Some(Expr::FpConv(*w, Box::new(go(a, assigns)?))),
            Expr::FpFromInt { fp_w, int_w, signed, inner } => Some(Expr::FpFromInt { fp_w: *fp_w, int_w: *int_w, signed: *signed, inner: Box::new(go(inner, assigns)?) }),
            Expr::FpToInt { int_w, signed, trunc, inner } => Some(Expr::FpToInt { int_w: *int_w, signed: *signed, trunc: *trunc, inner: Box::new(go(inner, assigns)?) }),
            Expr::Add(a, b) => Some(Expr::Add(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Sub(a, b) => Some(Expr::Sub(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Mul(a, b) => Some(Expr::Mul(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::And(a, b) => Some(Expr::And(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Or(a, b) => Some(Expr::Or(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Xor(a, b) => Some(Expr::Xor(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Shl(a, b) => Some(Expr::Shl(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Shr(a, b) => Some(Expr::Shr(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Sar(a, b) => Some(Expr::Sar(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Rol(a, b) => Some(Expr::Rol(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Ror(a, b) => Some(Expr::Ror(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Div(s, a, b) => Some(Expr::Div(*s, Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Mod(s, a, b) => Some(Expr::Mod(*s, Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Cmp(op, a, b) => Some(Expr::Cmp(op, Box::new(go(a, assigns)?), Box::new(go(b, assigns)?))),
            Expr::Cond(a, b, c) => Some(Expr::Cond(Box::new(go(a, assigns)?), Box::new(go(b, assigns)?), Box::new(go(c, assigns)?))),
            Expr::Call(n, args) => {
                let mut out = Vec::with_capacity(args.len());
                for a in args {
                    out.push(go(a, assigns)?);
                }
                Some(Expr::Call(n.clone(), out))
            }
            Expr::CallIndirect(target, args) => {
                let mut out = Vec::with_capacity(args.len());
                for a in args {
                    out.push(go(a, assigns)?);
                }
                Some(Expr::CallIndirect(Box::new(go(target, assigns)?), out))
            }
            _ => Some(e.clone()),
        }
    }

    go(cond, &assigns)
}

pub(super) fn nodesEndWithTerm(nodes: &[PseudoStmt]) -> bool {
    let Some(last) = nodes.last() else { return false; };

    match last.kind.as_str() {
        "return" | "break" | "continue" | "goto" => true,
        "if" => !last.children.is_empty() && !last.elseChildren.is_empty() && nodesEndWithTerm(&last.children) && nodesEndWithTerm(&last.elseChildren),
        _ => false,
    }
}

pub(super) fn insertLabels(stmts: &mut Vec<PseudoStmt>, needed: &HashSet<usize>, blocks: &[super::super::Block]) {
    if needed.is_empty() { return; }
    let mut done = HashSet::new();

    insertLabelsIn(stmts, needed, blocks, &mut done);

    let mut missing: Vec<usize> = needed.iter().copied().filter(|b| !done.contains(b)).collect();
    missing.sort_by_key(|&b| blocks.get(b).map(|x| x.start).unwrap_or(0));

    for b in missing {
        let addr = blocks.get(b).map(|x| x.start).unwrap_or(0);
        done.insert(b);
        stmts.push(PseudoStmt {
            kind: "label".to_string(), text: format!("loc_{:x}:", addr), address: Some(addr),
            addresses: vec![addr], block: Some(b), blockStart: Some(addr), ..Default::default()
        });
        stmts.push(PseudoStmt {
            kind: "stmt".to_string(), text: ";".to_string(), address: Some(addr),
            addresses: vec![addr], block: Some(b), blockStart: Some(addr), ..Default::default()
        });
    }
}

fn insertLabelsIn(stmts: &mut Vec<PseudoStmt>, needed: &HashSet<usize>, blocks: &[super::super::Block], done: &mut HashSet<usize>) {
    let mut i = 0;

    while i < stmts.len() {
        if let Some(b) = stmts[i].block {
            if needed.contains(&b) && !done.contains(&b) {
                done.insert(b);

                if stmts[i].kind != "label" {
                    let addr = blocks.get(b).map(|x| x.start).unwrap_or(0);

                    stmts.insert(i, PseudoStmt {
                        kind: "label".to_string(), text: format!("loc_{:x}:", addr), address: Some(addr),
                        addresses: vec![addr], block: Some(b), blockStart: Some(addr), ..Default::default()
                    });
                    i += 1;
                }
            }
        }
        let children = std::mem::take(&mut stmts[i].children);
        let elseChildren = std::mem::take(&mut stmts[i].elseChildren);
        let mut cases = std::mem::take(&mut stmts[i].cases);
        let mut c = children;
        let mut e = elseChildren;

        insertLabelsIn(&mut c, needed, blocks, done);
        insertLabelsIn(&mut e, needed, blocks, done);
        for case in &mut cases {
            insertLabelsIn(&mut case.statements, needed, blocks, done);
        }
        stmts[i].children = c;
        stmts[i].elseChildren = e;
        stmts[i].cases = cases;
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use crate::session::Session;
    use crate::util::types::PseudoStmt;
    use std::collections::HashSet;

    fn decompileBytes(bytes: &[u8]) -> String {
        let s = Session::fromBytes("raw.bin", "raw.bin", bytes.to_vec()).unwrap();
        let addr = s.functions().first().map(|f| f.address).unwrap_or(0);
        s.decompile(addr).expect("decompile").code
    }

    #[test]
    fn sharedReturnBlocksAreDuplicatedWithoutGotos() {
        let code = decompileBytes(&[
            0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x74, 0x04, 0x85, 0xf6, 0x75, 0x04,
            0x31, 0xc0, 0x5d, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5d, 0xc3,
        ]);
        assert!(!code.contains("goto") && !code.contains("loc_"), "{}", code);
        assert!(code.matches("return 0;").count() >= 2, "{}", code);
        assert!(code.contains("return 1;"), "{}", code);
    }

    #[test]
    fn nestedLoopBreakUsesStructuredWhileAndBreak() {
        let code = decompileBytes(&[
            0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x31, 0xc9, 0x39, 0xf9, 0x7d, 0x21,
            0x31, 0xd2, 0x39, 0xf2, 0x7d, 0x15, 0x83, 0xfa, 0x04, 0x74, 0x0e, 0x41, 0x89, 0xc8,
            0x44, 0x0f, 0xaf, 0xc2, 0x44, 0x01, 0xc0, 0xff, 0xc2, 0xeb, 0xe9, 0xeb, 0x02, 0xeb,
            0x00, 0xff, 0xc1, 0xeb, 0xdb, 0x5d, 0xc3,
        ]);
        assert!(code.matches("while (").count() >= 2, "{}", code);
        assert!(code.contains("break;"), "{}", code);
        assert!(!code.contains("goto") && !code.contains("loc_"), "{}", code);
    }

    #[test]
    fn bottomTestedMultiBlockLoopBecomesDoWhile() {
        let code = decompileBytes(&[
            0x55, 0x48, 0x89, 0xe5,
            0x85, 0xff, 0x74, 0x03, 0x83, 0xc0, 0x01, 0x83, 0xc7, 0x01, 0x39, 0xf7, 0x75, 0xf2,
            0x5d, 0xc3,
        ]);
        assert!(code.contains("do {"), "{}", code);
        assert!(code.contains("} while ("), "{}", code);
        assert!(!code.contains("while (1)"), "{}", code);
        assert!(!code.contains("break;"), "{}", code);
        assert!(!code.contains("goto") && !code.contains("loc_"), "{}", code);
    }

    #[test]
    fn multiBlockLoopConditionUsesStructuredLoop() {
        let code = decompileBytes(&[
            0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x85, 0xf6, 0x7e, 0x1a, 0x39, 0xf0, 0x7d, 0x0a,
            0x83, 0x3c, 0x87, 0x00, 0x74, 0x04, 0xff, 0xc0, 0xeb, 0xf2, 0x83, 0x3c, 0x87, 0x00,
            0x75, 0x02, 0x5d, 0xc3, 0xff, 0xc0, 0xeb, 0xe6, 0x5d, 0xc3,
        ]);
        assert!(code.contains("while ("), "{}", code);
        assert!(code.contains("break;"), "{}", code);
        assert!(!code.contains("goto") && !code.contains("loc_"), "{}", code);
    }

    #[test]
    fn sharedConditionalIsDuplicatedWithoutGoto() {
        let code = decompileBytes(&[
            0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xf8, 0x89, 0x75, 0xf4, 0x89, 0x55, 0xf0,
            0x83, 0x7d, 0xf8, 0x00, 0x7f, 0x06, 0x83, 0x7d, 0xf4, 0x00, 0x7e, 0x14, 0x83, 0x7d,
            0xf0, 0x00, 0x7e, 0x0e, 0x8b, 0x45, 0xf8, 0x03, 0x45, 0xf4, 0x03, 0x45, 0xf0, 0x89,
            0x45, 0xfc, 0xeb, 0x07, 0xc7, 0x45, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x45, 0xfc,
            0x5d, 0xc3,
        ]);
        assert!(!code.contains("goto") && !code.contains("loc_"), "{}", code);
        assert!(code.matches("else if").count() >= 2, "{}", code);
        assert!(code.matches(" = 0;").count() >= 3, "{}", code);
    }

    fn assert_gotos_have_labels(code: &str) {
        let mut labels = HashSet::new();
        for line in code.lines() {
            let t = line.trim();
            if t.starts_with("loc_") && t.ends_with(':') {
                labels.insert(t.trim_end_matches(':').to_string());
            }
        }
        for line in code.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("goto ") {
                if let Some(lbl) = rest.strip_suffix(';') {
                    assert!(labels.contains(lbl), "goto {} has no matching label:\n{}", lbl, code);
                }
            }
        }
    }

    #[test]
    fn everyGotoInRealFixturesHasLabel() {
        for (name, bytes) in [
            ("real_debug.so", &include_bytes!("../../../tests/fixtures/real_debug.so")[..]),
            ("emit_switch_loop.so", &include_bytes!("../../../tests/fixtures/emit_switch_loop.so")[..]),
        ] {
            let s = Session::fromBytes(name, name, bytes.to_vec()).expect("session");
            for f in s.functions() {
                if let Some(p) = s.decompile(f.address) {
                    assert_gotos_have_labels(&p.code);
                }
            }
        }
    }

    #[test]
    fn switchInsideLoopDoesNotExitWithSwitchBreak() {
        let bytes = include_bytes!("../../../tests/fixtures/emit_switch_loop.so");
        let s = Session::fromBytes("emit_switch_loop.so", "emit_switch_loop.so", bytes.to_vec()).expect("session");
        let f = s.functions().into_iter().find(|f| f.name == "swloop").expect("swloop function");
        let p = s.decompile(f.address).expect("decompile");
        let code = p.code;
        assert!(code.contains("switch ("), "switch not reconstructed:\n{}", code);
        let c1 = code.find("case 1:").unwrap_or_else(|| panic!("missing case 1:\n{}", code));
        let c2 = code.find("case 2:").unwrap_or_else(|| panic!("missing case 2:\n{}", code));
        assert!(c1 < c2, "unexpected case order:\n{}", code);
        let case1 = &code[c1..c2];
        assert!(!case1.contains("break;"), "loop-exit break inside switch case would exit the switch, not the loop:\n{}", code);
        assert!(case1.contains("return ") || case1.contains("goto "), "loop exit in case 1 lost its transfer:\n{}", code);
        assert_eq!(code.matches("return var_1c;").count(), 2, "post-loop return emitted inside loop body:\n{}", code);
        assert_gotos_have_labels(&code);
    }

    #[test]
    fn fallthroughSwitchKeepsFallthroughAndBreaks() {
        let bytes = include_bytes!("../../../tests/fixtures/real_debug.so");
        let s = Session::fromBytes("real_debug.so", "real_debug.so", bytes.to_vec()).expect("session");
        let f = s.functions().into_iter().find(|f| f.name == "fallthrough_switch").expect("fallthrough_switch");
        let p = s.decompile(f.address).expect("decompile");
        let code = p.code;
        let c0 = code.find("case 0:").expect("case 0");
        let c1 = code.find("case 1:").expect("case 1");
        let c2 = code.find("case 2:").expect("case 2");
        let c3 = code.find("case 3:").expect("case 3");
        assert!(!code[c0..c1].contains("break;"), "case 0 must fall through into case 1:\n{}", code);
        assert!(code[c1..c2].contains("break;"), "case 1 must terminate before case 2:\n{}", code);
        assert!(!code[c2..c3].contains("break;"), "case 2 must fall through into case 3:\n{}", code);
        assert!(code[c3..].contains("break;"), "case 3 must terminate:\n{}", code);
        assert_gotos_have_labels(&code);
    }

    #[test]
    fn insertLabelsAddsLabelForTargetWithoutEmittedNodes() {
        let blocks = vec![
            crate::analysis::Block { start: 0x1000, end: 0x1001, succ: Vec::new(), term: "jmp".into() },
            crate::analysis::Block { start: 0x1234, end: 0x1235, succ: Vec::new(), term: "halt".into() },
        ];
        let mut stmts = vec![PseudoStmt {
            kind: "goto".into(), text: "goto loc_1234;".into(), address: Some(0x1000), addresses: vec![0x1000],
            block: Some(0), targetBlock: Some(1), target: Some(0x1234), ..Default::default()
        }];
        let needed: HashSet<usize> = [1usize].into_iter().collect();
        super::insertLabels(&mut stmts, &needed, &blocks);
        assert_eq!(stmts.len(), 3, "missing label/null statement were not appended");
        assert_eq!(stmts[1].kind, "label");
        assert_eq!(stmts[1].text, "loc_1234:");
        assert_eq!(stmts[1].block, Some(1));
        assert_eq!(stmts[2].text, ";");
    }
}

