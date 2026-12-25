pub(super) struct DomInfo {
    pub reach: Vec<bool>,
    pub idom: Vec<Option<usize>>,
    tin: Vec<u32>,
    tout: Vec<u32>,
}

impl DomInfo {
    pub fn dominates(&self, a: usize, b: usize) -> bool {
        a < self.reach.len()
            && b < self.reach.len()
            && self.reach[a]
            && self.reach[b]
            && self.tin[a] <= self.tin[b]
            && self.tout[b] <= self.tout[a]
    }
}

fn intersect(mut b1: usize, mut b2: usize, idom: &[Option<usize>], rpoIdx: &[usize]) -> usize {
    let mut guard = 0usize;

    while b1 != b2 && guard < 1_000_000 {
        guard += 1;

        while rpoIdx[b1] > rpoIdx[b2] {
            match idom[b1] {
                Some(p) if p != b1 => b1 = p,
                _ => return b1,
            }
        }

        while rpoIdx[b2] > rpoIdx[b1] {
            match idom[b2] {
                Some(p) if p != b2 => b2 = p,
                _ => return b2,
            }
        }
    }

    b1
}

pub(super) fn dominators(n: usize, root: usize, succ: &[Vec<usize>], preds: &[Vec<usize>]) -> DomInfo {
    let mut reach = vec![false; n];
    let mut rpo: Vec<usize> = Vec::new();

    if n > 0 && root < n {
        let mut seen = vec![false; n];
        let mut post: Vec<usize> = Vec::new();
        let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
        seen[root] = true;

        while let Some((b, i)) = stack.pop() {
            if i < succ[b].len() {
                stack.push((b, i + 1));
                let s = succ[b][i];

                if s < n && !seen[s] {
                    seen[s] = true;
                    stack.push((s, 0));
                }
            } else {
                post.push(b);
            }
        }

        post.reverse();

        for &b in &post {
            reach[b] = true;
        }

        rpo = post;
    }

    let mut rpoIdx = vec![usize::MAX; n];

    for (i, &b) in rpo.iter().enumerate() {
        rpoIdx[b] = i;
    }

    let mut idom: Vec<Option<usize>> = vec![None; n];

    if n > 0 && root < n {
        idom[root] = Some(root);
    }

    let mut changed = true;
    let mut guard = 0usize;

    while changed && guard < n * 2 + 8 {
        changed = false;
        guard += 1;

        for &b in rpo.iter().skip(1) {
            let mut newIdom: Option<usize> = None;

            for &p in &preds[b] {
                if p >= n || idom[p].is_none() {
                    continue;
                }

                newIdom = Some(match newIdom {
                    None => p,
                    Some(cur) => intersect(p, cur, &idom, &rpoIdx),
                });
            }

            if let Some(ni) = newIdom {
                if idom[b] != Some(ni) {
                    idom[b] = Some(ni);
                    changed = true;
                }
            }
        }
    }

    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];

    for b in 0..n {
        if let Some(p) = idom[b] {
            if p != b && p < n {
                children[p].push(b);
            }
        }
    }

    let mut tin = vec![0u32; n];
    let mut tout = vec![0u32; n];
    let mut timer = 0u32;

    if n > 0 && root < n {
        let mut stack: Vec<(usize, bool)> = vec![(root, false)];

        while let Some((b, exit)) = stack.pop() {
            if exit {
                tout[b] = timer;
                continue;
            }

            timer = timer.saturating_add(1);
            tin[b] = timer;
            stack.push((b, true));

            for &c in &children[b] {
                stack.push((c, false));
            }
        }
    }

    DomInfo { reach, idom, tin, tout }
}

#[allow(dead_code)]
pub(super) fn postdominators(n: usize, succ: &[Vec<usize>], exits: &[usize]) -> DomInfo {
    let mut rsucc: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    let mut rpreds: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    let mut isExit = vec![false; n];

    for &e in exits {
        if e < n {
            isExit[e] = true;
        }
    }

    for u in 0..n {
        let mut hasSucc = false;

        for &v in &succ[u] {
            if v < n {
                hasSucc = true;
                if !rsucc[v].contains(&u) {
                    rsucc[v].push(u);
                    rpreds[u].push(v);
                }
            }
        }

        if !hasSucc || isExit[u] {
            if !rsucc[n].contains(&u) {
                rsucc[n].push(u);
                rpreds[u].push(n);
            }
        }
    }

    dominators(n + 1, n, &rsucc, &rpreds)
}

#[allow(dead_code)]
pub(super) fn stronglyConnectedComponents(n: usize, succ: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut onStack = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut nextIndex = 0usize;
    let mut comps: Vec<Vec<usize>> = Vec::new();
    let mut frames: Vec<(usize, usize)> = Vec::new();

    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }

        index[root] = nextIndex;
        low[root] = nextIndex;
        nextIndex += 1;
        stack.push(root);
        onStack[root] = true;
        frames.push((root, 0));

        while let Some(&(v, edgeIdx)) = frames.last() {
            if edgeIdx < succ[v].len() {
                if let Some(top) = frames.last_mut() {
                    top.1 += 1;
                }

                let w = succ[v][edgeIdx];

                if w >= n {
                    continue;
                }

                if index[w] == usize::MAX {
                    index[w] = nextIndex;
                    low[w] = nextIndex;
                    nextIndex += 1;
                    stack.push(w);
                    onStack[w] = true;
                    frames.push((w, 0));
                } else if onStack[w] && index[w] < low[v] {
                    low[v] = index[w];
                }
            } else {
                frames.pop();

                if let Some(&(parent, _)) = frames.last() {
                    if low[v] < low[parent] {
                        low[parent] = low[v];
                    }
                }

                if low[v] == index[v] {
                    let mut comp = Vec::new();

                    while let Some(x) = stack.pop() {
                        onStack[x] = false;
                        comp.push(x);

                        if x == v {
                            break;
                        }
                    }

                    comp.sort_unstable();
                    comps.push(comp);
                }
            }
        }
    }

    comps.sort_by_key(|c| c.first().copied().unwrap_or(usize::MAX));
    comps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn graph(n: usize, edges: &[(usize, usize)]) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
        let mut succ = vec![Vec::new(); n];
        let mut preds = vec![Vec::new(); n];

        for &(a, b) in edges {
            succ[a].push(b);
            preds[b].push(a);
        }

        (succ, preds)
    }

    fn checkDominators(n: usize, root: usize, edges: &[(usize, usize)]) {
        let (succ, preds) = graph(n, edges);
        let info = dominators(n, root, &succ, &preds);
        let mut reach = vec![false; n];
        let mut stack = vec![root];

        if n > 0 && root < n {
            reach[root] = true;
        }

        while let Some(b) = stack.pop() {
            for &s in &succ[b] {
                if !reach[s] {
                    reach[s] = true;
                    stack.push(s);
                }
            }
        }

        assert_eq!(info.reach, reach, "reachability mismatch on {edges:?}");

        let mut dom: Vec<HashSet<usize>> = vec![HashSet::new(); n];

        for v in 0..n {
            if reach[v] {
                if v == root {
                    dom[v].insert(root);
                } else {
                    for u in 0..n {
                        if reach[u] {
                            dom[v].insert(u);
                        }
                    }
                }
            }
        }

        let mut changed = true;

        while changed {
            changed = false;

            for v in 0..n {
                if !reach[v] || v == root {
                    continue;
                }

                let mut next: Option<HashSet<usize>> = None;

                for &p in &preds[v] {
                    if !reach[p] {
                        continue;
                    }

                    next = Some(match next {
                        None => dom[p].clone(),
                        Some(cur) => cur.intersection(&dom[p]).copied().collect(),
                    });
                }

                let mut next = next.unwrap_or_default();
                next.insert(v);

                if next != dom[v] {
                    dom[v] = next;
                    changed = true;
                }
            }
        }

        for a in 0..n {
            for b in 0..n {
                let expected = reach[b] && dom[b].contains(&a);
                assert_eq!(info.dominates(a, b), expected, "dominance {a}->{b} mismatch on {edges:?}");
            }
        }

        if n > 0 && root < n {
            assert_eq!(info.idom[root], Some(root));
        }

        for b in 0..n {
            if reach[b] && b != root {
                let p = info.idom[b].expect("reachable node has idom");
                assert_ne!(p, b);
                assert!(info.dominates(p, b), "idom must dominate {b}");

                for a in 0..n {
                    if a != b && info.dominates(a, b) {
                        assert!(info.dominates(a, p), "idom {p} must be dominated by {a}");
                    }
                }
            }
        }
    }

    #[test]
    fn dominatorsMatchNaiveSetsOnLoopsAndBranches() {
        checkDominators(4, 0, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
        checkDominators(5, 0, &[(0, 1), (1, 2), (2, 3), (3, 1), (3, 4)]);
        checkDominators(3, 0, &[(0, 0), (0, 1), (1, 2), (2, 1), (2, 0)]);
        checkDominators(2, 0, &[(1, 0)]);
        checkDominators(1, 0, &[]);
    }

    #[test]
    fn dominatorsIgnoreUnreachableRegionsAndOutOfRangeEdges() {
        let (mut succ, mut preds) = graph(6, &[(0, 1), (1, 2), (2, 1), (3, 4), (4, 5)]);
        succ[2].push(99);
        preds[1].push(77);
        let info = dominators(6, 0, &succ, &preds);
        assert!(info.reach[0] && info.reach[1] && info.reach[2]);
        assert!(!info.reach[3] && !info.reach[4] && !info.reach[5]);
        assert_eq!(info.idom[1], Some(0));
        assert_eq!(info.idom[2], Some(1));
        assert_eq!(info.idom[3], None);
        assert!(!info.dominates(0, 3));
        assert!(!info.dominates(3, 4));
        let empty = dominators(3, 9, &succ, &preds);
        assert!(empty.reach.iter().all(|r| !r));
    }

    #[test]
    fn dominatorsMatchNaiveSetsOnLargerGraph() {
        let mut edges = Vec::new();
        let mut state = 0x1234_5678u64;
        let n = 48usize;

        for u in 0..n {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);

            for k in 0..2 {
                let v = ((state >> (k * 16)) as usize) % n;
                edges.push((u, v));
            }

            if u + 1 < n {
                edges.push((u, u + 1));
            }
        }

        checkDominators(n, 0, &edges);
    }

    #[test]
    fn postdominatorsHandleBranchesAndInfiniteLoops() {
        let (succ, _) = graph(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
        let pdom = postdominators(4, &succ, &[]);
        assert!(pdom.reach[0] && pdom.reach[1] && pdom.reach[2] && pdom.reach[3]);
        assert!(pdom.dominates(3, 0));
        assert!(pdom.dominates(3, 1));
        assert!(pdom.dominates(3, 2));
        assert!(!pdom.dominates(1, 0), "branch path 2 bypasses 1");
        assert!(!pdom.dominates(2, 1));
        assert!(!pdom.dominates(0, 1));

        let (succ, _) = graph(3, &[(0, 1), (1, 0)]);
        let pdom = postdominators(3, &succ, &[]);
        assert!(!pdom.reach[0] && !pdom.reach[1]);
        assert!(pdom.reach[2]);

        let (succ, _) = graph(3, &[(0, 1), (0, 2), (1, 1)]);
        let pdom = postdominators(3, &succ, &[0]);
        assert!(pdom.dominates(0, 0));
        assert!(pdom.reach[2]);
        assert!(!pdom.reach[1], "self-loop tail cannot reach an exit");
    }

    #[test]
    fn sccsFindCyclesAndIsolatedNodes() {
        let (succ, _) = graph(7, &[(0, 1), (1, 2), (2, 0), (2, 3), (3, 4), (4, 3), (5, 5)]);
        let comps = stronglyConnectedComponents(7, &succ);
        assert_eq!(comps, vec![vec![0, 1, 2], vec![3, 4], vec![5], vec![6]]);

        let (succ, _) = graph(4, &[(0, 1), (1, 2), (2, 3)]);
        let comps = stronglyConnectedComponents(4, &succ);
        assert_eq!(comps, vec![vec![0], vec![1], vec![2], vec![3]]);
    }
}
