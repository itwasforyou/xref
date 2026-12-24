//! Graph helpers for structured control-flow analysis.
//!
//! The dominator implementation uses the Cooper-Harvey-Kennedy iterative
//! algorithm. It runs in near-linear time on real functions and avoids the
//! O(n^2) memory and O(n^3) time of naive sets-of-dominators dataflow, which
//! matters for the very large functions found in protected binaries.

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

/// Computes reachability, immediate dominators and dominance intervals from `root`.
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

    // Dominance intervals over the dominator tree for O(1) dominance queries.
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
