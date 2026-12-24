use super::*;

impl<'a> Decomp<'a> {
    pub(super) fn buildBlocks(&self, loopHeaders: &HashSet<usize>, blockIds: &HashMap<usize, Vec<u32>>) -> Vec<PseudoBlock> {
        let n = self.f.blocks.len();
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];

        for (i, b) in self.f.blocks.iter().enumerate() {
            for &s in &b.succ {
                if s < n && !preds[s].contains(&i) {
                    preds[s].push(i);
                }
            }
        }

        self.f.blocks.iter().enumerate().map(|(i, b)| PseudoBlock {
            index: i,
            start: b.start,
            end: b.end,
            predecessors: preds[i].clone(),
            successors: b.succ.iter().copied().filter(|s| *s < n).collect(),
            terminator: b.term.clone(),
            loopHeader: loopHeaders.contains(&i),
            statementIds: blockIds.get(&i).cloned().unwrap_or_default(),
        }).collect()
    }

}

pub(super) fn assignStatementIds(stmts: &mut [PseudoStmt], blocks: &[super::super::Block], nextId: &mut u32, blockIds: &mut HashMap<usize, Vec<u32>>) {
    for s in stmts {
        *nextId += 1;
        s.id = *nextId;

        if let Some(b) = s.block {
            if let Some(blk) = blocks.get(b) {
                s.blockStart = Some(blk.start);
            }

            blockIds.entry(b).or_default().push(s.id);
        }
        for addr in &s.addresses {
            let pos = blocks.partition_point(|blk| blk.start <= *addr);

            if pos > 0 {
                let bi = pos - 1;
                if *addr >= blocks[bi].start && *addr < blocks[bi].end {
                    let list = blockIds.entry(bi).or_default();

                    if !list.contains(&s.id) {
                        list.push(s.id);
                    }
                }
            }
        }

        assignStatementIds(&mut s.children, blocks, nextId, blockIds);
        assignStatementIds(&mut s.elseChildren, blocks, nextId, blockIds);

        for c in &mut s.cases {
            assignStatementIds(&mut c.statements, blocks, nextId, blockIds);
        }
    }
}

