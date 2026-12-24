use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Section {
    pub name: String,
    pub kind: String,
    pub address: u64,
    pub size: u64,
    pub offset: u64,
    pub rawSize: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub entropy: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Import {
    pub module: String,
    pub name: String,
    pub address: u64,
    pub ordinal: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Export {
    pub name: String,
    pub address: u64,
    pub ordinal: u32,
    pub forward: Option<String>,
}

#[derive(Clone, Serialize, Default)]
pub struct StringItem {
    pub address: u64,
    pub offset: u64,
    pub value: String,
    pub encoding: String,
    pub section: String,
    pub length: u32,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct AnalysisTiming {
    pub totalMs: u64,
    pub discoverMs: u64,
    pub namingMs: u64,
    pub blocksMs: u64,
    pub annotateMs: u64,
    pub callGraphMs: u64,
    pub rttiMs: u64,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoTiming {
    pub totalUs: u64,
    pub liftUs: u64,
    pub phiUs: u64,
    pub ipdomUs: u64,
    pub simplifyUs: u64,
    pub usageUs: u64,
    pub typesUs: u64,
    pub loopsUs: u64,
    pub emitUs: u64,
    pub buildUs: u64,
    pub passes: u32,
    pub blocks: u32,
}

#[derive(Clone, Serialize, Default)]
pub struct Stats {
    pub functions: u32,
    pub instructions: u32,
    pub xrefs: u32,
    pub strings: u32,
    pub imports: u32,
    pub exports: u32,
    pub blocks: u32,
    pub thunks: u32,
    pub vtables: u32,
    pub classes: u32,
    pub relocations: u32,
}

#[derive(Clone, Serialize, Default)]
pub struct BinaryInfo {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub endian: String,
    pub entry: u64,
    pub imageBase: u64,
    pub subsystem: String,
    pub compiler: String,
    pub hash: String,
    pub debugInfo: String,
    pub protections: Vec<String>,
    pub libraries: Vec<String>,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub stats: Stats,
    pub entryName: String,
    pub warnings: Vec<String>,
}

#[derive(Clone, Serialize, Default)]
pub struct FunctionInfo {
    pub address: u64,
    pub end: u64,
    pub name: String,
    pub demangled: Option<String>,
    pub size: u64,
    pub section: String,
    pub source: String,
    pub xrefs: u32,
    pub blocks: u32,
    pub isEntry: bool,
    pub isExport: bool,
    pub isThunk: bool,
    pub thunkTarget: Option<u64>,
    pub thunkName: Option<String>,
    pub calls: Vec<u64>,
    pub callers: Vec<u64>,
    pub tailCalls: Vec<u64>,
    pub instructions: u32,
    pub complexity: u32,
    pub stackSize: u64,
    pub callingConv: String,
    pub params: u32,
    pub paramNames: Vec<String>,
    pub locals: Vec<String>,
    pub savedRegs: Vec<String>,
    pub returnsValue: bool,
    pub signature: String,
}

#[derive(Clone, Serialize, Default)]
pub struct FunctionSummary {
    pub address: u64,
    pub end: u64,
    pub name: String,
    pub demangled: Option<String>,
    pub signature: String,
    pub isEntry: bool,
}

#[derive(Clone, Serialize, Default)]
pub struct Line {
    pub address: u64,
    pub offset: Option<u64>,
    pub bytes: String,
    pub size: u32,
    pub mnemonic: String,
    pub operands: String,
    pub comment: Option<String>,
    pub target: Option<u64>,
    pub symbol: Option<String>,
    pub kind: String,
    pub flow: String,
}

#[derive(Clone, Serialize, Default)]
pub struct DisasmPage {
    pub start: u64,
    pub next: u64,
    pub items: Vec<Line>,
    pub done: bool,
    pub section: Option<String>,
    pub function: Option<String>,
}

#[derive(Clone, Serialize, Default)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: String,
    pub text: String,
    pub section: String,
    pub fromFunc: u64,
    pub toFunc: Option<u64>,
    pub toName: Option<String>,
}

#[derive(Clone, Serialize, Default)]
pub struct XrefResult {
    pub address: u64,
    pub name: Option<String>,
    pub xrefsTo: Vec<Xref>,
    pub xrefsFrom: Vec<Xref>,
}

#[derive(Clone, Serialize, Default)]
pub struct Patch {
    pub address: u64,
    pub offset: u64,
    pub before: String,
    pub after: String,
    pub size: u32,
}

#[derive(Clone, Serialize, Default)]
pub struct HexPage {
    pub offset: u64,
    pub hex: String,
    pub total: u64,
}

#[derive(Clone, Serialize, Default)]
pub struct SearchHit {
    pub address: u64,
    pub offset: Option<u64>,
    pub preview: String,
}

#[derive(Clone, Serialize, Default)]
pub struct GraphNode {
    pub address: u64,
    pub label: String,
    pub lines: Vec<Line>,
    pub terminator: String,
}

#[derive(Clone, Serialize, Default)]
pub struct GraphEdge {
    pub from: u64,
    pub to: u64,
    pub kind: String,
    pub label: Option<String>,
}

#[derive(Clone, Serialize, Default)]
pub struct FunctionGraph {
    pub function: FunctionInfo,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoVar {
    pub name: String,
    pub kind: String,
    pub typeName: String,
    pub stackOffset: Option<i64>,
    pub register: Option<String>,
    pub size: u8,
    pub references: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoSignature {
    pub name: String,
    pub returnType: String,
    pub callingConv: String,
    pub text: String,
    pub params: Vec<PseudoVar>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoGlobal {
    pub name: String,
    pub address: u64,
    pub typeName: String,
    pub size: u8,
    pub isString: bool,
    pub references: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoField {
    pub offset: i64,
    pub size: u8,
    pub typeName: String,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoStruct {
    pub name: String,
    pub size: u32,
    pub fields: Vec<PseudoField>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoUnsupported {
    pub address: u64,
    pub block: Option<usize>,
    pub text: String,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoBlock {
    pub index: usize,
    pub start: u64,
    pub end: u64,
    pub predecessors: Vec<usize>,
    pub successors: Vec<usize>,
    pub terminator: String,
    pub loopHeader: bool,
    pub statementIds: Vec<u32>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoCase {
    pub label: String,
    pub value: Option<u64>,
    pub address: Option<u64>,
    pub block: Option<usize>,
    pub statements: Vec<PseudoStmt>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoStmt {
    pub id: u32,
    pub kind: String,
    pub text: String,
    pub address: Option<u64>,
    pub addresses: Vec<u64>,
    pub block: Option<usize>,
    pub blockStart: Option<u64>,
    pub condition: Option<String>,
    pub init: Option<String>,
    pub step: Option<String>,
    pub target: Option<u64>,
    pub targetBlock: Option<usize>,
    pub children: Vec<PseudoStmt>,
    pub elseChildren: Vec<PseudoStmt>,
    pub cases: Vec<PseudoCase>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct PseudoResult {
    pub address: u64,
    pub name: String,
    pub code: String,
    pub lifted: u32,
    pub total: u32,
    pub note: Option<String>,
    pub signature: PseudoSignature,
    pub params: Vec<PseudoVar>,
    pub locals: Vec<PseudoVar>,
    pub globals: Vec<PseudoGlobal>,
    pub structs: Vec<PseudoStruct>,
    #[serde(skip_serializing)]
    pub statements: Vec<PseudoStmt>,
    #[serde(skip_serializing)]
    pub blocks: Vec<PseudoBlock>,
    pub unsupported: Vec<PseudoUnsupported>,
    pub warnings: Vec<String>,
    pub truncated: bool,
    pub timing: PseudoTiming,
}

impl PseudoResult {
    fn visitStmts(stmts: &[PseudoStmt], address: u64, out: &mut Vec<u32>) {
        for s in stmts {
            if s.address == Some(address) || s.addresses.contains(&address) {
                out.push(s.id);
            }
            Self::visitStmts(&s.children, address, out);
            Self::visitStmts(&s.elseChildren, address, out);

            for c in &s.cases {
                Self::visitStmts(&c.statements, address, out);
            }
        }
    }

    pub fn statementsAt(&self, address: u64) -> Vec<u32> {
        let mut out = Vec::new();
        Self::visitStmts(&self.statements, address, &mut out);
        out
    }

    fn findStmt(stmts: &[PseudoStmt], id: u32) -> Option<&PseudoStmt> {
        for s in stmts {
            if s.id == id {
                return Some(s);
            }

            if let Some(hit) = Self::findStmt(&s.children, id).or_else(|| Self::findStmt(&s.elseChildren, id)) {
                return Some(hit);
            }

            for c in &s.cases {
                if let Some(hit) = Self::findStmt(&c.statements, id) {
                    return Some(hit);
                }
            }
        }

        None
    }

    pub fn statement(&self, id: u32) -> Option<&PseudoStmt> {
        Self::findStmt(&self.statements, id)
    }

    pub fn statementsInBlock(&self, block: usize) -> Vec<u32> {
        self.blocks.get(block).map(|b| b.statementIds.clone()).unwrap_or_default()
    }

    pub fn variable(&self, name: &str) -> Option<&PseudoVar> {
        self.params.iter().chain(self.locals.iter()).find(|v| v.name == name)
    }
}

#[derive(Clone, Serialize, Default)]
pub struct PatchResult {
    pub patch: Option<Patch>,
    pub patches: Vec<Patch>,
}

#[derive(Clone, Serialize, Default)]
pub struct CallNode {
    pub address: u64,
    pub name: String,
    pub isLibrary: bool,
    pub isEntry: bool,
    pub calls: u32,
    pub callers: u32,
    pub recursive: bool,
}

#[derive(Clone, Serialize, Default)]
pub struct CallEdge {
    pub from: u64,
    pub to: u64,
    pub kind: String,
}

#[derive(Clone, Serialize, Default)]
pub struct CallGraph {
    pub nodes: Vec<CallNode>,
    pub edges: Vec<CallEdge>,
}

#[derive(Clone, Serialize, Default)]
pub struct VTable {
    pub address: u64,
    pub name: String,
    pub className: Option<String>,
    pub methods: Vec<u64>,
    pub methodNames: Vec<String>,
    pub fromRtti: bool,
}

#[derive(Clone, Serialize, Default)]
pub struct RttiClass {
    pub address: u64,
    pub name: String,
    pub vtable: Option<u64>,
    pub bases: Vec<String>,
    pub flavor: String,
}

#[derive(Clone, Serialize, Default)]
pub struct PatternHit {
    pub address: u64,
    pub offset: Option<u64>,
    pub section: String,
    pub preview: String,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Reloc {
    pub address: u64,
    pub kind: String,
    pub symbol: Option<String>,
    pub addend: i64,
}

#[derive(Clone, Serialize, Default)]
pub struct DiffSection {
    pub name: String,
    pub status: String,
    pub changed: u64,
    pub sizeA: u64,
    pub sizeB: u64,
}

#[derive(Clone, Serialize, Default)]
pub struct DiffFunction {
    pub name: String,
    pub addressA: Option<u64>,
    pub addressB: Option<u64>,
    pub status: String,
    pub changed: u32,
}

#[derive(Clone, Serialize, Default)]
pub struct DiffResult {
    pub equal: bool,
    pub changedBytes: u64,
    pub sections: Vec<DiffSection>,
    pub functions: Vec<DiffFunction>,
    pub patches: Vec<Patch>,
}

#[derive(Clone, Serialize, Default)]
pub struct EmuResult {
    pub stopped: String,
    pub steps: u32,
    pub address: u64,
    pub value: u64,
    pub flags: BTreeMap<String, bool>,
    pub output: String,
    pub calls: Vec<String>,
}

#[derive(Clone, Serialize, Default)]
pub struct EmuRun {
    pub start: u64,
    pub args: Vec<u64>,
    pub maxSteps: u32,
}
