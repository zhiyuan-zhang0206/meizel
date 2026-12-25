use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_source_file::LineIndex;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::{Acquisition, Code, EntropySite, Problem, Sources, Unless};
use crate::tables::{judged, tables, unjudged};

const LOOP_CLOCK: &str = "asyncio.loop.time";
const COUNTER_FACTORY: &str = "itertools.count";

fn called_name(callee: &ast::Expr) -> &str {
    match callee {
        ast::Expr::Name(n) => n.id.as_str(),
        ast::Expr::Attribute(a) => a.attr.as_str(),
        _ => "",
    }
}

fn is_none_expr(expr: &ast::Expr) -> bool {
    matches!(expr, ast::Expr::NoneLiteral(_))
}

fn is_missing(expr: &ast::Expr, optional: &FxHashSet<String>) -> bool {
    is_none_expr(expr) || matches!(expr, ast::Expr::Name(n) if optional.contains(n.id.as_str()))
}

pub fn spares(call: &ast::ExprCall, unless: Option<&Unless>, optional: &FxHashSet<String>) -> bool {
    let Some(u) = unless else {
        return false;
    };
    for kw in &call.arguments.keywords {
        if kw.arg.as_deref() == Some(u.parameter.as_str()) {
            return !is_missing(&kw.value, optional);
        }
    }
    let Some(pos) = u.position else {
        return false;
    };
    if call.arguments.args.len() <= pos {
        return false;
    }
    if call.arguments.args[..=pos]
        .iter()
        .any(|a| matches!(a, ast::Expr::Starred(_)))
    {
        return false;
    }
    !is_missing(&call.arguments.args[pos], optional)
}

fn is_literal_eval_non_none(expr: &ast::Expr) -> bool {
    match expr {
        ast::Expr::NoneLiteral(_) => false,
        ast::Expr::BooleanLiteral(_)
        | ast::Expr::NumberLiteral(_)
        | ast::Expr::StringLiteral(_)
        | ast::Expr::BytesLiteral(_)
        | ast::Expr::EllipsisLiteral(_) => true,
        ast::Expr::UnaryOp(u) if matches!(u.op, ast::UnaryOp::UAdd | ast::UnaryOp::USub) => {
            matches!(&*u.operand, ast::Expr::NumberLiteral(_))
        }
        ast::Expr::Tuple(t) => t.elts.iter().all(is_literal_eval_any),
        ast::Expr::List(l) => l.elts.iter().all(is_literal_eval_any),
        ast::Expr::Set(s) => s.elts.iter().all(is_literal_eval_any),
        ast::Expr::Dict(d) => d.items.iter().all(|it| {
            it.key.as_ref().is_some_and(is_literal_eval_any) && is_literal_eval_any(&it.value)
        }),
        _ => false,
    }
}

fn is_literal_eval_any(expr: &ast::Expr) -> bool {
    matches!(expr, ast::Expr::NoneLiteral(_)) || is_literal_eval_non_none(expr)
}

fn ambient_seed(call: &ast::ExprCall) -> bool {
    let seed = if call.arguments.args.len() == 1 && call.arguments.keywords.is_empty() {
        &call.arguments.args[0]
    } else if call.arguments.args.is_empty()
        && call.arguments.keywords.len() == 1
        && call.arguments.keywords[0].arg.as_deref() == Some("x")
    {
        &call.arguments.keywords[0].value
    } else {
        return true;
    };
    !is_literal_eval_non_none(seed)
}

fn own_facts(
    func: &ast::StmtFunctionDef,
    line_index: &LineIndex,
) -> (bool, BTreeMap<String, usize>, bool) {
    struct Finder<'a> {
        line_index: &'a LineIndex,
        sleeps: bool,
        expands: bool,
        calls: BTreeMap<String, usize>,
        caller_exempt: FxHashSet<&'static str>,
    }
    impl<'s, 'a> Visitor<'s> for Finder<'a> {
        fn visit_stmt(&mut self, s: &'s ast::Stmt) {
            if matches!(s, ast::Stmt::FunctionDef(_) | ast::Stmt::ClassDef(_)) {
                return;
            }
            walk_stmt(self, s);
        }
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if matches!(e, ast::Expr::Lambda(_)) {
                return;
            }
            if let ast::Expr::Call(c) = e {
                if called_name(&c.func).to_lowercase().contains("sleep") {
                    self.sleeps = true;
                }
                if let ast::Expr::Attribute(a) = &*c.func
                    && self.caller_exempt.contains(a.attr.as_str())
                {
                    self.expands = true;
                }
                if let ast::Expr::Name(n) = &*c.func {
                    let line = self.line_index.line_index(c.range_start).get();
                    self.calls.entry(n.id.to_string()).or_insert(line);
                }
            }
            walk_expr(self, e);
        }
    }
    let caller_exempt: FxHashSet<&'static str> = tables()
        .method_reads
        .iter()
        .filter(|(_, m)| m.caller_exempt)
        .map(|(&k, _)| k)
        .collect();
    let mut f = Finder {
        line_index,
        sleeps: false,
        expands: false,
        calls: BTreeMap::new(),
        caller_exempt,
    };
    for s in &func.body {
        f.visit_stmt(s);
    }
    (f.sleeps, f.calls, f.expands)
}

fn bound_names(target: &ast::Expr, out: &mut Vec<String>) {
    match target {
        ast::Expr::Name(n) => out.push(n.id.to_string()),
        ast::Expr::Starred(s) => bound_names(&s.value, out),
        ast::Expr::Tuple(t) => {
            for e in &t.elts {
                bound_names(e, out);
            }
        }
        ast::Expr::List(l) => {
            for e in &l.elts {
                bound_names(e, out);
            }
        }
        _ => {}
    }
}

fn expr_mentions(expr: &ast::Expr, names: &FxHashSet<String>) -> bool {
    struct Mention<'a> {
        names: &'a FxHashSet<String>,
        hit: bool,
    }
    impl<'s, 'a> Visitor<'s> for Mention<'a> {
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if self.hit {
                return;
            }
            if let ast::Expr::Name(n) = e
                && self.names.contains(n.id.as_str())
            {
                self.hit = true;
                return;
            }
            walk_expr(self, e);
        }
    }
    let mut m = Mention { names, hit: false };
    m.visit_expr(expr);
    m.hit
}

fn caller_names(func: &ast::StmtFunctionDef) -> FxHashSet<String> {
    let mut owned = FxHashSet::default();
    for p in func
        .parameters
        .posonlyargs
        .iter()
        .chain(func.parameters.args.iter())
        .chain(func.parameters.kwonlyargs.iter())
    {
        owned.insert(p.parameter.name.to_string());
    }
    if let Some(ref v) = func.parameters.vararg {
        owned.insert(v.name.to_string());
    }
    if let Some(ref k) = func.parameters.kwarg {
        owned.insert(k.name.to_string());
    }
    owned.remove("self");
    owned.remove("cls");

    let mut derived = FxHashSet::default();
    let mut lost = FxHashSet::default();

    struct BindWalker<'a> {
        owned: &'a FxHashSet<String>,
        derived: &'a mut FxHashSet<String>,
        lost: &'a mut FxHashSet<String>,
    }
    impl<'a> BindWalker<'a> {
        fn record(&mut self, target: &ast::Expr, src: Option<&ast::Expr>) {
            let mut names = Vec::new();
            bound_names(target, &mut names);
            let from_owned = src.is_some_and(|e| expr_mentions(e, self.owned));
            for n in names {
                if from_owned {
                    self.derived.insert(n);
                } else {
                    self.lost.insert(n);
                }
            }
        }
    }
    impl<'s, 'a> Visitor<'s> for BindWalker<'a> {
        fn visit_stmt(&mut self, s: &'s ast::Stmt) {
            if matches!(s, ast::Stmt::FunctionDef(_) | ast::Stmt::ClassDef(_)) {
                return;
            }
            match s {
                ast::Stmt::Assign(a) => {
                    for t in &a.targets {
                        self.record(t, Some(&a.value));
                    }
                }
                ast::Stmt::AnnAssign(a) if a.value.is_some() => {
                    self.record(&a.target, a.value.as_deref());
                }
                ast::Stmt::AugAssign(a) => {
                    self.record(&a.target, None);
                }
                ast::Stmt::For(f) => {
                    self.record(&f.target, Some(&f.iter));
                }
                _ => {}
            }
            walk_stmt(self, s);
        }
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if matches!(e, ast::Expr::Lambda(_)) {
                return;
            }
            if let ast::Expr::Named(ne) = e {
                self.record(&ne.target, Some(&ne.value));
            }
            walk_expr(self, e);
        }
        fn visit_comprehension(&mut self, comp: &'s ast::Comprehension) {
            self.record(&comp.target, Some(&comp.iter));
            walk_expr(self, &comp.iter);
            for i in &comp.ifs {
                walk_expr(self, i);
            }
        }
    }

    let mut bw = BindWalker {
        owned: &owned,
        derived: &mut derived,
        lost: &mut lost,
    };
    for s in &func.body {
        bw.visit_stmt(s);
    }
    owned
        .union(&derived)
        .filter(|n| !lost.contains(*n))
        .cloned()
        .collect()
}

fn optional_parameters(func: &ast::StmtFunctionDef) -> FxHashSet<String> {
    let mut optional = FxHashSet::default();
    for p in func
        .parameters
        .posonlyargs
        .iter()
        .chain(func.parameters.args.iter())
        .chain(func.parameters.kwonlyargs.iter())
    {
        if p.default.as_deref().is_some_and(is_none_expr) {
            optional.insert(p.parameter.name.to_string());
        }
    }
    if optional.is_empty() {
        return optional;
    }
    struct RebindFinder<'a>(&'a mut FxHashSet<String>);
    impl<'s, 'a> Visitor<'s> for RebindFinder<'a> {
        fn visit_stmt(&mut self, s: &'s ast::Stmt) {
            if matches!(s, ast::Stmt::FunctionDef(_) | ast::Stmt::ClassDef(_)) {
                return;
            }
            walk_stmt(self, s);
        }
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if let ast::Expr::Name(n) = e
                && matches!(n.ctx, ast::ExprContext::Store | ast::ExprContext::Del)
            {
                self.0.remove(n.id.as_str());
            }
            walk_expr(self, e);
        }
    }
    let mut rf = RebindFinder(&mut optional);
    for s in &func.body {
        rf.visit_stmt(s);
    }
    optional
}

#[derive(Debug, Clone)]
struct Frame {
    name: String,
    top_level: bool,
    sleeps: bool,
    calls: BTreeMap<String, usize>,
    wrapper: bool,
    reads: Vec<Acquisition>,
    caller: FxHashSet<String>,
    optional: FxHashSet<String>,
}

pub struct AmbientRecorder<'s> {
    pub sources: &'s Sources,
    pub items: Vec<Acquisition>,
    open: Vec<Frame>,
    reads: Vec<Vec<Acquisition>>,
    done: Vec<Frame>,
    unjudged_set: BTreeSet<(usize, String)>,
}

impl<'s> AmbientRecorder<'s> {
    pub fn new(sources: &'s Sources) -> Self {
        Self {
            sources,
            items: Vec::new(),
            open: Vec::new(),
            reads: Vec::new(),
            done: Vec::new(),
            unjudged_set: BTreeSet::new(),
        }
    }

    pub fn enter(&mut self, func: &ast::StmtFunctionDef, top_level: bool, line_index: &LineIndex) {
        let (sleeps, calls, expands) = own_facts(func, line_index);
        let caller = if expands {
            caller_names(func)
        } else {
            FxHashSet::default()
        };
        let optional = optional_parameters(func);
        self.open.push(Frame {
            name: func.name.to_string(),
            top_level,
            sleeps,
            calls,
            wrapper: false,
            reads: Vec::new(),
            caller,
            optional,
        });
        self.reads.push(Vec::new());
    }

    pub fn leave(&mut self, wrapper: bool) {
        let mut frame = self.open.pop().unwrap();
        frame.wrapper = wrapper;
        frame.reads = self.reads.pop().unwrap();
        self.done.push(frame);
    }

    pub fn imported(&mut self, origin: &str, line: usize) {
        if let Some(kind) = self.sources.names.get(origin)
            && !self.sources.uses.contains(origin)
        {
            self.items.push(Acquisition {
                line,
                kind: kind.clone(),
                target: origin.to_string(),
            });
        }
    }

    pub fn used(&mut self, dotted: &str, bound: &str, line: usize) {
        if self.sources.uses.contains(bound) {
            if let Some(kind) = self.sources.names.get(bound) {
                self.items.push(Acquisition {
                    line,
                    kind: kind.clone(),
                    target: bound.to_string(),
                });
            }
            return;
        }
        if let Some(reading) = judged(dotted) {
            let j = reading.judgment;
            if !j.kinds.is_empty() && j.unless.is_none() {
                if j.interval {
                    if let Some(top) = self.reads.last_mut() {
                        top.push(Acquisition {
                            line,
                            kind: "monotonic".to_string(),
                            target: reading.name,
                        });
                    }
                } else {
                    for &k in j.kinds {
                        self.items.push(Acquisition {
                            line,
                            kind: k.to_string(),
                            target: reading.name.clone(),
                        });
                    }
                }
                return;
            }
        } else if unjudged(dotted) {
            self.unjudged_set.insert((line, dotted.to_string()));
        }
        let parts: Vec<&str> = dotted.split('.').collect();
        let bound_len = bound.split('.').count();
        for end in (bound_len + 1)..=parts.len() {
            let prefix = parts[..end].join(".");
            if let Some(kind) = self.sources.names.get(&prefix) {
                self.items.push(Acquisition {
                    line,
                    kind: kind.clone(),
                    target: prefix,
                });
                return;
            }
        }
    }

    pub fn called(
        &mut self,
        callee: Option<&str>,
        call: &ast::ExprCall,
        line: usize,
        loop_clock: bool,
    ) {
        if let Some(c) = callee
            && tables().seedable_generators.contains(c)
            && ambient_seed(call)
        {
            self.items.push(Acquisition {
                line,
                kind: "random".to_string(),
                target: c.to_string(),
            });
        }
        if loop_clock && let Some(top) = self.reads.last_mut() {
            top.push(Acquisition {
                line,
                kind: "monotonic".to_string(),
                target: LOOP_CLOCK.to_string(),
            });
        }
        let empty_opt = FxHashSet::default();
        let opt = self.open.last().map(|f| &f.optional).unwrap_or(&empty_opt);

        // conditional
        if let Some(c) = callee
            && let Some(reading) = judged(c)
            && reading.name == c
            && !reading.judgment.kinds.is_empty()
            && let Some(ref u) = reading.judgment.unless
        {
            let us = Unless {
                parameter: u.parameter.to_string(),
                position: u.position,
            };
            if !spares(call, Some(&us), opt) {
                for &k in reading.judgment.kinds {
                    self.items.push(Acquisition {
                        line,
                        kind: k.to_string(),
                        target: format!("{c}()"),
                    });
                }
            }
        }

        // method reads
        if callee.is_none()
            && let ast::Expr::Attribute(a) = &*call.func
            && let Some(m) = tables().method_reads.get(a.attr.as_str())
        {
            let us = m.unless.map(|u| Unless {
                parameter: u.parameter.to_string(),
                position: u.position,
            });
            let spared = spares(call, us.as_ref(), opt);
            let exempt = m.caller_exempt
                && self
                    .open
                    .last()
                    .is_some_and(|f| expr_mentions(&a.value, &f.caller));
            if !spared && !exempt {
                self.items.push(Acquisition {
                    line,
                    kind: m.kind.to_string(),
                    target: m.target.to_string(),
                });
            }
        }

        // policy readers
        if let Some(c) = callee
            && let Some(kind) = self.sources.calls.get(c)
            && !spares(call, self.sources.unless.get(c), opt)
        {
            self.items.push(Acquisition {
                line,
                kind: kind.clone(),
                target: c.to_string(),
            });
        }
    }

    pub fn unjudged_problems(&self) -> Vec<Problem> {
        self.unjudged_set
            .iter()
            .map(|(line, dotted)| Problem {
                line: *line,
                code: Code::AmbientUnjudged,
                message: format!(
                    "`{dotted}` is a member of a channel module that the ambient surface does not judge: add it to a group of meizel/language/python/surface/surface.py, with the kind of read it is or, as `None`, the reason it is not one"
                ),
            })
            .collect()
    }

    pub fn finish(&mut self) -> Vec<Acquisition> {
        let mut local: FxHashMap<&str, &Frame> = FxHashMap::default();
        for f in &self.done {
            if f.top_level {
                local.insert(f.name.as_str(), f);
            }
        }
        let mut waiting: FxHashSet<&str> = local
            .iter()
            .filter(|(_, f)| f.sleeps)
            .map(|(&n, _)| n)
            .collect();
        let mut grew = true;
        while grew {
            grew = false;
            for (&name, f) in &local {
                if !waiting.contains(name) && f.calls.keys().any(|c| waiting.contains(c.as_str())) {
                    waiting.insert(name);
                    grew = true;
                }
            }
        }
        let clocks: FxHashSet<&str> = local
            .iter()
            .filter(|(_, f)| f.wrapper && f.reads.len() == 1)
            .map(|(&n, _)| n)
            .collect();

        for f in &self.done {
            if f.sleeps || f.calls.keys().any(|c| waiting.contains(c.as_str())) {
                self.items.extend(f.reads.iter().cloned());
                for (name, &line) in &f.calls {
                    if clocks.contains(name.as_str()) {
                        self.items.push(Acquisition {
                            line,
                            kind: "monotonic".to_string(),
                            target: format!("{name}()"),
                        });
                    }
                }
            }
        }
        self.items.sort();
        std::mem::take(&mut self.items)
    }
}

// --- Fake Entropy ---

pub fn is_loop_clock(call: &ast::ExprCall, dotted: &dyn Fn(&ast::Expr) -> Option<String>) -> bool {
    let ast::Expr::Attribute(a) = &*call.func else {
        return false;
    };
    if a.attr.as_str() != "time" || !call.arguments.args.is_empty() {
        return false;
    }
    match &*a.value {
        ast::Expr::Call(inner) => matches!(
            dotted(&inner.func).as_deref(),
            Some("asyncio.get_running_loop" | "asyncio.get_event_loop")
        ),
        ast::Expr::Name(n) => matches!(n.id.as_str(), "loop" | "_loop" | "event_loop"),
        ast::Expr::Attribute(attr) => matches!(attr.attr.as_str(), "loop" | "_loop" | "event_loop"),
        _ => false,
    }
}

fn clock_call(expr: &ast::Expr, dotted: &dyn Fn(&ast::Expr) -> Option<String>) -> Option<String> {
    let ast::Expr::Call(c) = expr else {
        return None;
    };
    if !c.arguments.args.is_empty() || !c.arguments.keywords.is_empty() {
        return None;
    }
    if let Some(d) = dotted(&c.func)
        && tables().interval_clocks.contains(d.as_str())
    {
        return Some(d);
    }
    if is_loop_clock(c, dotted) {
        Some("loop.time".to_string())
    } else {
        None
    }
}

pub fn wrapper_clock(
    func: &ast::StmtFunctionDef,
    dotted: &dyn Fn(&ast::Expr) -> Option<String>,
    method: bool,
) -> Option<String> {
    let p = &func.parameters;
    let receiver =
        method && p.args.len() == 1 && matches!(p.args[0].parameter.name.as_str(), "self" | "cls");
    if (!p.args.is_empty() && !receiver)
        || !p.posonlyargs.is_empty()
        || !p.kwonlyargs.is_empty()
        || p.vararg.is_some()
        || p.kwarg.is_some()
    {
        return None;
    }
    let stmts: Vec<&ast::Stmt> = func
        .body
        .iter()
        .filter(|s| {
            !matches!(s, ast::Stmt::Expr(e) if matches!(&*e.value, ast::Expr::StringLiteral(_) | ast::Expr::NumberLiteral(_) | ast::Expr::BooleanLiteral(_) | ast::Expr::NoneLiteral(_) | ast::Expr::BytesLiteral(_) | ast::Expr::EllipsisLiteral(_)))
        })
        .collect();
    if stmts.len() != 1 {
        return None;
    }
    let ast::Stmt::Return(r) = stmts[0] else {
        return None;
    };
    clock_call(r.value.as_deref()?, dotted)
}

pub fn value_wrapper(
    value: &ast::Expr,
    dotted: &dyn Fn(&ast::Expr) -> Option<String>,
) -> Option<String> {
    match value {
        ast::Expr::Name(_) | ast::Expr::Attribute(_) => {
            let name = dotted(value)?;
            tables()
                .interval_clocks
                .contains(name.as_str())
                .then_some(name)
        }
        ast::Expr::Lambda(l) => {
            let bare = l.parameters.as_ref().is_none_or(|p| {
                p.args.is_empty()
                    && p.posonlyargs.is_empty()
                    && p.kwonlyargs.is_empty()
                    && p.vararg.is_none()
                    && p.kwarg.is_none()
            });
            if bare {
                clock_call(&l.body, dotted)
            } else {
                None
            }
        }
        ast::Expr::Call(c) => {
            if dotted(&c.func).as_deref() == Some("functools.partial")
                && c.arguments.args.len() == 1
                && c.arguments.keywords.is_empty()
            {
                let name = dotted(&c.arguments.args[0])?;
                tables()
                    .interval_clocks
                    .contains(name.as_str())
                    .then_some(name)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn is_counter_factory(callee: Option<&str>) -> bool {
    callee == Some(COUNTER_FACTORY)
}

pub fn entropy_function_sites(
    body: &[ast::Stmt],
    line_index: &LineIndex,
    dotted: &dyn Fn(&ast::Expr) -> Option<String>,
    unbound: &dyn Fn(&str) -> bool,
    counters: &FxHashSet<String>,
) -> Vec<EntropySite> {
    let id_re = Regex::new(r"(?:^|_)(?:id|ids|key|seed|nonce|salt|token|uuid)$").unwrap();
    let formats = ["str", "repr", "hex", "oct", "bin", "format", "hash"];
    let digests = [
        "hashlib.md5",
        "hashlib.sha1",
        "hashlib.sha256",
        "hashlib.sha512",
        "hashlib.blake2b",
        "uuid.uuid3",
        "uuid.uuid5",
        "uuid.UUID",
        "random.Random",
        "random.seed",
    ];
    let carriers = [
        "int", "float", "abs", "round", "str", "repr", "hex", "oct", "bin", "format", "hash",
    ];
    let methods = ["hex", "to_bytes", "encode"];

    struct Collect<'a> {
        assigns: Vec<(Vec<&'a ast::Expr>, &'a ast::Expr)>,
        fvals: Vec<(usize, &'a ast::Expr)>,
        calls: Vec<(usize, &'a ast::ExprCall)>,
        bits: Vec<(usize, &'static str, &'a ast::Expr, &'a ast::Expr)>,
        line_index: &'a LineIndex,
    }
    impl<'a> Visitor<'a> for Collect<'a> {
        fn visit_stmt(&mut self, s: &'a ast::Stmt) {
            if matches!(s, ast::Stmt::FunctionDef(_) | ast::Stmt::ClassDef(_)) {
                return;
            }
            match s {
                ast::Stmt::Assign(a) => {
                    self.assigns.push((a.targets.iter().collect(), &a.value));
                }
                ast::Stmt::AnnAssign(a) => {
                    if let Some(ref v) = a.value {
                        self.assigns.push((vec![&*a.target], v));
                    }
                }
                ast::Stmt::AugAssign(a) => {
                    self.assigns.push((vec![&*a.target], &a.value));
                }
                _ => {}
            }
            walk_stmt(self, s);
        }
        fn visit_expr(&mut self, e: &'a ast::Expr) {
            match e {
                ast::Expr::Named(ne) => {
                    self.assigns.push((vec![&*ne.target], &ne.value));
                }
                ast::Expr::Call(c) => {
                    let line = self.line_index.line_index(c.range_start).get();
                    self.calls.push((line, c));
                }
                ast::Expr::BinOp(b) => {
                    let op_s = match b.op {
                        ast::Operator::Mod => Some("%"),
                        ast::Operator::BitAnd => Some("&"),
                        ast::Operator::BitOr => Some("|"),
                        ast::Operator::BitXor => Some("^"),
                        ast::Operator::LShift => Some("<<"),
                        ast::Operator::RShift => Some(">>"),
                        _ => None,
                    };
                    if let Some(op) = op_s {
                        let line = self.line_index.line_index(b.range.start()).get();
                        self.bits.push((line, op, &b.left, &b.right));
                    }
                }
                _ => {}
            }
            walk_expr(self, e);
        }
        fn visit_f_string(&mut self, f_string: &'a ast::FString) {
            for part in &f_string.elements {
                if let ast::InterpolatedStringElement::Interpolation(fe) = part {
                    let line = self.line_index.line_index(fe.range.start()).get();
                    self.fvals.push((line, &fe.expression));
                    self.visit_expr(&fe.expression);
                }
            }
        }
    }

    let mut c = Collect {
        assigns: Vec::new(),
        fvals: Vec::new(),
        calls: Vec::new(),
        bits: Vec::new(),
        line_index,
    };
    for s in body {
        c.visit_stmt(s);
    }

    let callee_of = |func: &ast::Expr| -> Option<String> {
        let found = dotted(func);
        if found.is_none()
            && let ast::Expr::Name(n) = func
            && unbound(n.id.as_str())
        {
            return Some(n.id.to_string());
        }
        found
    };
    fn last_of(e: &ast::Expr) -> &str {
        match e {
            ast::Expr::Attribute(a) => a.attr.as_str(),
            ast::Expr::Name(n) => n.id.as_str(),
            _ => "",
        }
    }
    let source_of = |e: &ast::Expr| -> Option<String> {
        let ast::Expr::Call(call) = e else {
            return None;
        };
        let cal = callee_of(&call.func);
        if let Some(ref cs) = cal
            && tables().interval_clocks.contains(cs.as_str())
        {
            return Some(cs.clone());
        }
        if is_loop_clock(call, dotted) {
            return Some("loop.time".to_string());
        }
        let ast::Expr::Name(n) = &*call.func else {
            return None;
        };
        if cal.as_deref() != Some(n.id.as_str()) {
            return None;
        }
        if n.id.as_str() == "id" && call.arguments.args.len() == 1 {
            return Some("id".to_string());
        }
        if n.id.as_str() == "next"
            && !call.arguments.args.is_empty()
            && counters.contains(last_of(&call.arguments.args[0]))
        {
            return Some(COUNTER_FACTORY.to_string());
        }
        None
    };

    let mut names: FxHashMap<String, String> = FxHashMap::default();
    let reading_of = |expr: &ast::Expr, names: &FxHashMap<String, String>| -> Option<String> {
        fn rec(
            e: &ast::Expr,
            names: &FxHashMap<String, String>,
            source_of: &dyn Fn(&ast::Expr) -> Option<String>,
            callee_of: &dyn Fn(&ast::Expr) -> Option<String>,
            carriers: &[&str],
        ) -> Option<String> {
            if let Some(s) = source_of(e) {
                return Some(s);
            }
            match e {
                ast::Expr::Name(n) => names.get(n.id.as_str()).cloned(),
                ast::Expr::Attribute(a) => names.get(&format!(".{}", a.attr)).cloned(),
                ast::Expr::BinOp(b)
                    if !matches!(
                        b.op,
                        ast::Operator::Sub
                            | ast::Operator::Mod
                            | ast::Operator::BitAnd
                            | ast::Operator::BitOr
                            | ast::Operator::BitXor
                            | ast::Operator::LShift
                            | ast::Operator::RShift
                    ) =>
                {
                    rec(&b.left, names, source_of, callee_of, carriers)
                        .or_else(|| rec(&b.right, names, source_of, callee_of, carriers))
                }
                ast::Expr::UnaryOp(u) => rec(&u.operand, names, source_of, callee_of, carriers),
                ast::Expr::If(ie) => rec(&ie.body, names, source_of, callee_of, carriers)
                    .or_else(|| rec(&ie.orelse, names, source_of, callee_of, carriers)),
                ast::Expr::Call(call) => {
                    let cal = callee_of(&call.func)?;
                    if carriers.contains(&cal.as_str()) {
                        call.arguments
                            .args
                            .iter()
                            .find_map(|a| rec(a, names, source_of, callee_of, carriers))
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        rec(expr, names, &source_of, &callee_of, &carriers)
    };

    for _ in 0..2 {
        for (targets, value) in &c.assigns {
            if let Some(r) = reading_of(value, &names) {
                for t in targets {
                    match t {
                        ast::Expr::Name(n) => {
                            names.insert(n.id.to_string(), r.clone());
                        }
                        ast::Expr::Attribute(a) => {
                            names.insert(format!(".{}", a.attr), r.clone());
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let mut found: BTreeSet<EntropySite> = BTreeSet::new();
    for (line, expr) in c.fvals {
        if let Some(r) = reading_of(expr, &names) {
            found.insert(EntropySite {
                line,
                what: format!("{r} in an f-string"),
            });
        }
    }
    for (line, call) in c.calls {
        let cal = callee_of(&call.func);
        let is_format_attr =
            matches!(&*call.func, ast::Expr::Attribute(a) if a.attr.as_str() == "format");
        if cal
            .as_deref()
            .is_some_and(|cs| formats.contains(&cs) || digests.contains(&cs))
            || is_format_attr
        {
            let first = call
                .arguments
                .args
                .iter()
                .chain(call.arguments.keywords.iter().map(|k| &k.value))
                .find_map(|v| reading_of(v, &names));
            if let Some(r) = first {
                let ctx = if is_format_attr {
                    ".format()".to_string()
                } else {
                    cal.clone().unwrap_or_default()
                };
                found.insert(EntropySite {
                    line,
                    what: format!("{r} in {ctx}"),
                });
            }
        }
        for kw in &call.arguments.keywords {
            if let Some(ref arg) = kw.arg
                && id_re.is_match(arg.as_str())
                && let Some(r) = reading_of(&kw.value, &names)
            {
                found.insert(EntropySite {
                    line,
                    what: format!("{r} in {arg}="),
                });
            }
        }
        if let ast::Expr::Attribute(a) = &*call.func
            && methods.contains(&a.attr.as_str())
            && let Some(r) = reading_of(&a.value, &names)
        {
            found.insert(EntropySite {
                line,
                what: format!("{r} in .{}()", a.attr),
            });
        }
    }
    for (line, op, left, right) in c.bits {
        if let Some(r) = reading_of(left, &names).or_else(|| reading_of(right, &names))
            && r != COUNTER_FACTORY
        {
            found.insert(EntropySite {
                line,
                what: format!("{r} in `{op}`"),
            });
        }
    }
    found.into_iter().collect()
}
