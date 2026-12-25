use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rustc_hash::FxHashSet;

use crate::model::{Acquisition, ItemReads, PurityItem};

pub fn strongly_connected(graph: &BTreeMap<String, Vec<String>>) -> Vec<Vec<String>> {
    let mut successors: BTreeMap<String, Vec<String>> = graph.clone();
    let targets: Vec<String> = successors
        .values()
        .flat_map(|vs| vs.iter().cloned())
        .collect();
    for t in targets {
        successors.entry(t).or_default();
    }

    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut low: BTreeMap<String, usize> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut on_stack: FxHashSet<String> = FxHashSet::default();
    let mut result: Vec<Vec<String>> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn visit(
        node: &str,
        successors: &BTreeMap<String, Vec<String>>,
        index: &mut BTreeMap<String, usize>,
        low: &mut BTreeMap<String, usize>,
        stack: &mut Vec<String>,
        on_stack: &mut FxHashSet<String>,
        result: &mut Vec<Vec<String>>,
    ) {
        let cur = index.len();
        index.insert(node.to_string(), cur);
        low.insert(node.to_string(), cur);
        stack.push(node.to_string());
        on_stack.insert(node.to_string());

        if let Some(nexts) = successors.get(node) {
            for target in nexts {
                if !index.contains_key(target.as_str()) {
                    visit(target, successors, index, low, stack, on_stack, result);
                    let t_low = low[target.as_str()];
                    let n_low = low[node];
                    if t_low < n_low {
                        low.insert(node.to_string(), t_low);
                    }
                } else if on_stack.contains(target.as_str()) {
                    let t_idx = index[target.as_str()];
                    let n_low = low[node];
                    if t_idx < n_low {
                        low.insert(node.to_string(), t_idx);
                    }
                }
            }
        }

        if low[node] == index[node] {
            let pos = stack.iter().position(|s| s == node).unwrap();
            let component: Vec<String> = stack.drain(pos..).collect();
            for m in &component {
                on_stack.remove(m);
            }
            if component.len() > 1 {
                result.push(component);
            }
        }
    }

    let roots: Vec<String> = successors.keys().cloned().collect();
    for root in roots {
        if !index.contains_key(root.as_str()) {
            visit(
                &root,
                &successors,
                &mut index,
                &mut low,
                &mut stack,
                &mut on_stack,
                &mut result,
            );
        }
    }
    result
}

pub fn reachable(graph: &BTreeMap<String, Vec<String>>, start: &str) -> FxHashSet<String> {
    let mut seen: FxHashSet<String> = FxHashSet::default();
    let mut pending: Vec<&str> = vec![start];
    while let Some(node) = pending.pop() {
        if let Some(targets) = graph.get(node) {
            for t in targets {
                if seen.insert(t.clone()) {
                    pending.push(t.as_str());
                }
            }
        }
    }
    seen
}

pub fn cycle_through(graph: &BTreeMap<String, Vec<String>>, members: &[String]) -> Vec<String> {
    let inside: FxHashSet<&str> = members.iter().map(|s| s.as_str()).collect();
    let mut starts: Vec<&str> = members.iter().map(|s| s.as_str()).collect();
    starts.sort();
    let mut best: Vec<String> = Vec::new();
    for start in starts {
        let mut parents: BTreeMap<&str, &str> = BTreeMap::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(start);
        let mut found = false;
        while let Some(node) = queue.pop_front() {
            if found {
                break;
            }
            let Some(targets) = graph.get(node) else {
                continue;
            };
            for target in targets {
                let t = target.as_str();
                if !inside.contains(t) {
                    continue;
                }
                if t == start {
                    let mut path = vec![node.to_string()];
                    while path.last().map(|s| s.as_str()) != Some(start) {
                        let p = parents[path.last().unwrap().as_str()];
                        path.push(p.to_string());
                    }
                    path.reverse();
                    path.push(start.to_string());
                    if best.is_empty() || path.len() < best.len() {
                        best = path;
                    }
                    found = true;
                    break;
                }
                if !parents.contains_key(t) {
                    parents.insert(t, node);
                    queue.push_back(t);
                }
            }
        }
    }
    best
}

pub fn unneeded_back_edges(
    graph: &BTreeMap<String, Vec<String>>,
    back: &[(String, String)],
) -> Vec<(String, String)> {
    let mut needed: BTreeSet<(String, String)> = back.iter().cloned().collect();
    let mut sorted_back: Vec<(String, String)> = needed.iter().cloned().collect();
    sorted_back.sort();
    let mut unneeded = Vec::new();
    for edge in sorted_back {
        let in_graph = graph
            .get(&edge.0)
            .is_some_and(|targets| targets.iter().any(|t| t == &edge.1));
        if !in_graph {
            unneeded.push(edge.clone());
            needed.remove(&edge);
            continue;
        }
        let mut reduced: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (src, dsts) in graph {
            let kept: Vec<String> = dsts
                .iter()
                .filter(|d| {
                    let pair = (src.clone(), (*d).clone());
                    pair == edge || !needed.contains(&pair)
                })
                .cloned()
                .collect();
            reduced.insert(src.clone(), kept);
        }
        if strongly_connected(&reduced).is_empty() {
            unneeded.push(edge.clone());
            needed.remove(&edge);
        }
    }
    unneeded
}

pub fn licensed(
    kinds: &FxHashSet<String>,
    acquisitions: &[Acquisition],
    item: &PurityItem,
    reads: &ItemReads,
) -> FxHashSet<String> {
    let mut on_line = FxHashSet::default();
    for acq in acquisitions {
        if acq.line == item.line && kinds.contains(&acq.kind) {
            on_line.insert(acq.kind.clone());
        }
    }
    if !on_line.is_empty() || item.key.contains('#') {
        return on_line;
    }
    let mut out = FxHashSet::default();
    for k in &reads.named {
        if kinds.contains(*k) {
            out.insert((*k).to_string());
        }
    }
    out
}
