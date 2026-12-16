use smallvec::SmallVec;
use std::{collections::HashMap, hash::Hash};

/// One-based node index. Zero represents the empty stack.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
pub(super) struct StackTop(usize);

/// Stores stack snapshots for the duration of a VM run.
pub(super) struct Stack<T> {
    nodes: SmallVec<[(T, StackTop); 4]>,
    indices: Option<HashMap<(T, StackTop), StackTop>>,
}

impl<T: Copy + Eq + Hash> Stack<T> {
    pub(super) fn new(compare_sources: bool) -> Self {
        Self {
            nodes: SmallVec::new(),
            indices: compare_sources.then(HashMap::new),
        }
    }

    pub(super) fn push(&mut self, parent: StackTop, value: T) -> StackTop {
        let node = (value, parent);
        if let Some(indices) = &mut self.indices {
            // Equal source stacks must have the same index for OP_CAT equality.
            *indices.entry(node).or_insert_with(|| {
                self.nodes.push(node);
                StackTop(self.nodes.len())
            })
        } else {
            // Only the active stack matters. Reuse slots from popped values.
            self.nodes.truncate(parent.0);
            self.nodes.push(node);
            StackTop(self.nodes.len())
        }
    }

    pub(super) fn pop(&self, top: StackTop) -> Option<(T, StackTop)> {
        Some(self.nodes[top.0.checked_sub(1)?])
    }

    pub(super) fn iter(&self, mut top: StackTop) -> impl Iterator<Item = T> {
        std::iter::from_fn(move || {
            let (value, parent) = self.pop(top)?;
            top = parent;
            Some(value)
        })
    }
}
