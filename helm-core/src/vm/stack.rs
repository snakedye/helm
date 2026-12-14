use std::{collections::HashMap, hash::Hash};

pub(super) type StackTop = Option<usize>;

/// Stores stack snapshots for the duration of a VM run.
pub(super) struct Stack<T> {
    nodes: Vec<(T, StackTop)>,
    indices: HashMap<(T, StackTop), usize>,
}

impl<T: Copy + Eq + Hash> Stack<T> {
    pub(super) fn new() -> Self {
        Self {
            nodes: Vec::new(),
            indices: HashMap::new(),
        }
    }

    pub(super) fn push(&mut self, parent: StackTop, value: T) -> StackTop {
        let node = (value, parent);
        // Identical snapshots share an index so Stream equality can compare
        // the source stacks without walking their history.
        let index = self.indices.entry(node).or_insert_with(|| {
            let index = self.nodes.len();
            self.nodes.push(node);
            index
        });
        Some(*index)
    }

    pub(super) fn pop(&self, top: StackTop) -> Option<(T, StackTop)> {
        Some(self.nodes[top?])
    }

    pub(super) fn iter(&self, mut top: StackTop) -> impl Iterator<Item = T> {
        std::iter::from_fn(move || {
            let (value, parent) = self.pop(top)?;
            top = parent;
            Some(value)
        })
    }
}
