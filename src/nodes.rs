use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use spin::Mutex;

use crate::tree::Node;

const CACHE_BYTES: usize = 16 << 20;
const WAYS: usize = 4;

type Set = [Option<(u64, Arc<Node>)>; WAYS];

pub(crate) struct Pending {
    pub node: Arc<Node>,
    pub key: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Nodes {
    sets: Vec<Mutex<Set>>,
    pending: BTreeMap<u64, Pending>,
}

fn place(count: usize, block: u64) -> usize {
    (block % count.max(1) as u64) as usize
}

fn insert(set: &mut Set, block: u64, node: Arc<Node>) {
    let found = set
        .iter()
        .position(|slot| slot.as_ref().is_some_and(|(at, _)| *at == block));
    let used = found.map_or(WAYS, |index| index + 1);
    if let Some(slots) = set.get_mut(..used) {
        slots.rotate_right(1);
    }
    set[0] = Some((block, node));
}

impl Nodes {
    pub fn new(block_size: u32) -> Self {
        let count = CACHE_BYTES / block_size as usize / WAYS;
        Self {
            sets: (0..count).map(|_| Mutex::default()).collect(),
            pending: BTreeMap::new(),
        }
    }

    pub fn get(&self, block: u64) -> Option<Arc<Node>> {
        if let Some(pending) = self.pending.get(&block) {
            return Some(pending.node.clone());
        }
        let mut set = self.sets.get(place(self.sets.len(), block))?.try_lock()?;
        let index = set
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|(at, _)| *at == block))?;
        set.get_mut(..=index)?.rotate_right(1);
        set.first()?.as_ref().map(|(_, node)| node.clone())
    }

    pub fn remember(&self, block: u64, node: &Arc<Node>) {
        let set = self.sets.get(place(self.sets.len(), block));
        if let Some(mut set) = set.and_then(Mutex::try_lock) {
            insert(&mut set, block, node.clone());
        }
    }

    pub fn put(&mut self, block: u64, pending: Pending) {
        self.forget_cached(block);
        self.pending.insert(block, pending);
    }

    pub fn forget(&mut self, block: u64) {
        self.pending.remove(&block);
        self.forget_cached(block);
    }

    fn forget_cached(&mut self, block: u64) {
        let index = place(self.sets.len(), block);
        for slot in self
            .sets
            .get_mut(index)
            .into_iter()
            .flat_map(Mutex::get_mut)
        {
            slot.take_if(|(at, _)| *at == block);
        }
    }

    pub fn clear(&mut self) {
        for set in &mut self.sets {
            *set.get_mut() = Set::default();
        }
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    pub fn take_pending(&mut self) -> BTreeMap<u64, Pending> {
        let pending = core::mem::take(&mut self.pending);
        for (block, pending) in &pending {
            self.remember(*block, &pending.node);
        }
        pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Shape;

    const BLOCK_SIZE: u32 = 4096;

    fn node(level: u8) -> Arc<Node> {
        let mut data = alloc::vec![0; BLOCK_SIZE as usize];
        data[32] = if level == 0 { 2 } else { 0 };
        data[34] = level;
        Arc::new(Node::parse(data, Shape::default(), false).unwrap())
    }

    #[test]
    fn a_full_set_drops_its_oldest_node() {
        let nodes = Nodes::new(BLOCK_SIZE);
        let step = nodes.sets.len() as u64;
        for index in 0..WAYS as u64 {
            nodes.remember(index * step, &node(0));
        }
        assert!(nodes.get(0).is_some());
        nodes.remember(WAYS as u64 * step, &node(0));
        assert!(nodes.get(step).is_none());
        assert!(nodes.get(0).is_some());
    }

    #[test]
    fn changed_nodes_replace_cached_ones() {
        let mut nodes = Nodes::new(BLOCK_SIZE);
        nodes.remember(5, &node(0));
        let pending = Pending {
            node: node(1),
            key: None,
        };
        nodes.put(5, pending);
        assert_eq!(nodes.get(5).unwrap().level, 1);
        assert_eq!(nodes.take_pending().len(), 1);
        assert_eq!(nodes.get(5).unwrap().level, 1);
        nodes.forget(5);
        assert!(nodes.get(5).is_none());
    }
}
