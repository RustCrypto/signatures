//! Merkle scheme and Merkle tree utilities.

#![allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "These casts never truncate for valid inputs. Height <= 32 keeps leaf indices in u32, \
              nonzero Height and Height * Order <= 64 keep layer numbers in u8, and cache offsets \
              fit in usize because they index arrays."
)]

use core::{
    cmp::{Eq, Ord, Ordering},
    hash::{Hash, Hasher},
    ops::Mul,
};
use digest::{
    array::{Array, ArraySize},
    common::Iv,
    typenum::*,
};

use crate::{
    Element,
    winternitz::{self, Signature},
};

/// A Merkle scheme.
pub trait Scheme: winternitz::Scheme {
    /// The height of each tree, from 1 to 32, so each leaf index fits in `u32`.
    type Height: ArraySize + NonZero + IsLessOrEqual<U32, Output = True>;
    /// The number of layers above the bottom tree. A single tree has order zero.
    ///
    /// The height above the bottom tree is at most 64, so its tree index fits in `u64`.
    type Order: ArraySize + Mul<Self::Height, Output: IsLessOrEqual<U64, Output = True>>;

    /// Set the current layer of the scheme.
    ///
    /// Set the leaf separately before using a WOTS+ key in that layer.
    ///
    /// The caller must ensure that `layer <= Self::Order::U8` to avoid unspecified behavior.
    fn layer(&mut self, layer: u8);

    /// Set the leaf index within the current tree without changing the tree address.
    ///
    /// The caller must ensure that `leaf < 2^Self::Height` to avoid unspecified behavior.
    fn leaf(&mut self, leaf: u32);

    /// Sets the tree index at layer zero, regardless of the currently selected layer.
    ///
    /// At layer `j`, the tree index is this value shifted right by `j * Self::Height`.
    /// This does not select a layer or set a leaf index.
    ///
    /// The caller must ensure that `index < 2^(Self::Height * Self::Order)`.
    fn base_tree_index(&mut self, index: u64);

    /// Compute the parent of a node and its sibling at the given height and index, returning the
    /// parent and its index.
    ///
    /// The caller must ensure that `height < Self::Height::U8` and `index < 2^(Self::Height -
    /// height)` to avoid unspecified behavior.
    fn parent(
        &self,
        height: u8,
        index: u32,
        node: &Element<Self>,
        sibling: &Element<Self>,
    ) -> (Element<Self>, u32);
}

/// Reconstructs the top root from a node and signatures for consecutive upper layers.
///
/// `base_tree_index` and `bottom_leaf` select the signing key at layer zero.
/// Fewer signatures start reconstruction above the bottom layer.
/// An empty iterator returns `node` unchanged.
///
/// The iterator must contain at most `S::Order + 1` entries, each with at most `S::Height` path
/// nodes. The indices must satisfy the bounds of [`Scheme::base_tree_index`] and [`Scheme::leaf`].
pub fn root_from_signature<'a, S: Scheme>(
    seed: &Iv<S>,
    base_tree_index: u64,
    bottom_leaf: u32,
    node: &Element<S>,
    signatures: impl ExactSizeIterator<Item = (&'a Signature<S>, &'a [Element<S>])>,
) -> Element<S> {
    let mut scheme = S::from_seed(seed);
    scheme.base_tree_index(base_tree_index);
    let layer_count = S::Order::USIZE + 1;
    let base_layer = layer_count.saturating_sub(signatures.len());
    let mask = (1u64 << S::Height::USIZE) - 1;
    let upper_leaves = (0..S::Order::USIZE)
        .map(|layer| ((base_tree_index >> (layer * S::Height::USIZE)) & mask) as u32);
    let leaves = core::iter::once(bottom_leaf)
        .chain(upper_leaves)
        .skip(base_layer);
    let mut node = node.clone();
    for (offset, ((signature, authentication_path), mut index)) in
        signatures.zip(leaves).enumerate()
    {
        let layer = base_layer + offset;
        scheme.layer(layer as u8);
        scheme.leaf(index);
        let base_height = S::Height::USIZE.saturating_sub(authentication_path.len());
        node = scheme.verifying_key_from_signature(&node, signature);

        for (height, sibling) in authentication_path.iter().enumerate() {
            let height = (base_height + height) as u8;
            (node, index) = scheme.parent(height, index, &node, sibling);
        }
    }
    node
}

/// Node cache for Merkle tree traversal.
pub struct TraversalCache<W: Scheme<Height: CacheCompatible>> {
    leaves: Array<Element<W>, <W::Height as CacheCompatible>::L>,
    // Right nodes are grouped by height; consumed slots hold left siblings.
    nodes: Array<Element<W>, <W::Height as CacheCompatible>::Q>,
}

// Height groups have lengths 2^(n - 1), 2^(n - 2), ... , 1.
fn level_offset(upper_height: usize, height: usize) -> usize {
    (1usize << upper_height) - (1usize << (upper_height - height))
}

fn upper_cache_index(upper_height: usize, height: usize, slot: u32) -> usize {
    let slot = slot as usize;
    level_offset(upper_height, height) + slot
}

impl<W: Scheme<Height: CacheCompatible>> TraversalCache<W> {
    /// Initializes the cache while computing the current tree's public root.
    ///
    /// Caches nodes for the tree selected by the scheme, ready to traverse from `initial_leaf`.
    /// A leaf index at or beyond the end of the tree initializes an exhausted cache.
    pub fn initialize(scheme: &mut W, key: &Element<W>, initial_leaf: u32) -> (Self, Element<W>) {
        let mut cache = Self {
            leaves: Array::default(),
            nodes: Array::default(),
        };
        let lower_height = cache.leaves.len().trailing_zeros() as usize;
        let upper_height = W::Height::USIZE - lower_height;
        let chunk_size = 1u64 << lower_height;
        let leaf_count = 1u64 << W::Height::USIZE;
        let initial_leaf = u64::from(initial_leaf).min(leaf_count);
        // At a chunk boundary, authentication_path still needs the previous chunk's root.
        let chunk = initial_leaf.saturating_sub(1) >> lower_height;
        let chunk_start = chunk << lower_height;
        let chunk_end = chunk_start + chunk_size;
        let consumed = initial_leaf - chunk_start;
        let has_next_chunk = chunk_end < leaf_count;

        let mut stack = Array::<Element<W>, W::Height>::default();
        let root = subtree_root_with(scheme, key, 0, &mut stack, &[], |height, index, node| {
            let height = usize::from(height);
            if height <= lower_height {
                let last_leaf = ((u64::from(index) + 1) << height) - 1;
                if (chunk_start..chunk_end).contains(&last_leaf) {
                    let slot = last_leaf - chunk_start;
                    // Each consumed leaf's slot initially holds the largest subtree ending there.
                    let slot_height = if slot < consumed {
                        (slot + 1).trailing_zeros() as usize
                    } else {
                        0
                    };
                    if height == slot_height
                        && (!has_next_chunk || slot + (1 << height) >= consumed)
                    {
                        cache.leaves[slot as usize] = node.clone();
                    }
                } else if height == 0
                    && has_next_chunk
                    && (chunk_end..chunk_end + chunk_size).contains(&last_leaf)
                {
                    let slot = last_leaf - chunk_end;
                    let subtree_size = 1 << (slot + 1).trailing_zeros();
                    // Once the subtree has been used as a left sibling, its slot holds a leaf
                    // from the next chunk.
                    if slot + subtree_size < consumed {
                        cache.leaves[slot as usize] = node.clone();
                    }
                }
            }
            if (lower_height..W::Height::USIZE).contains(&height) {
                let level = height - lower_height;
                // Once traversal reaches a right node, its slot holds the left sibling.
                let right = index | 1;
                let selected = if u64::from(right) <= chunk >> level {
                    right - 1
                } else {
                    right
                };
                if index == selected {
                    cache.nodes[upper_cache_index(upper_height, level, index >> 1)] = node.clone();
                }
            }
        });
        (cache, root)
    }

    /// Returns the current tree's authentication path and advances the traversal cache.
    ///
    /// Leaf indices must start at `initial_leaf` and advance sequentially, using the tree
    /// and key passed to `initialize`, otherwise the behavior is unspecified.
    ///
    /// If the leaf index is out of bounds, returns `None` and leaves the cache unchanged.
    pub fn authentication_path(
        &mut self,
        scheme: &mut W,
        key: &Element<W>,
        leaf: u32,
    ) -> Option<Array<Element<W>, W::Height>> {
        let leaf_count = 1u64 << W::Height::USIZE;
        if u64::from(leaf) >= leaf_count {
            return None;
        }
        let chunk_size = self.leaves.len();
        let lower_height = chunk_size.trailing_zeros() as usize;
        let upper_height = W::Height::USIZE - lower_height;
        let chunk = leaf >> lower_height;
        let chunk_start = chunk << lower_height;
        let leaf_index = (leaf - chunk_start) as usize;
        let chunk_last_offset = (chunk_size - 1) as u32;
        let chunk_end = chunk_start | chunk_last_offset;
        // The next chunk starts at a valid leaf only if both the address and tree have room.
        let next_chunk_start = chunk_end
            .checked_add(1)
            .filter(|start| u64::from(*start) < leaf_count);
        let mut path = Array::<Element<W>, W::Height>::default();

        if leaf_index == 0 && leaf != 0 {
            let changed_height = chunk.trailing_zeros() as usize;
            let mut node = self.leaves[chunk_size - 1].clone();
            let mut node_index = chunk - 1;
            for height in 0..changed_height {
                let parent_height = (lower_height + height) as u8;
                let sibling_index = upper_cache_index(upper_height, height, node_index >> 1);
                (node, node_index) =
                    scheme.parent(parent_height, node_index, &node, &self.nodes[sibling_index]);
            }
            // Its right sibling is no longer needed once traversal enters it.
            self.nodes[upper_cache_index(upper_height, changed_height, node_index >> 1)] = node;
            // The last slot retained the old chunk root until the upper path
            // could consume it. All other slots already hold new leaves.
            scheme.leaf(chunk_end);
            self.leaves[chunk_size - 1] = scheme.verifying_key(key);
        }

        // Finalize higher siblings first so lower path entries remain scratch.
        for height in (0..lower_height).rev() {
            let mask = 1usize << height;
            path[height] = if leaf_index & mask == 0 {
                let start = (leaf_index + 1).next_multiple_of(mask);
                let start_offset = start as u32;
                subtree_root(
                    scheme,
                    key,
                    chunk_start + start_offset,
                    &mut path[..height],
                    &self.leaves[start..start + mask],
                )
            } else {
                self.leaves[(leaf_index & !(mask - 1)) - 1].clone()
            };
        }
        for (height, node) in path[lower_height..].iter_mut().enumerate() {
            let cache_index = upper_cache_index(upper_height, height, chunk >> (height + 1));
            *node = self.nodes[cache_index].clone();
        }

        // Collapse the completed left siblings into this slot. Each consumed
        // sibling slot can immediately hold its leaf for the next chunk.
        let mut node_index = leaf;
        for (height, sibling) in (0u8..).zip(&path[..lower_height]) {
            let mask = 1usize << height;
            if leaf_index & mask == 0 {
                break;
            }
            (self.leaves[leaf_index], node_index) =
                scheme.parent(height, node_index, &self.leaves[leaf_index], sibling);
            if let Some(next_chunk_start) = next_chunk_start {
                let slot = leaf_index - mask;
                let offset = slot as u32;
                scheme.leaf(next_chunk_start + offset);
                self.leaves[slot] = scheme.verifying_key(key);
            }
        }
        Some(path)
    }
}

impl<W: Scheme<Height: CacheCompatible>> Clone for TraversalCache<W> {
    fn clone(&self) -> Self {
        Self {
            leaves: self.leaves.clone(),
            nodes: self.nodes.clone(),
        }
    }
}

impl<W> Copy for TraversalCache<W>
where
    W: Scheme<Height: CacheCompatible>,
    Array<Element<W>, <W::Height as CacheCompatible>::L>: Copy,
    Array<Element<W>, <W::Height as CacheCompatible>::Q>: Copy,
{
}

impl<W: Scheme<Height: CacheCompatible>> core::fmt::Debug for TraversalCache<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TraversalCache")
            .field("leaves", &self.leaves)
            .field("nodes", &self.nodes)
            .finish()
    }
}

impl<W: Scheme<Height: CacheCompatible>> PartialEq for TraversalCache<W> {
    fn eq(&self, other: &Self) -> bool {
        self.leaves == other.leaves && self.nodes == other.nodes
    }
}

impl<W: Scheme<Height: CacheCompatible>> Eq for TraversalCache<W> {}

impl<W: Scheme<Height: CacheCompatible>> PartialOrd for TraversalCache<W> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<W: Scheme<Height: CacheCompatible>> Ord for TraversalCache<W> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.leaves
            .cmp(&other.leaves)
            .then_with(|| self.nodes.cmp(&other.nodes))
    }
}

impl<W: Scheme<Height: CacheCompatible>> Hash for TraversalCache<W> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.leaves.hash(state);
        self.nodes.hash(state);
    }
}

/// Computes the Merkle root and authentication path for the given leaf in the selected tree.
pub fn root_and_path<W: Scheme>(
    scheme: &mut W,
    key: &Element<W>,
    leaf: u32,
) -> (Element<W>, Array<Element<W>, W::Height>) {
    let mut path = Array::<Element<W>, W::Height>::default();
    let mut stack = Array::<Element<W>, W::Height>::default();
    let root = subtree_root_with(scheme, key, 0, &mut stack, &[], |height, index, node| {
        if usize::from(height) < W::Height::USIZE && index == ((leaf >> height) ^ 1) {
            path[usize::from(height)] = node.clone();
        }
    });
    (root, path)
}

/// Computes an aligned subtree whose height is `stack.len()`.
fn subtree_root<W: Scheme>(
    scheme: &mut W,
    key: &Element<W>,
    start: u32,
    stack: &mut [Element<W>],
    leaf_cache: &[Element<W>],
) -> Element<W> {
    subtree_root_with(scheme, key, start, stack, leaf_cache, |_, _, _| {})
}

/// Computes an aligned subtree whose height is `stack.len()`.
///
/// The `visit` callback is called for every node in the subtree, starting with the leaves and
/// ending with the root.
fn subtree_root_with<W: Scheme>(
    scheme: &mut W,
    key: &Element<W>,
    start: u32,
    stack: &mut [Element<W>],
    leaf_cache: &[Element<W>],
    mut visit: impl FnMut(u8, u32, &Element<W>),
) -> Element<W> {
    let subtree_height = stack.len();
    for base_index in 0..(1u64 << subtree_height) {
        let base_index = base_index as u32;
        let mut index = base_index + start;
        let mut node = usize::try_from(base_index)
            .ok()
            .and_then(|index| leaf_cache.get(index).cloned())
            .unwrap_or_else(|| {
                scheme.leaf(index);
                scheme.verifying_key(key)
            });
        let mut height = 0u8;
        loop {
            visit(height, index, &node);
            let stack_index = usize::from(height);
            if stack_index == subtree_height {
                return node;
            }
            if index.is_multiple_of(2) {
                stack[stack_index] = node;
                break;
            }
            (node, index) = scheme.parent(height, index, &node, &stack[stack_index]);
            height += 1;
        }
    }
    unreachable!("a subtree always contains at least one leaf")
}

/// Heights supported by [`TraversalCache`].
///
/// The lower subtree is a full cache of all L leaves, and the upper subtree is a full cache of all
/// right nodes in the upper subtree.
pub trait CacheCompatible: ArraySize {
    /// Number of leaves in the lower subtree, a power of two.
    type L: ArraySize;
    /// Capacity for all `2^n - 1` right nodes, with `n = Height - log2(L)`.
    type Q: ArraySize;
}

macro_rules! cache_sizes {
    ($($h:ty => ($a:ty, $b:ty)),* $(,)?) => {
        $(
            impl CacheCompatible for $h {
                type L = $a;
                type Q = $b;
            }
        )*
    };
}

cache_sizes! {
    U2  => (U2, U1),
    U5  => (U8,  U3),
    U6  => (U8, U7),
    U7  => (U16, U7),
    U8  => (U16, U15),
    U9  => (U32, U15),
    U10 => (U32, U31),
    U11 => (U64, U31),
    U12 => (U64, U63),
    U13 => (U128, U63),
    U14 => (U128, U127),
    U15 => (U256, U127),
    U16 => (U256, U255),
    U17 => (U512, U255),
    U18 => (U512, U511),
    U19 => (U1024, U511),
    U20 => (U1024, U1024), // 1024 because 1023 is not an array size...
    U25 => (U8192, U4096), // 4096 because 4095 is not an array size...
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winternitz::Scheme as _;
    use core::{cell::Cell, marker::PhantomData};
    use digest::{
        FixedOutput, HashMarker, Output, OutputSizeUser, Update,
        common::{InnerUser, IvSizeUser},
        consts::U0,
    };

    type Node = Array<u8, U8>;

    // The traversal tests use inexpensive deterministic nodes, not a WOTS or
    // cryptographic Merkle implementation.
    #[derive(Default)]
    struct TestDigest;

    impl OutputSizeUser for TestDigest {
        type OutputSize = U8;
    }
    impl HashMarker for TestDigest {}
    impl Update for TestDigest {
        fn update(&mut self, _: &[u8]) {
            unreachable!()
        }
    }
    impl FixedOutput for TestDigest {
        fn finalize_into(self, _: &mut Output<Self>) {
            unreachable!()
        }
    }

    struct TestScheme<H> {
        index: u32,
        leaf_selections: usize,
        leaves_generated: Cell<usize>,
        parents_computed: Cell<usize>,
        height: PhantomData<H>,
    }

    impl<H> InnerUser for TestScheme<H> {
        type Inner = TestDigest;
    }

    impl<H> IvSizeUser for TestScheme<H> {
        type IvSize = U0;
    }

    impl<H> winternitz::Scheme for TestScheme<H> {
        type SignatureLength = U1;
        const W: u8 = 1;

        fn from_seed(_: &Iv<Self>) -> Self {
            Self {
                index: 0,
                leaf_selections: 0,
                leaves_generated: Cell::new(0),
                parents_computed: Cell::new(0),
                height: PhantomData,
            }
        }
        fn chain(&self, _: u16, _: u8, _: &Node) -> Node {
            unreachable!()
        }
        fn encode(_: &Node) -> impl Iterator<Item = u8> {
            core::iter::empty()
        }
        fn compress(&self, _: impl IntoIterator<Item = Node>) -> Node {
            unreachable!()
        }
        fn generate(&self, _: &Node) -> impl Iterator<Item = Node> {
            core::iter::empty()
        }
        fn verifying_key(&self, _: &Node) -> Node {
            self.leaves_generated.set(self.leaves_generated.get() + 1);
            leaf(self.index)
        }
    }

    impl<H> Scheme for TestScheme<H>
    where
        H: ArraySize + NonZero + IsLessOrEqual<U32, Output = True>,
    {
        type Height = H;
        type Order = U0;

        fn layer(&mut self, _: u8) {}

        fn leaf(&mut self, index: u32) {
            self.leaf_selections += 1;
            self.index = index;
        }
        fn base_tree_index(&mut self, _: u64) {}
        fn parent(&self, height: u8, index: u32, node: &Node, sibling: &Node) -> (Node, u32) {
            self.parents_computed.set(self.parents_computed.get() + 1);
            let (left, right) = if index.is_multiple_of(2) {
                (node, sibling)
            } else {
                (sibling, node)
            };
            (parent(height, index >> 1, *left, *right), index >> 1)
        }
    }

    fn leaf(index: u32) -> Node {
        (u64::from(index) ^ 0xa076_1d64_78bd_642f)
            .to_be_bytes()
            .into()
    }

    fn parent(height: u8, index: u32, left: Node, right: Node) -> Node {
        let left = u64::from_be_bytes(left.into());
        let right = u64::from_be_bytes(right.into());
        (left.wrapping_mul(0xe703_7ed1_a0b4_28db)
            ^ right.rotate_left(23)
            ^ (u64::from(height) << 32)
            ^ u64::from(index))
        .to_be_bytes()
        .into()
    }

    fn reference(height: usize, index: u32) -> Node {
        if height == 0 {
            return leaf(index);
        }
        let parent_height = (height - 1) as u8;
        parent(
            parent_height,
            index,
            reference(height - 1, index * 2),
            reference(height - 1, index * 2 + 1),
        )
    }

    fn test_address(index: usize) -> u32 {
        index as u32
    }

    fn check_traversal<H>(limit: usize)
    where
        H: CacheCompatible + NonZero + IsLessOrEqual<U32, Output = True>,
        U1: Mul<H, Output: IsLessOrEqual<U64, Output = True>>,
    {
        let mut scheme = TestScheme::<H>::from_seed(&[].into());
        let key = Node::default();
        let (mut cache, root) = TraversalCache::initialize(&mut scheme, &key, 0);
        let leaf_count = 1u32 << H::U32;
        let count = 1usize << H::USIZE;
        let chunk_size = cache.leaves.len();
        let lower_height = chunk_size.ilog2() as usize;
        let upper_height = H::USIZE - lower_height;
        assert_eq!(root, reference(H::USIZE, 0));
        assert_eq!(scheme.leaves_generated.get(), count);
        assert_eq!(scheme.parents_computed.get(), count - 1);
        assert_eq!(scheme.index, leaf_count - 1);
        assert_eq!(scheme.leaf_selections, count);
        for index in 0..chunk_size {
            let address = test_address(index);
            assert_eq!(cache.leaves[index], leaf(address));
        }
        for height in 0..upper_height {
            for slot in 0..1usize << (upper_height - height - 1) {
                let address = test_address(slot * 2 + 1);
                assert_eq!(
                    cache.nodes[level_offset(upper_height, height) + slot],
                    reference(lower_height + height, address)
                );
            }
        }

        for index in 0..count.min(limit) {
            let address = test_address(index);
            #[allow(clippy::integer_division_remainder_used)]
            let chunk = index / chunk_size;
            #[allow(clippy::integer_division_remainder_used)]
            let local = index % chunk_size;
            let mut generated = 0;
            let completed = local.trailing_ones() as usize;
            let mut parents = completed;
            for height in 0..lower_height {
                if local & (1 << height) == 0 {
                    parents += (1 << height) - 1;
                }
            }
            if local == 0 && index != 0 {
                generated += 1; // The previous chunk's root slot becomes a leaf.
                let changed_height = chunk.trailing_zeros() as usize;
                parents += changed_height;
            }
            if (chunk + 1) * chunk_size < count {
                generated += completed;
            }
            let before = scheme.leaves_generated.get();
            let parents_before = scheme.parents_computed.get();
            let path = cache
                .authentication_path(&mut scheme, &key, address)
                .unwrap();
            assert_eq!(
                scheme.leaves_generated.get() - before,
                generated,
                "leaf work at index {index}"
            );
            assert_eq!(scheme.leaf_selections, scheme.leaves_generated.get());
            assert_eq!(
                scheme.parents_computed.get() - parents_before,
                parents,
                "parent work at index {index}"
            );
            // Large configurations still traverse every index up to the limit;
            // inspect the full reference tree at chunk boundaries to keep tests fast.
            if H::USIZE > 12 && local != 0 && local != chunk_size - 1 {
                continue;
            }
            for height in 0..H::USIZE {
                assert_eq!(
                    path[height],
                    reference(height, (address >> height) ^ 1),
                    "path at index {index}, height {height}"
                );
            }
            for slot in 0..chunk_size {
                let slot_address = test_address(chunk * chunk_size + slot);
                if slot > local {
                    assert_eq!(cache.leaves[slot], leaf(slot_address));
                } else {
                    let height = (slot + 1).trailing_zeros() as usize;
                    if slot + (1 << height) > local {
                        assert_eq!(
                            cache.leaves[slot],
                            reference(height, slot_address >> height)
                        );
                    } else if (chunk + 1) * chunk_size < count {
                        let next_address = test_address((chunk + 1) * chunk_size + slot);
                        assert_eq!(cache.leaves[slot], leaf(next_address));
                    }
                }
            }
            for height in 0..upper_height {
                for slot in 0..1usize << (upper_height - height - 1) {
                    let right_index = slot * 2 + 1;
                    let node_index = if right_index <= chunk >> height {
                        right_index - 1
                    } else {
                        right_index
                    };
                    let node_index = test_address(node_index);
                    assert_eq!(
                        cache.nodes[level_offset(upper_height, height) + slot],
                        reference(lower_height + height, node_index),
                        "upper cache at chunk {chunk}, height {height}, slot {slot}"
                    );
                }
            }
            assert!(
                cache.nodes[(1 << upper_height) - 1..]
                    .iter()
                    .all(|node| *node == Node::default())
            );
        }
        if limit >= count {
            let leaves = cache.leaves.clone();
            let nodes = cache.nodes.clone();
            assert!(
                cache
                    .authentication_path(&mut scheme, &key, leaf_count)
                    .is_none()
            );
            assert_eq!(cache.leaves, leaves);
            assert_eq!(cache.nodes, nodes);
        }
    }

    #[test]
    fn root_and_path_leaves_last_used_address() {
        let mut scheme = TestScheme::<U5>::from_seed(&[].into());
        let (root, path) = root_and_path(&mut scheme, &Node::default(), 7);
        assert_eq!(root, reference(5, 0));
        for (height, sibling) in path.iter().enumerate() {
            assert_eq!(*sibling, reference(height, (7 >> height) ^ 1));
        }
        assert_eq!(scheme.index, 31);
        assert_eq!(scheme.leaf_selections, 32);
        assert_eq!(scheme.leaves_generated.get(), 32);
    }

    #[test]
    fn paths_and_cache_rollovers() {
        check_traversal::<U5>(usize::MAX);
        check_traversal::<U6>(usize::MAX);
        check_traversal::<U7>(usize::MAX);
        check_traversal::<U8>(usize::MAX);
        check_traversal::<U10>(usize::MAX);
        check_traversal::<U12>(usize::MAX);
        check_traversal::<U20>(3073);
    }

    fn check_initial_leaves<H>()
    where
        H: CacheCompatible + NonZero + IsLessOrEqual<U32, Output = True>,
        U1: Mul<H, Output: IsLessOrEqual<U64, Output = True>>,
    {
        let mut sequential = TestScheme::<H>::from_seed(&[].into());
        let key = Node::default();
        let (mut cache, root) = TraversalCache::initialize(&mut sequential, &key, 0);
        let leaf_count = 1u32 << H::U32;
        for leaf in 0..leaf_count {
            let mut direct = TestScheme::<H>::from_seed(&[].into());
            let (mut initialized, initialized_root) =
                TraversalCache::initialize(&mut direct, &key, leaf);
            assert_eq!(initialized_root, root);
            assert_eq!(initialized, cache, "cache before leaf {leaf}");
            assert_eq!(direct.leaves_generated.get(), 1usize << H::USIZE);

            let expected = cache.authentication_path(&mut sequential, &key, leaf);
            assert_eq!(
                initialized.authentication_path(&mut direct, &key, leaf),
                expected
            );
            assert_eq!(initialized, cache, "cache after leaf {leaf}");
        }

        for leaf in [leaf_count, u32::MAX] {
            let mut direct = TestScheme::<H>::from_seed(&[].into());
            let (mut initialized, initialized_root) =
                TraversalCache::initialize(&mut direct, &key, leaf);
            assert_eq!(initialized_root, root);
            assert_eq!(initialized, cache, "exhausted cache at leaf {leaf}");
            assert!(
                initialized
                    .authentication_path(&mut direct, &key, leaf)
                    .is_none()
            );
        }
    }

    #[test]
    fn direct_initialization_matches_sequential_traversal() {
        check_initial_leaves::<U2>();
        check_initial_leaves::<U5>();
        check_initial_leaves::<U6>();
        check_initial_leaves::<U7>();
    }
}
