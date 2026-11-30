// FrontierTree (a tree known from a checkpoint and the leaves after it) against DenseTree over the
// whole leaf list: the same root and, for every leaf at or after the checkpoint, the same path.
// The checkpoint is IncrementalTree's frontier after the leaves before it, as the pool keeps it.
#![cfg(feature = "bls12-381")]

use common::{poseidon_config_tree, DenseTree, FrontierTree, IncrementalTree, ScalarField as F, TreeCfg, TREE_ARITY, TREE_LEVELS};

fn leaves(n: usize) -> Vec<F> {
    // distinct, nonzero, and not small: a leaf equal to the empty leaf would hide a wrong slot
    (0..n as u64).map(|i| F::from(i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5bd1_e995)).collect()
}

fn frontier(cfg: &TreeCfg, all: &[F], start: usize) -> Vec<[F; TREE_ARITY]> {
    let mut t = IncrementalTree::new(cfg);
    for l in &all[..start] {
        t.append(cfg, *l);
    }
    t.filled.clone()
}

/// The slots a FrontierTree may read: level `lvl`, slot `j < (start / ARITY^lvl) % ARITY`.
fn completed(start: u64, lvl: usize, j: usize) -> bool {
    ((start / (TREE_ARITY as u64).pow(lvl as u32)) % TREE_ARITY as u64) as usize > j
}

fn check(cfg: &TreeCfg, n: usize, start: usize, probes: &[usize]) {
    let all = leaves(n);
    let dense = DenseTree { leaves: all.clone() };
    let filled = frontier(cfg, &all, start);
    let tree = FrontierTree::new(cfg, &filled, start as u64, &all[start..]);
    assert_eq!(tree.root(), dense.root(cfg), "root, n={n} start={start}");
    for &q in probes {
        if q < start || q >= n {
            assert!(tree.path(q as u64).is_none(), "no path outside [start, end), n={n} start={start} q={q}");
            continue;
        }
        assert_eq!(tree.leaf(q as u64), Some(all[q]));
        assert_eq!(tree.path(q as u64).unwrap(), dense.path(cfg, q), "path, n={n} start={start} q={q}");
    }
}

#[test]
fn equals_the_dense_tree_from_any_checkpoint() {
    let cfg = poseidon_config_tree();
    // every row edge up to the third level, both sides of a page of 512, and the empty cases
    let sizes = [0usize, 1, 3, 4, 5, 15, 16, 17, 63, 64, 65, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 1300];
    for &n in &sizes {
        let mut starts: Vec<usize> = [0, 1, 3, 4, 5, 16, 17, 64, 65, 256, 257, 511, 512, 513, 1024, 1025]
            .into_iter()
            .filter(|&s| s <= n)
            .collect();
        starts.extend([n.saturating_sub(1), n]);
        starts.sort();
        starts.dedup();
        for &s in &starts {
            let mut probes = vec![0, s.saturating_sub(1), s, s + 1, s + 3, s + 4, n.saturating_sub(1), n];
            probes.extend((s..n).step_by(97));
            probes.sort();
            probes.dedup();
            check(&cfg, n, s, &probes);
        }
    }
}

#[test]
fn every_path_after_a_page_checkpoint() {
    let cfg = poseidon_config_tree();
    let n = 700;
    let probes: Vec<usize> = (0..=n).collect();
    check(&cfg, n, 513, &probes);
}

#[test]
fn reads_no_slot_but_the_completed_left_siblings() {
    let cfg = poseidon_config_tree();
    let all = leaves(1100);
    let dense_root = DenseTree { leaves: all.clone() }.root(&cfg);
    for start in [0usize, 5, 513, 1025, 1099] {
        let mut filled = frontier(&cfg, &all, start);
        for (lvl, row) in filled.iter_mut().enumerate() {
            for (j, slot) in row.iter_mut().enumerate() {
                if !completed(start as u64, lvl, j) {
                    *slot = F::from(777u64 + (lvl * TREE_ARITY + j) as u64);
                }
            }
        }
        let tree = FrontierTree::new(&cfg, &filled, start as u64, &all[start..]);
        assert_eq!(tree.root(), dense_root, "a stale slot was read, start={start}");
    }
}

#[test]
fn a_wrong_completed_slot_changes_the_root() {
    let cfg = poseidon_config_tree();
    let all = leaves(1100);
    let dense_root = DenseTree { leaves: all.clone() }.root(&cfg);
    let start = 1099usize; // 1099 = 1,0,1,0,2,3 in base 4: 7 completed slots
    let honest = frontier(&cfg, &all, start);
    let mut tried = 0;
    for lvl in 0..TREE_LEVELS {
        for j in 0..TREE_ARITY {
            if !completed(start as u64, lvl, j) {
                continue;
            }
            let mut filled = honest.clone();
            filled[lvl][j] += F::from(1u64);
            let tree = FrontierTree::new(&cfg, &filled, start as u64, &all[start..]);
            assert_ne!(tree.root(), dense_root, "slot ({lvl},{j}) was not used");
            tried += 1;
        }
    }
    assert_eq!(tried, 7);
}
