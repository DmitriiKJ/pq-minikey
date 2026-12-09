//! Structural checks on the constraint system itself.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use minikey_preimage_stark::air::PreimageAir;
use minikey_preimage_stark::layout::N;
use p3_air::symbolic::{
    get_max_constraint_degree, get_symbolic_constraints, AirLayout, BaseEntry, BaseLeaf, SymbolicExpr,
};
use p3_air::BaseAir;
use p3_koala_bear::KoalaBear;

type F = KoalaBear;

fn collect_next(
    e: &SymbolicExpr<BaseLeaf<F>>,
    seen: &mut HashSet<*const SymbolicExpr<BaseLeaf<F>>>,
    out: &mut BTreeSet<usize>,
) {
    let mut visit = |child: &Arc<SymbolicExpr<BaseLeaf<F>>>, out: &mut BTreeSet<usize>| {
        if seen.insert(Arc::as_ptr(child)) {
            collect_next(child, seen, out);
        }
    };
    match e {
        SymbolicExpr::Leaf(BaseLeaf::Variable(v)) => {
            if v.entry == (BaseEntry::Main { offset: 1 }) {
                out.insert(v.index);
            }
        }
        SymbolicExpr::Leaf(_) => {}
        SymbolicExpr::Add { x, y, .. } | SymbolicExpr::Sub { x, y, .. } | SymbolicExpr::Mul { x, y, .. } => {
            visit(x, out);
            visit(y, out);
        }
        SymbolicExpr::Neg { x, .. } => visit(x, out),
    }
}

/// The AIR tells the prover which columns are read on the next row so that the others are
/// opened at a single point. Declaring too few would be a soundness bug, so the declaration
/// is compared with what the constraints really read.
#[test]
fn declared_next_row_columns_match_the_constraints() {
    for len in [22, 30] {
        let air = PreimageAir::<F>::new(len);
        let constraints = get_symbolic_constraints(&air, AirLayout::from_air(&air));
        let mut seen = HashSet::new();
        let mut used = BTreeSet::new();
        for c in &constraints {
            collect_next(c, &mut seen, &mut used);
        }
        let declared: BTreeSet<usize> = air.main_next_row_columns().into_iter().collect();
        let undeclared: Vec<_> = used.difference(&declared).collect();
        assert!(undeclared.is_empty(), "read on the next row but not declared: {undeclared:?}");
        let unused: Vec<_> = declared.difference(&used).collect();
        assert!(unused.is_empty(), "declared but never read on the next row: {unused:?}");
        println!("minikey length {len}: {} constraints, {} next-row columns", constraints.len(), used.len());
    }
}

#[test]
fn constraint_degree_is_four() {
    let air = PreimageAir::<F>::new(30);
    assert_eq!(get_max_constraint_degree(&air, AirLayout::from_air(&air), N), 4);
}
