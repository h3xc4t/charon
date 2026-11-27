```
use charon::graph::{NodeOp, Shape, Ownership, PlanCaps};

let graph = Shape::build(|b| {
    let r = b.read_seekable(Ownership::Intermediate, &[])?;
    let _ = b.send_sequential(r, Ownership::Intermediate, &[])?;
    Ok(())
})
.expect("valid graph");

let planned = graph.plan(&PlanCaps { has_splice: true, ..PlanCaps::default() });
assert_eq!(planned.len(), 1);
assert_eq!(planned.nodes()[0].op, NodeOp::Splice);
```
