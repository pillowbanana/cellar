//! Turning encryption of an entry on or off: every version is rewritten with
//! the new encoding, then committed at once (G1).

use std::collections::{BTreeSet, HashMap};

use crate::crypto::Keys;
use crate::error::Result;
use crate::hash::Hash;
use crate::ops::gc;
use crate::store::Cellar;
use crate::store::object::PutStats;
use crate::store::snapshot::{Body, NodeKind, SnapId, Snapshot, Tree};

pub fn run(cellar: &Cellar, name: &str, encrypt: bool, keys: &Keys) -> Result<()> {
    let mut def = cellar.load_entry(name)?;
    let old_keys = def.encrypted.then_some(keys);
    let new_keys = encrypt.then_some(keys);
    let mut map: HashMap<SnapId, SnapId> = HashMap::new();
    let mut versions = Vec::new();
    let mut stats = PutStats::default();
    for id in &def.versions {
        let snap = cellar.load_snapshot(name, id)?;
        let tree = cellar.tree_of(&snap, old_keys)?;
        let mut roots = tree.roots;
        for r in &mut roots {
            for n in &mut r.nodes {
                if let NodeKind::File { chunks, .. } = &mut n.kind {
                    for c in chunks.iter_mut() {
                        let data = cellar.objects().get(c, old_keys)?;
                        *c = cellar.objects().put(&data, new_keys, &mut stats)?;
                    }
                }
            }
        }
        let tree = Tree::new(roots);
        let mut objects: BTreeSet<Hash> = tree.chunk_ids();
        let body = match new_keys {
            Some(k) => {
                let sealed = cellar.seal_tree(&tree, k, &mut stats)?;
                objects.extend(sealed.iter().copied());
                Body::Sealed(sealed)
            }
            None => Body::Plain(tree),
        };
        let remap = |o: Option<SnapId>| o.map(|p| map.get(&p).cloned().unwrap_or(p));
        let new = Snapshot {
            parent: remap(snap.parent.clone()),
            origin: remap(snap.origin.clone()),
            encrypted: encrypt,
            objects: objects.into_iter().collect(),
            body,
            ..snap
        };
        let new_id = cellar.write_snapshot(&new)?;
        map.insert(id.clone(), new_id.clone());
        versions.push(new_id);
    }
    def.versions = versions;
    def.encrypted = encrypt;
    cellar.write_entry(name, &def)?;
    crate::fault::point("reencode-after-commit");
    gc::collect(cellar)?;
    cellar.local().forget(name)
}
