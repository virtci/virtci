// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use crate::client::iso::encoding::Iso9660NameEncoding;

use super::{
    names::{self, ChildName, IsoId, JolietId},
    tree::{NodeId, Tree},
};

/// The [`Tree`] as a specific encoding would sort the entries, for the on-disk order. Iso9660 and
/// Joliet get different treatment. Joliet identifiers are computed ahead of time in the [`Tree`],
/// whereas Iso9660 identifiers are computed in [`SortedTree::new`] because when it does the name
/// mangling, it then needs to make sure there are no duplicates.
///
/// The `.` and `..` records and the root's own identifier (`0x00`) are not nodes, so they are left
/// to the code that writes records.
pub(super) struct SortedTree<'t> {
    tree: &'t Tree,
    root: SortedDirectory,
}

impl<'t> SortedTree<'t> {
    pub(super) fn new(tree: &'t Tree, encoding: Iso9660NameEncoding) -> Self {
        Self {
            tree,
            root: SortedDirectory::new(tree, NodeId::ROOT, encoding),
        }
    }

    /// The unsorted tree, for what doesn't depend on the encoding, such as file data.
    pub(super) fn tree(&self) -> &'t Tree {
        self.tree
    }

    #[cfg(test)]
    pub(super) fn root(&self) -> &SortedDirectory {
        &self.root
    }

    /// Every directory, root first, in path table order. By depth, then by parent, then by this
    /// encoding's sort order. A directory's number is its position + 1.
    ///
    /// Plain breadth-first gives that order without its own sort: parents are visited in the
    /// order they are numbered, and each one's children are already sorted.
    pub(super) fn directories_breadth_first(&self) -> Vec<DirectoryVisit<'_>> {
        let mut order = vec![DirectoryVisit {
            entry: None,
            directory: &self.root,
            parent: 0,
        }];
        let mut next = 0;
        while let Some(visit) = order.get(next) {
            let directory = visit.directory;
            order.extend(directory.entries.iter().filter_map(|entry| {
                entry.directory().map(|child| DirectoryVisit {
                    entry: Some(entry),
                    directory: child,
                    parent: next,
                })
            }));
            next += 1;
        }
        order
    }
}

/// One directory in [`SortedTree::directories_breadth_first`].
pub(super) struct DirectoryVisit<'s> {
    /// The directory's entry in its parent, which holds its identifier. `None` for the root.
    pub(super) entry: Option<&'s SortedEntry>,
    pub(super) directory: &'s SortedDirectory,
    /// Position of the parent in the same list. The root is its own parent, as on disc.
    pub(super) parent: usize,
}

pub(super) struct SortedDirectory {
    id: NodeId,
    /// Children in on-disc order for this encoding.
    entries: Vec<SortedEntry>,
}

impl SortedDirectory {
    fn new(tree: &Tree, id: NodeId, encoding: Iso9660NameEncoding) -> Self {
        let children = tree.children(id);

        let named: Vec<(NodeId, SortedName)> = match encoding {
            Iso9660NameEncoding::Iso9660 => {
                // All siblings are named together, so collisions get suffixes.
                let child_names: Vec<ChildName<'_>> = children
                    .iter()
                    .map(|&child| ChildName {
                        original_name: &tree.name(child).original,
                        is_dir: tree.node(child).kind.is_directory(),
                    })
                    .collect();
                let mut named: Vec<(NodeId, IsoId)> = children
                    .iter()
                    .copied()
                    .zip(names::resolve_children_in_directory(&child_names))
                    .collect();
                named.sort_by_key(|(_, iso_id)| iso_id.key());
                named
                    .into_iter()
                    .map(|(child, iso_id)| (child, SortedName::Iso(iso_id)))
                    .collect()
            }
            Iso9660NameEncoding::Joliet => {
                let mut named: Vec<(NodeId, JolietId)> = children
                    .iter()
                    .map(|&child| (child, tree.name(child).joliet.clone()))
                    .collect();
                named.sort_by(|(_, a), (_, b)| a.as_bytes().cmp(b.as_bytes()));
                named
                    .into_iter()
                    .map(|(child, joliet_id)| (child, SortedName::Joliet(joliet_id)))
                    .collect()
            }
        };

        let entries = named
            .into_iter()
            .map(|(child, name)| SortedEntry {
                id: child,
                name,
                directory: tree
                    .node(child)
                    .kind
                    .is_directory()
                    .then(|| SortedDirectory::new(tree, child, encoding)),
            })
            .collect();

        Self { id, entries }
    }

    pub(super) fn id(&self) -> NodeId {
        self.id
    }

    pub(super) fn entries(&self) -> &[SortedEntry] {
        &self.entries
    }
}

pub(super) struct SortedEntry {
    id: NodeId,
    name: SortedName,
    /// `Some` for directories, so the root owns the whole sorted tree.
    directory: Option<SortedDirectory>,
}

impl SortedEntry {
    pub(super) fn id(&self) -> NodeId {
        self.id
    }

    pub(super) fn name(&self) -> &SortedName {
        &self.name
    }

    /// `None` for files.
    pub(super) fn directory(&self) -> Option<&SortedDirectory> {
        self.directory.as_ref()
    }
}

/// An entry's identifier in one encoding. Every entry of a [`SortedTree`] has the same variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SortedName {
    /// Collision-resolved, so it can differ from what the name alone would mangle to.
    Iso(IsoId),
    Joliet(JolietId),
}

impl SortedName {
    /// The bytes written in directory records and path table entries.
    pub(super) fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Iso(iso_id) => iso_id.to_bytes(),
            Self::Joliet(joliet_id) => joliet_id.as_bytes().to_vec(),
        }
    }

    /// Length of [`SortedName::to_bytes`] without building it, for measuring records.
    pub(super) fn byte_len(&self) -> usize {
        match self {
            Self::Iso(iso_id) => iso_id.byte_len(),
            Self::Joliet(joliet_id) => joliet_id.as_bytes().len(),
        }
    }

    /// A directory's identifier, borrowed, for its path table record.
    ///
    /// Panics on an ISO 9660 file name (`NAME.EXT;1`). Only an entry whose
    /// [`SortedEntry::directory`] is `Some` should be asked.
    pub(super) fn directory_identifier(&self) -> &[u8] {
        match self {
            Self::Iso(IsoId::Dir(name)) => name.as_bytes(),
            Self::Iso(IsoId::File(_)) => panic!("a file's name is not a directory identifier"),
            Self::Joliet(joliet_id) => joliet_id.as_bytes(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::iso::writer::tree::FileData;

    const ISO: Iso9660NameEncoding = Iso9660NameEncoding::Iso9660;
    const JOLIET: Iso9660NameEncoding = Iso9660NameEncoding::Joliet;

    fn tree_with_files(paths: &[&str]) -> Tree {
        let mut tree = Tree::new();
        for path in paths {
            tree.add_file(path, FileData::new(b"x".to_vec()).unwrap())
                .unwrap();
        }
        tree
    }

    fn text(name: &SortedName) -> String {
        match name {
            SortedName::Iso(iso_id) => String::from_utf8(iso_id.to_bytes()).unwrap(),
            SortedName::Joliet(joliet_id) => {
                let units = joliet_id
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
                char::decode_utf16(units).map(Result::unwrap).collect()
            }
        }
    }

    #[test]
    fn byte_len_matches_to_bytes() {
        // Files with and without extensions, a mangled name, and a directory.
        let mut tree = tree_with_files(&["user-data", "a.txt", "README", "long name.tar.gz"]);
        tree.add_dir("subdir").unwrap();
        for encoding in [ISO, JOLIET] {
            for entry in SortedTree::new(&tree, encoding).root().entries() {
                assert_eq!(entry.name().byte_len(), entry.name().to_bytes().len());
            }
        }
    }

    fn listing(directory: &SortedDirectory) -> Vec<String> {
        directory.entries().iter().map(|e| text(e.name())).collect()
    }

    fn subdirectory<'s>(directory: &'s SortedDirectory, name: &str) -> &'s SortedDirectory {
        directory
            .entries()
            .iter()
            .find(|e| text(e.name()) == name)
            .and_then(SortedEntry::directory)
            .unwrap_or_else(|| panic!("no subdirectory {name}"))
    }

    fn flatten(directory: &SortedDirectory, depth: usize, out: &mut Vec<(usize, String)>) {
        for entry in directory.entries() {
            out.push((depth, text(entry.name())));
            if let Some(child) = entry.directory() {
                flatten(child, depth + 1, out);
            }
        }
    }

    fn breadth_first(sorted: &SortedTree<'_>) -> Vec<(String, usize)> {
        sorted
            .directories_breadth_first()
            .iter()
            .map(|visit| {
                let name = visit.entry.map_or_else(String::new, |e| text(e.name()));
                (name, visit.parent)
            })
            .collect()
    }

    #[test]
    fn seed_files_in_both_encodings() {
        let tree = tree_with_files(&["user-data", "meta-data", "network-config"]);

        let iso = SortedTree::new(&tree, ISO);
        assert_eq!(
            listing(iso.root()),
            ["META_DAT.;1", "NETWORK_.;1", "USER_DAT.;1"]
        );

        let joliet = SortedTree::new(&tree, JOLIET);
        assert_eq!(
            listing(joliet.root()),
            ["meta-data", "network-config", "user-data"]
        );
    }

    #[test]
    fn both_trees_refer_to_the_same_nodes() {
        let tree = tree_with_files(&["user-data", "meta-data"]);
        let ids = |sorted: &SortedTree<'_>| -> Vec<NodeId> {
            sorted
                .root()
                .entries()
                .iter()
                .map(SortedEntry::id)
                .collect()
        };
        assert_eq!(
            ids(&SortedTree::new(&tree, ISO)),
            ids(&SortedTree::new(&tree, JOLIET))
        );
        assert_eq!(SortedTree::new(&tree, ISO).root().id(), NodeId::ROOT);
    }

    #[test]
    fn case_sorts_differently_per_encoding() {
        let tree = tree_with_files(&["alpha", "Zeta"]);
        assert_eq!(
            listing(SortedTree::new(&tree, ISO).root()),
            ["ALPHA.;1", "ZETA.;1"]
        );
        assert_eq!(
            listing(SortedTree::new(&tree, JOLIET).root()),
            ["Zeta", "alpha"]
        );
    }

    #[test]
    fn iso_sorts_by_padded_key_not_raw_bytes() {
        let tree = tree_with_files(&["a.b1", "a.b"]);
        assert_eq!(
            listing(SortedTree::new(&tree, ISO).root()),
            ["A.B;1", "A.B1;1"]
        );
    }

    #[test]
    fn files_and_directories_sort_together() {
        let tree = tree_with_files(&["b/inner", "a", "c"]);
        assert_eq!(
            listing(SortedTree::new(&tree, ISO).root()),
            ["A.;1", "B", "C.;1"]
        );
        assert_eq!(
            listing(SortedTree::new(&tree, JOLIET).root()),
            ["a", "b", "c"]
        );
    }

    #[test]
    fn collisions_resolve_in_iso_only() {
        let tree = tree_with_files(&["long-name-b", "long-name-a"]);

        let iso = SortedTree::new(&tree, ISO);
        assert_eq!(listing(iso.root()), ["LONG_NA1.;1", "LONG_NAM.;1"]);
        let suffixed = &iso.root().entries()[0];
        assert_eq!(tree.name(suffixed.id()).original, "long-name-b");

        let joliet = SortedTree::new(&tree, JOLIET);
        assert_eq!(listing(joliet.root()), ["long-name-a", "long-name-b"]);
    }

    #[test]
    fn nested_directories_are_sorted_recursively() {
        let tree = tree_with_files(&["a/b/z.txt", "a/b/y.txt", "a/c.txt"]);
        let iso = SortedTree::new(&tree, ISO);

        assert_eq!(listing(iso.root()), ["A"]);
        let a = subdirectory(iso.root(), "A");
        assert_eq!(listing(a), ["B", "C.TXT;1"]);
        assert_eq!(listing(subdirectory(a, "B")), ["Y.TXT;1", "Z.TXT;1"]);
    }

    #[test]
    fn empty_tree() {
        let tree = Tree::new();
        let iso = SortedTree::new(&tree, ISO);
        assert!(iso.root().entries().is_empty());
        assert_eq!(breadth_first(&iso), [(String::new(), 0)]);
    }

    #[test]
    fn breadth_first_is_path_table_order() {
        let mut tree = Tree::new();
        tree.add_dir("Zeta/y").unwrap();
        tree.add_dir("alpha/x").unwrap();
        tree.add_file("alpha/file", FileData::new(Vec::new()).unwrap())
            .unwrap();

        assert_eq!(
            breadth_first(&SortedTree::new(&tree, ISO)),
            [
                (String::new(), 0),
                ("ALPHA".into(), 0),
                ("ZETA".into(), 0),
                ("X".into(), 1),
                ("Y".into(), 2),
            ]
        );
        assert_eq!(
            breadth_first(&SortedTree::new(&tree, JOLIET)),
            [
                (String::new(), 0),
                ("Zeta".into(), 0),
                ("alpha".into(), 0),
                ("y".into(), 1),
                ("x".into(), 2),
            ]
        );
    }

    #[test]
    fn breadth_first_visits_a_whole_level_before_the_next() {
        let tree = tree_with_files(&["a/deep/f", "b/f"]);
        let names: Vec<String> = breadth_first(&SortedTree::new(&tree, ISO))
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, ["", "A", "B", "DEEP"]);
    }

    #[test]
    fn insertion_order_does_not_matter() {
        let paths = [
            "x/b.txt",
            "long-name-b",
            "x/a.txt",
            "long-name-a",
            "Zeta",
            "alpha/f",
        ];
        let mut reversed = paths;
        reversed.reverse();
        let forward = tree_with_files(&paths);
        let backward = tree_with_files(&reversed);

        for encoding in [ISO, JOLIET] {
            let (mut a, mut b) = (Vec::new(), Vec::new());
            flatten(SortedTree::new(&forward, encoding).root(), 0, &mut a);
            flatten(SortedTree::new(&backward, encoding).root(), 0, &mut b);
            assert_eq!(a, b);
        }
    }
}
