// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use super::{IsoBuilderErr, names::JolietId};

/// ECMA-119 6.8.2.1: at most 8 levels of directories, the root being level 1.
pub const MAX_DIRECTORY_LEVELS: usize = 8;

/// Flat arena of nodes. An arena (rather than nested structs) because the ISO 9660 and Joliet
/// trees share nodes but order them differently, so both need stable ids to refer to.
pub(super) struct Tree {
    /// `nodes[0]` is always the root.
    nodes: Vec<Node>,
}

impl Tree {
    pub(super) fn new() -> Self {
        Self {
            nodes: vec![Node {
                link: None,
                kind: NodeType::Directory {
                    children: Vec::new(),
                },
            }],
        }
    }

    /// Adds a file at `path`, creating any missing parent directories.
    pub(super) fn add_file(&mut self, path: &str, data: FileData) -> Result<NodeId, IsoBuilderErr> {
        self.insert(path, NodeType::File(data))
    }

    /// Adds a directory at `path`, creating any missing parent directories. An existing directory
    /// at `path` is not an error, and its id is returned.
    pub(super) fn add_dir(&mut self, path: &str) -> Result<NodeId, IsoBuilderErr> {
        self.insert(
            path,
            NodeType::Directory {
                children: Vec::new(),
            },
        )
    }

    pub(super) fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id.0]
    }

    /// The children of directory `dir`, in insertion order.
    ///
    /// # Panics
    /// If `dir` is a file.
    pub(super) fn children(&self, dir: NodeId) -> &[NodeId] {
        match &self.node(dir).kind {
            NodeType::Directory { children } => children,
            NodeType::File(_) => panic!("{dir:?} is a file and has no children"),
        }
    }

    /// The name of `id`.
    ///
    /// # Panics
    /// If `id` is the root, which has no name.
    pub(super) fn name(&self, id: NodeId) -> &NodeName {
        self.node(id)
            .name()
            .expect("the root has no name; only call this on children")
    }

    /// The parent of `id`. The root's parent is the root itself, which is super weird but is how it
    /// works.
    pub(super) fn parent_or_self(&self, id: NodeId) -> NodeId {
        self.node(id).link.as_ref().map_or(id, |link| link.parent)
    }

    /// Every node id, root first, in insertion order.
    pub(super) fn ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        (0..self.nodes.len()).map(NodeId)
    }

    pub(super) fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Every check happens before the tree is touched, so a failed insert leaves it unchanged.
    fn insert(&mut self, path: &str, leaf: NodeType) -> Result<NodeId, IsoBuilderErr> {
        let mut components = split_path(path)?;
        let leaf_name = components
            .pop()
            .expect("split_path never returns an empty list");
        let dir_names = components;

        let levels = 1 + dir_names.len() + usize::from(leaf.is_directory());
        if levels > MAX_DIRECTORY_LEVELS {
            return Err(IsoBuilderErr::TooDeep);
        }

        // Walk the part of the path that already exists.
        let mut parent = NodeId::ROOT;
        let mut existing = 0;
        for name in &dir_names {
            let Some(child) = self.child_named(parent, &name.original) else {
                break;
            };
            if !self.node(child).kind.is_directory() {
                return Err(IsoBuilderErr::NotADirectory);
            }
            parent = child;
            existing += 1;
        }

        if existing == dir_names.len()
            && let Some(child) = self.child_named(parent, &leaf_name.original)
        {
            return match (&leaf, &self.node(child).kind) {
                (NodeType::Directory { .. }, NodeType::Directory { .. }) => Ok(child),
                (NodeType::Directory { .. }, NodeType::File(_)) => {
                    Err(IsoBuilderErr::NotADirectory)
                }
                (NodeType::File(_), _) => Err(IsoBuilderErr::AlreadyExists),
            };
        }

        // Nothing below can fail.
        for name in dir_names.into_iter().skip(existing) {
            parent = self.push_child(
                parent,
                name,
                NodeType::Directory {
                    children: Vec::new(),
                },
            );
        }
        Ok(self.push_child(parent, leaf_name, leaf))
    }

    fn child_named(&self, dir: NodeId, name: &str) -> Option<NodeId> {
        let NodeType::Directory { children } = &self.node(dir).kind else {
            return None;
        };
        children
            .iter()
            .copied()
            .find(|&child| self.node(child).name().is_some_and(|n| n.original == name))
    }

    fn push_child(&mut self, parent: NodeId, name: NodeName, kind: NodeType) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(Node {
            link: Some(ParentLink { parent, name }),
            kind,
        });
        match &mut self.nodes[parent.0].kind {
            NodeType::Directory { children } => children.push(id),
            NodeType::File(_) => unreachable!("insert only pushes into directories"),
        }
        id
    }
}

/// Index of a node in the builder's arena. Stable for the builder's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(usize);

impl NodeId {
    pub(super) const ROOT: Self = Self(0);

    pub(super) fn index(self) -> usize {
        self.0
    }
}

pub(super) struct Node {
    /// `None` only for the root, which has neither a parent nor a name.
    /// In an actual iso9660, the root's parent is itself but that makes the code messy, so just
    /// `None`!
    link: Option<ParentLink>,
    pub(super) kind: NodeType,
}

impl Node {
    /// `None` for the root.
    pub(super) fn name(&self) -> Option<&NodeName> {
        self.link.as_ref().map(|link| &link.name)
    }
}

/// A non-root node's place in the tree. Parent and name always come together.
struct ParentLink {
    parent: NodeId,
    name: NodeName,
}

/// A validated real name and its Joliet encoding.
pub(super) struct NodeName {
    /// As the caller gave it, such as `"user-data"`.
    pub(super) original: String,
    pub(super) joliet: JolietId,
}

impl NodeName {
    /// A name must be non-empty, not `.` or `..`, and encodable as a Joliet identifier. The ISO
    /// 9660 identifier is derived from it later and can't fail.
    fn new(name: &str) -> Result<Self, IsoBuilderErr> {
        if name.is_empty() || name == "." || name == ".." {
            return Err(IsoBuilderErr::InvalidPath);
        }
        Ok(Self {
            original: name.to_owned(),
            joliet: JolietId::encode(name)?,
        })
    }
}

pub(super) enum NodeType {
    File(FileData),
    /// Children in insertion order. Each tree sorts them its own way at layout time.
    Directory {
        children: Vec<NodeId>,
    },
}

impl NodeType {
    pub fn is_directory(&self) -> bool {
        matches!(self, Self::Directory { .. })
    }
}

/// File contents that fit in a single extent (under 4 GiB, since multi-extent isn't written).
pub(super) struct FileData(Vec<u8>);

impl FileData {
    pub(super) fn new(bytes: Vec<u8>) -> Result<Self, IsoBuilderErr> {
        if u32::try_from(bytes.len()).is_err() {
            return Err(IsoBuilderErr::FileTooLarge);
        }
        Ok(Self(bytes))
    }

    pub(super) fn len(&self) -> u32 {
        u32::try_from(self.0.len()).expect("checked in FileData::new")
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Splits `path` on `'/'` and validates every component.
fn split_path(path: &str) -> Result<Vec<NodeName>, IsoBuilderErr> {
    path.split('/').map(NodeName::new).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::iso::encoding::NameEncodeError;

    fn data(bytes: &[u8]) -> FileData {
        FileData::new(bytes.to_vec()).unwrap()
    }

    fn empty() -> FileData {
        data(&[])
    }

    fn name_of(t: &Tree, id: NodeId) -> &str {
        &t.node(id).name().unwrap().original
    }

    #[test]
    fn new_tree_is_just_the_root() {
        let t = Tree::new();
        assert_eq!(t.len(), 1);
        assert!(t.node(NodeId::ROOT).name().is_none());
        assert_eq!(t.parent_or_self(NodeId::ROOT), NodeId::ROOT);
    }

    #[test]
    fn root_file() {
        let mut t = Tree::new();
        let id = t.add_file("user-data", data(b"#cloud-config\n")).unwrap();
        assert_eq!(t.parent_or_self(id), NodeId::ROOT);
        assert_eq!(name_of(&t, id), "user-data");
        let NodeType::File(file) = &t.node(id).kind else {
            panic!("user-data is a file");
        };
        assert_eq!(file.len(), 14);
    }

    #[test]
    fn joliet_id_is_stored_at_insert() {
        let mut t = Tree::new();
        let id = t.add_file("ab", empty()).unwrap();
        assert_eq!(t.node(id).name().unwrap().joliet.as_bytes(), b"\0a\0b");
    }

    #[test]
    fn nested_file_creates_parents_in_order() {
        let mut t = Tree::new();
        let file = t.add_file("a/b/c.txt", empty()).unwrap();
        let dir_b = t.parent_or_self(file);
        let dir_a = t.parent_or_self(dir_b);
        assert_eq!(name_of(&t, dir_b), "b");
        assert_eq!(name_of(&t, dir_a), "a");
        assert_eq!(t.parent_or_self(dir_a), NodeId::ROOT);
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn existing_directories_are_reused() {
        let mut t = Tree::new();
        let dir = t.add_dir("a/b").unwrap();
        assert_eq!(t.add_dir("a/b").unwrap(), dir);
        let file = t.add_file("a/b/f", empty()).unwrap();
        assert_eq!(t.parent_or_self(file), dir);
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn file_cannot_be_used_as_directory() {
        let mut t = Tree::new();
        t.add_file("a", empty()).unwrap();
        assert_eq!(
            t.add_file("a/b", empty()),
            Err(IsoBuilderErr::NotADirectory)
        );
        assert_eq!(t.add_dir("a"), Err(IsoBuilderErr::NotADirectory));
        assert_eq!(t.add_dir("a/b"), Err(IsoBuilderErr::NotADirectory));
    }

    #[test]
    fn duplicates_are_rejected() {
        let mut t = Tree::new();
        t.add_file("f", empty()).unwrap();
        t.add_dir("d").unwrap();
        assert_eq!(t.add_file("f", empty()), Err(IsoBuilderErr::AlreadyExists));
        assert_eq!(t.add_file("d", empty()), Err(IsoBuilderErr::AlreadyExists));
    }

    #[test]
    fn invalid_paths() {
        let mut t = Tree::new();
        for path in ["", "/a", "a/", "a//b", ".", "..", "a/./b", "a/../b"] {
            assert_eq!(
                t.add_file(path, empty()),
                Err(IsoBuilderErr::InvalidPath),
                "{path:?}"
            );
        }
        assert_eq!(
            t.add_file("a:b", empty()),
            Err(IsoBuilderErr::InvalidName(
                NameEncodeError::JolietForbiddenCharacter
            ))
        );
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn joliet_name_length() {
        let mut t = Tree::new();
        assert!(t.add_file(&"é".repeat(64), empty()).is_ok());
        assert_eq!(
            t.add_file(&"é".repeat(65), empty()),
            Err(IsoBuilderErr::JolietNameTooLong)
        );
    }

    #[test]
    fn depth_limit() {
        let mut t = Tree::new();
        // Root + 7 directories = 8 levels.
        let seven = "1/2/3/4/5/6/7";
        t.add_dir(seven).unwrap();
        t.add_file(&format!("{seven}/f"), empty()).unwrap();
        assert_eq!(
            t.add_dir(&format!("{seven}/8")),
            Err(IsoBuilderErr::TooDeep)
        );
        assert_eq!(
            t.add_file(&format!("{seven}/8/f"), empty()),
            Err(IsoBuilderErr::TooDeep)
        );
    }

    #[test]
    fn failed_insert_changes_nothing() {
        let mut t = Tree::new();
        let x = t.add_dir("x").unwrap();
        let before = t.len();
        assert!(t.add_file("x/y/z/bad:name", empty()).is_err());
        assert!(t.add_file("x/y/z/../f", empty()).is_err());
        assert_eq!(t.len(), before);
        let NodeType::Directory { children } = &t.node(x).kind else {
            panic!("x is a directory");
        };
        assert!(children.is_empty());
    }
}
