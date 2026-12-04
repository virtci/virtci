// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use crate::client::iso::{
    encoding::{Iso9660NameEncoding, NameEncodeError},
    filesystem::FileSystemRecordWriteError,
};

pub mod descriptor;
pub mod names;

/// Build an ISO as Iso9660 + Joliet.
pub struct IsoBuilder {
    /// Flat arena. This is required because joliet will have the same nodes, but they can be
    /// ordered different than the normal iso9660 tree.
    /// First index `[0]` is the root.
    nodes: Vec<Node>,
    /// d-characters, validated in [`IsoBuilder::new`], and doesn't change later.
    primary_volume_id: String,
    /// UCS-2 encodable, validated in [`IsoBuilder::new`], and doesn't change later.
    joliet_volume_id: String,
}

impl IsoBuilder {
    /// - `pvd_volume_id`: d-characters (`A-Z 0-9 _`), at most 32. Gets validated.
    /// - `svd_volume_id`: the Joliet volume id, at most 16 UCS-2 characters. Gets validated.
    pub fn new(pvd_volume_id: &str, svd_volume_id: &str) -> Result<Self, IsoBuilderErr> {
        descriptor::validate_volume_id(pvd_volume_id, Iso9660NameEncoding::Iso9660)?;
        descriptor::validate_volume_id(svd_volume_id, Iso9660NameEncoding::Joliet)?;

        let root_node = Node {
            name: String::new(),
            parent: None,
            kind: NodeType::Directory {
                children: Vec::new(),
            },
        };
        Ok(Self {
            nodes: vec![root_node],
            primary_volume_id: pvd_volume_id.to_owned(),
            joliet_volume_id: svd_volume_id.to_owned(),
        })
    }

    /// Adds a file at `path`, creating any missing parent directories.
    ///
    /// `path` is relative to the root and separated by `'/'`, such as `"user-data"` or
    /// `"a/b/e.txt"`. Components are the real names cause the ISO 9660 and Joliet
    /// identifiers are derived from them when the image is written.
    pub fn add_file(&mut self, path: &str, data: Vec<u8>) -> Result<NodeId, IsoBuilderErr> {
        if u32::try_from(data.len()).is_err() {
            return Err(IsoBuilderErr::FileTooLarge);
        }
        builder_insert(self, path, NodeType::File(data))
    }

    /// Adds a directory at `path`, creating any missing parent directories. An existing directory
    /// at `path` is not an error, and its id is returned.
    pub fn add_dir(&mut self, path: &str) -> Result<NodeId, IsoBuilderErr> {
        builder_insert(
            self,
            path,
            NodeType::Directory {
                children: Vec::new(),
            },
        )
    }

    // pub fn build<T: std::io::Write>(&self) -> Result<(), IsoBuilderErr> {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(usize);

impl NodeId {
    const ROOT: Self = Self(0);
}

/// ISO9660 and Joliet identifiers are constructed on final build time.
struct Node {
    /// Real name from the caller. Root is `""`.
    name: String,
    /// Anything except the root will have `Some(NodeId)`. When actually constructing the iso,
    /// the root's parent is actually just itself, which seems weird but is just how it works.
    parent: Option<NodeId>,
    kind: NodeType,
}

enum NodeType {
    File(Vec<u8>),
    Directory { children: Vec<NodeId> },
}

impl NodeType {
    fn is_directory(&self) -> bool {
        matches!(self, Self::Directory { .. })
    }
}

/// ECMA-119 6.8.2.1: at most 8 levels of directories, the root being level 1.
const MAX_DIRECTORY_LEVELS: usize = 8;

/// Joliet identifiers are at most 64 UCS-2 units (128 bytes).
const MAX_JOLIET_NAME_UNITS: usize = 64;

/// Splits `path` on `'/'` and validates every component with [`validate_name`].
fn split_path(path: &str) -> Result<Vec<&str>, IsoBuilderErr> {
    let components: Vec<&str> = path.split('/').collect();
    for name in &components {
        validate_name(name)?;
    }
    Ok(components)
}

/// A real name must be non-empty, not `.` or `..`, and encodable as a Joliet identifier. The ISO
/// 9660 identifier is derived from it later and can't fail.
fn validate_name(name: &str) -> Result<(), IsoBuilderErr> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(IsoBuilderErr::InvalidPath);
    }
    let joliet = Iso9660NameEncoding::encode_from_utf8(Iso9660NameEncoding::Joliet, name)
        .map_err(IsoBuilderErr::InvalidName)?;
    if joliet.len() > MAX_JOLIET_NAME_UNITS * 2 {
        return Err(IsoBuilderErr::JolietNameTooLong);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsoBuilderErr {
    /// Empty path, or an empty, `.` or `..` component.
    InvalidPath,
    InvalidName(NameEncodeError),
    /// Joliet identifier must be <= 128 bytes (64 UCS-2 chars).
    JolietNameTooLong,
    /// A file or directory already exists with that name.
    AlreadyExists,
    /// Path would go through, or a directory would replace, an existing file.
    NotADirectory,
    /// More than [`MAX_DIRECTORY_LEVELS`] directory levels.
    TooDeep,
    /// For now, no support for files over 4GB (u32::MAX).
    FileTooLarge,
    /// A volume descriptor text field can't be encoded.
    InvalidIdentifier {
        field: &'static str,
        reason: NameEncodeError,
    },
    /// A volume descriptor text field doesn't fit.
    IdentifierTooLong {
        field: &'static str,
    },
    Record(FileSystemRecordWriteError),
    /// The root record in a volume descriptor must be exactly 34 bytes.
    RootRecordNotMinimal,
}

impl std::fmt::Display for IsoBuilderErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath => {
                f.write_str("Path is empty or has an empty, '.' or '..' component")
            }
            Self::InvalidName(e) => write!(f, "Invalid name: {e}"),
            Self::JolietNameTooLong => {
                write!(
                    f,
                    "Name longer than {MAX_JOLIET_NAME_UNITS} UCS-2 characters"
                )
            }
            Self::AlreadyExists => f.write_str("A file or directory with that name already exists"),
            Self::NotADirectory => f.write_str("Path goes through an existing file"),
            Self::TooDeep => write!(
                f,
                "ISO 9660 allows at most {MAX_DIRECTORY_LEVELS} directory levels, root included"
            ),
            Self::FileTooLarge => f.write_str("Files over 4 GiB are not supported"),
            Self::InvalidIdentifier { field, reason } => write!(f, "Invalid {field}: {reason}"),
            Self::IdentifierTooLong { field } => write!(f, "The {field} is too long"),
            Self::Record(e) => write!(f, "{e}"),
            Self::RootRecordNotMinimal => f.write_str("Root directory record must be 34 bytes"),
        }
    }
}

impl std::error::Error for IsoBuilderErr {}

/// Every check happens before the tree is touched, so a failed insert leaves it unchanged.
fn builder_insert(
    builder: &mut IsoBuilder,
    path: &str,
    leaf: NodeType,
) -> Result<NodeId, IsoBuilderErr> {
    let components = split_path(path)?;
    let (leaf_name, dir_names) = components
        .split_last()
        .expect("split_path never returns an empty list");

    let levels = 1 + dir_names.len() + usize::from(leaf.is_directory());
    if levels > MAX_DIRECTORY_LEVELS {
        return Err(IsoBuilderErr::TooDeep);
    }

    // Walk the part of the path that already exists.
    let mut parent = NodeId::ROOT;
    let mut existing = 0;
    for name in dir_names {
        let Some(child) = child_named(builder, parent, name) else {
            break;
        };
        if !builder.nodes[child.0].kind.is_directory() {
            return Err(IsoBuilderErr::NotADirectory);
        }
        parent = child;
        existing += 1;
    }

    if existing == dir_names.len()
        && let Some(child) = child_named(builder, parent, leaf_name)
    {
        return match (&leaf, &builder.nodes[child.0].kind) {
            (NodeType::Directory { .. }, NodeType::Directory { .. }) => Ok(child),
            (NodeType::Directory { .. }, NodeType::File(_)) => Err(IsoBuilderErr::NotADirectory),
            (NodeType::File(_), _) => Err(IsoBuilderErr::AlreadyExists),
        };
    }

    // Nothing below can fail :)
    for name in &dir_names[existing..] {
        parent = push_child(
            builder,
            parent,
            name,
            NodeType::Directory {
                children: Vec::new(),
            },
        );
    }
    Ok(push_child(builder, parent, leaf_name, leaf))
}

fn child_named(builder: &IsoBuilder, dir: NodeId, name: &str) -> Option<NodeId> {
    let NodeType::Directory { children } = &builder.nodes[dir.0].kind else {
        return None;
    };
    children
        .iter()
        .copied()
        .find(|child| builder.nodes[child.0].name == name)
}

fn push_child(builder: &mut IsoBuilder, parent: NodeId, name: &str, kind: NodeType) -> NodeId {
    let id = NodeId(builder.nodes.len());
    builder.nodes.push(Node {
        name: name.to_owned(),
        parent: Some(parent),
        kind,
    });
    match &mut builder.nodes[parent.0].kind {
        NodeType::Directory { children } => children.push(id),
        NodeType::File(_) => unreachable!("insert only pushes into directories"),
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builder() -> IsoBuilder {
        IsoBuilder::new("CIDATA", "cidata").unwrap()
    }

    fn parent_of(b: &IsoBuilder, id: NodeId) -> NodeId {
        b.nodes[id.0].parent.unwrap()
    }

    fn name_of(b: &IsoBuilder, id: NodeId) -> &str {
        &b.nodes[id.0].name
    }

    #[test]
    fn new_validates_volume_ids() {
        assert!(matches!(
            IsoBuilder::new("cidata", "cidata"),
            Err(IsoBuilderErr::InvalidIdentifier {
                reason: NameEncodeError::NotDCharacters,
                ..
            })
        ));
        assert!(matches!(
            IsoBuilder::new("CIDATA", "a/b"),
            Err(IsoBuilderErr::InvalidIdentifier {
                reason: NameEncodeError::JolietForbiddenCharacter,
                ..
            })
        ));
        let b = builder();
        assert_eq!(b.primary_volume_id, "CIDATA");
        assert_eq!(b.joliet_volume_id, "cidata");
    }

    #[test]
    fn root_file() {
        let mut b = builder();
        let id = b
            .add_file("user-data", b"#cloud-config\n".to_vec())
            .unwrap();
        assert_eq!(parent_of(&b, id), NodeId::ROOT);
        assert_eq!(name_of(&b, id), "user-data");
    }

    #[test]
    fn nested_file_creates_parents_in_order() {
        let mut b = builder();
        let file = b.add_file("a/b/c.txt", Vec::new()).unwrap();
        let dir_b = parent_of(&b, file);
        let dir_a = parent_of(&b, dir_b);
        assert_eq!(name_of(&b, dir_b), "b");
        assert_eq!(name_of(&b, dir_a), "a");
        assert_eq!(parent_of(&b, dir_a), NodeId::ROOT);
        assert_eq!(b.nodes.len(), 4);
    }

    #[test]
    fn existing_directories_are_reused() {
        let mut b = builder();
        let dir = b.add_dir("a/b").unwrap();
        assert_eq!(b.add_dir("a/b").unwrap(), dir);
        let file = b.add_file("a/b/f", Vec::new()).unwrap();
        assert_eq!(parent_of(&b, file), dir);
        assert_eq!(b.nodes.len(), 4);
    }

    #[test]
    fn file_cannot_be_used_as_directory() {
        let mut b = builder();
        b.add_file("a", Vec::new()).unwrap();
        assert_eq!(
            b.add_file("a/b", Vec::new()),
            Err(IsoBuilderErr::NotADirectory)
        );
        assert_eq!(b.add_dir("a"), Err(IsoBuilderErr::NotADirectory));
        assert_eq!(b.add_dir("a/b"), Err(IsoBuilderErr::NotADirectory));
    }

    #[test]
    fn duplicates_are_rejected() {
        let mut b = builder();
        b.add_file("f", Vec::new()).unwrap();
        b.add_dir("d").unwrap();
        assert_eq!(
            b.add_file("f", Vec::new()),
            Err(IsoBuilderErr::AlreadyExists)
        );
        assert_eq!(
            b.add_file("d", Vec::new()),
            Err(IsoBuilderErr::AlreadyExists)
        );
    }

    #[test]
    fn invalid_paths() {
        let mut b = builder();
        for path in ["", "/a", "a/", "a//b", ".", "..", "a/./b", "a/../b"] {
            assert_eq!(
                b.add_file(path, Vec::new()),
                Err(IsoBuilderErr::InvalidPath),
                "{path:?}"
            );
        }
        assert_eq!(
            b.add_file("a:b", Vec::new()),
            Err(IsoBuilderErr::InvalidName(
                NameEncodeError::JolietForbiddenCharacter
            ))
        );
        assert_eq!(b.nodes.len(), 1);
    }

    #[test]
    fn joliet_name_length() {
        let mut b = builder();
        assert!(b.add_file(&"é".repeat(64), Vec::new()).is_ok());
        assert_eq!(
            b.add_file(&"é".repeat(65), Vec::new()),
            Err(IsoBuilderErr::JolietNameTooLong)
        );
    }

    #[test]
    fn depth_limit() {
        let mut b = builder();
        // Root + 7 directories = 8 levels.
        let seven = "1/2/3/4/5/6/7";
        b.add_dir(seven).unwrap();
        b.add_file(&format!("{seven}/f"), Vec::new()).unwrap();
        assert_eq!(
            b.add_dir(&format!("{seven}/8")),
            Err(IsoBuilderErr::TooDeep)
        );
        assert_eq!(
            b.add_file(&format!("{seven}/8/f"), Vec::new()),
            Err(IsoBuilderErr::TooDeep)
        );
    }

    #[test]
    fn failed_insert_changes_nothing() {
        let mut b = builder();
        b.add_dir("x").unwrap();
        let before = b.nodes.len();
        assert!(b.add_file("x/y/z/bad:name", Vec::new()).is_err());
        assert!(b.add_file("x/y/z/../f", Vec::new()).is_err());
        assert_eq!(b.nodes.len(), before);
        let NodeType::Directory { children } = &b.nodes[1].kind else {
            panic!("x is a directory");
        };
        assert!(children.is_empty());
    }
}
