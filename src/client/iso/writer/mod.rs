use std::collections::HashMap;

use crate::client::iso::{
    encoding::{Iso9660NameEncoding, NameEncodeError, is_d_characters},
    filesystem::image::VOLUME_ID_BYTE_SIZE,
};

/// Build an ISO as Iso9660 + Joliet.
pub struct IsoBuilder {
    /// Flat arena. This is required because joliet will have the same nodes, but they can be
    /// ordered different than the normal iso9660 tree.
    /// First index `[0]` is the root.
    nodes: Vec<Node>,
}

impl IsoBuilder {
    pub fn new(pvd_volume_id: &str, svd_volume_id: &str) -> Result<Self, IsoBuilderErr> {
        // let (volume_id_encoded_iso9660, volume_id_encoded_joliet) =
        //     convert_to_iso9660_and_joliet_volume_id_bytes(volume_id_d_encode)?;

        let root_node = Node {
            name: "".to_string(),
            joliet_id: vec![0x00],
            iso_id: vec![0x00],
            parent: None,
            kind: NodeType::Directory {
                children: Vec::default(),
            },
        };
        Ok(Self {
            nodes: vec![root_node],
        })
    }

    /// A path, from the root, separated by only `'/'` characters, and has the files as d characters
    /// and with a file extention that is also d characters, separated by a `'.'` character.
    pub fn add_file(&mut self, absolute_path: &str, bytes: &[u8]) -> Result<(), IsoBuilderErr> {
        add_file_to_iso_builder(self, absolute_path, bytes)
    }

    pub fn add_dir(&mut self, absolute_path: &str) -> Result<(), IsoBuilderErr> {
        match add_directory_to_iso_builder(self, absolute_path) {
            Err(e) => return Err(e),
            Ok(_) => Ok(()),
        }
    }

    // pub fn build<T: std::io::Write>(&self) -> Result<(), IsoBuilderErr> {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(usize);

/// ISO9660 and Joliet identifiers are constructed on final build time.
struct Node {
    /// Real name from the called. Root is `""`.
    pub name: String,
    /// Anything except the root will have `Some(NodeId)`. When actually constructing the iso,
    /// the root's parent is actually just itself, which seems weird but is just how it works.
    pub parent: Option<NodeId>,
    pub kind: NodeType,
}

impl Node {
    fn new_file_no_parent(name: &str, file_bytes: &[u8]) -> Result<Self, IsoBuilderErr> {
        return Ok(Self {
            name: name.to_string(),
            parent: None,
            kind: NodeType::File(file_bytes.to_vec()),
        });
    }

    fn new_directory_no_parent(name: &str) -> Result<Self, IsoBuilderErr> {
        return Ok(Self {
            name: name.to_string(),
            parent: None,
            kind: NodeType::Directory {
                children: Vec::default(),
            },
        });
    }
}

enum NodeType {
    File(Vec<u8>),
    Directory { children: Vec<NodeId> },
}

#[derive(Debug, Clone, Copy)]
pub enum IsoBuilderErr {
    InvalidPath,
    InvalidName(NameEncodeError),
    /// Joliet identifier must be <= 128 bytes (64 UCS-2 chars).
    JolietNameTooLong,
    FileAlreadyExists,
    /// Directory path would go through an existing file.
    NotADirectory,
    /// ISO 9660 has 8 depth as maximum.
    TooDeep,
    /// For now, no support for files over 4GB (u32::MAX).
    FileTooLarge,
}

const MAX_ISO9660_DEPTH: usize = 8;

/// # Example
///
/// If `absolute_path == "hello/world/hi.txt"`, `hi.txt` will live inside `world` directory, which
/// lives inside the `hello` directory, which lives in the root.
/// If `absolute_path == "hi.txt"`, `hi.txt` will live in the root.
fn add_file_to_iso_builder(
    builder: &mut IsoBuilder,
    absolute_path: &str,
    bytes: &[u8],
) -> Result<(), IsoBuilderErr> {
    if absolute_path.is_empty() {
        return Err(IsoBuilderErr::InvalidPath); // empty string would be root, but there is root already!
    }

    // If absolute_path
    let (dir_path, file_name) = absolute_path
        .rsplit_once('/')
        .map_or((None, absolute_path), |(a, b)| (Some(a), b));

    // create the node without the parent first
    let mut new_node = Node::new_file_no_parent(file_name, bytes)?;

    let parent = match dir_path {
        Some(path) => add_directory_to_iso_builder(builder, path)?,
        None => NodeId(0), // root
    };

    new_node.parent = Some(parent);

    builder.nodes.push(new_node);
    let new_node_id = NodeId(builder.nodes.len() - 1);
    match &mut builder.nodes[parent.0].kind {
        NodeType::File(_) => unreachable!(),
        NodeType::Directory { children } => children.push(new_node_id),
    }

    Ok(())
}

/// Adds the directory for absolute_path, split by `/` characters, if the path doesn't exist.
/// Returns the node id for the directory entry regardless of it the path existed or not.
fn add_directory_to_iso_builder(
    builder: &mut IsoBuilder,
    absolute_path: &str,
) -> Result<NodeId, IsoBuilderErr> {
    let mut parent = NodeId(0);

    let mut current_depth: usize = 1; // counting the root as 1
    for component in absolute_path.split('/') {
        if current_depth > MAX_ISO9660_DEPTH {
            return Err(IsoBuilderErr::TooDeep);
        }

        let children = match &builder.nodes[parent.0].kind {
            NodeType::File(_) => return Err(IsoBuilderErr::NotADirectory),
            NodeType::Directory { children } => children,
        };

        let found_new_parent = find_parent_in_directory_children(builder, component, children);
        match found_new_parent {
            Some(new_parent) => parent = new_parent,
            None => {
                let mut new_node = Node::new_directory_no_parent(component)?;
                new_node.parent = Some(parent);
                builder.nodes.push(new_node);
                let new_node_id = NodeId(builder.nodes.len() - 1);
                match &mut builder.nodes[parent.0].kind {
                    NodeType::File(_) => unreachable!(),
                    NodeType::Directory { children } => children.push(new_node_id),
                }
            }
        }

        current_depth += 1;
    }

    Ok(parent)
}

fn find_parent_in_directory_children(
    builder: &IsoBuilder,
    directory_name: &str,
    children: &[NodeId],
) -> Option<NodeId> {
    for child in children {
        if builder.nodes[child.0].name == directory_name {
            return Some(*child);
        }
    }
    None
}
