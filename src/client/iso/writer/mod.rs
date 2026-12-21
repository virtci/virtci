// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use crate::client::iso::{
    encoding::{Iso9660NameEncoding, NameEncodeError},
    filesystem::FileSystemRecordWriteError,
};

pub mod descriptor;
pub mod emit;
pub mod layout;
pub mod names;
pub mod packer;
pub mod path_table;
pub mod sort;
pub mod timestamp;
pub mod tree;

use timestamp::RecordingDate;
pub use tree::NodeId;
use tree::{FileData, Tree};

/// Build an ISO as Iso9660 + Joliet.
pub struct IsoBuilder {
    tree: Tree,
    /// Every date in the image. [`RecordingDate::DEFAULT`] unless set.
    date: RecordingDate,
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

        Ok(Self {
            tree: Tree::new(),
            date: RecordingDate::DEFAULT,
            primary_volume_id: pvd_volume_id.to_owned(),
            joliet_volume_id: svd_volume_id.to_owned(),
        })
    }

    /// The date written into every directory record and volume descriptor.
    pub fn date(&self) -> RecordingDate {
        self.date
    }

    /// Replaces [`RecordingDate::DEFAULT`]. Same date + same contents = same bytes.
    pub fn set_date(&mut self, date: RecordingDate) {
        self.date = date;
    }

    /// Adds a file at `path`, creating any missing parent directories.
    ///
    /// `path` is relative to the root and separated by `'/'`, such as `"user-data"` or
    /// `"a/b/e.txt"`. Components are the real names; the ISO 9660 and Joliet identifiers are
    /// derived from them.
    pub fn add_file(&mut self, path: &str, data: Vec<u8>) -> Result<NodeId, IsoBuilderErr> {
        self.tree.add_file(path, FileData::new(data)?)
    }

    /// Adds a directory at `path`, creating any missing parent directories. An existing directory
    /// at `path` is not an error, and its id is returned.
    pub fn add_dir(&mut self, path: &str) -> Result<NodeId, IsoBuilderErr> {
        self.tree.add_dir(path)
    }

    // pub fn build<T: std::io::Write>(&self) -> Result<(), IsoBuilderErr> {}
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
    /// More than [`tree::MAX_DIRECTORY_LEVELS`] directory levels.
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
    /// More directories than a path table's 2-byte parent number can count.
    TooManyDirectories,
    /// More sectors than a 4-byte sector number can address.
    ImageTooLarge,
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
                    "Name longer than {} UCS-2 characters",
                    names::MAX_JOLIET_NAME_UNITS
                )
            }
            Self::AlreadyExists => f.write_str("A file or directory with that name already exists"),
            Self::NotADirectory => f.write_str("Path goes through an existing file"),
            Self::TooDeep => write!(
                f,
                "ISO 9660 allows at most {} directory levels, root included",
                tree::MAX_DIRECTORY_LEVELS
            ),
            Self::FileTooLarge => f.write_str("Files over 4 GiB are not supported"),
            Self::InvalidIdentifier { field, reason } => write!(f, "Invalid {field}: {reason}"),
            Self::IdentifierTooLong { field } => write!(f, "The {field} is too long"),
            Self::Record(e) => write!(f, "{e}"),
            Self::RootRecordNotMinimal => f.write_str("Root directory record must be 34 bytes"),
            Self::TooManyDirectories => write!(
                f,
                "ISO 9660 allows at most {} directories, root included",
                u16::MAX
            ),
            Self::ImageTooLarge => write!(
                f,
                "ISO 9660 can address at most {} sectors of 2048 bytes",
                u32::MAX
            ),
        }
    }
}

impl std::error::Error for IsoBuilderErr {}

/// Writing an image failed.
#[derive(Debug)]
pub enum IsoWriteError {
    /// The contents can't be laid out or encoded as an ISO. Found before anything is written.
    Build(IsoBuilderErr),
    /// The sink failed. Part of the image may already be written.
    Io(std::io::Error),
}

impl From<IsoBuilderErr> for IsoWriteError {
    fn from(e: IsoBuilderErr) -> Self {
        Self::Build(e)
    }
}

impl From<std::io::Error> for IsoWriteError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl std::fmt::Display for IsoWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Build(e) => write!(f, "Cannot build the ISO: {e}"),
            Self::Io(e) => write!(f, "Cannot write the ISO: {e}"),
        }
    }
}

impl std::error::Error for IsoWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Build(e) => Some(e),
            Self::Io(e) => Some(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let b = IsoBuilder::new("CIDATA", "cidata").unwrap();
        assert_eq!(b.primary_volume_id, "CIDATA");
        assert_eq!(b.joliet_volume_id, "cidata");
    }
}
