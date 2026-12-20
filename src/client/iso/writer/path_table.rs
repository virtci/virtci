// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use std::num::NonZeroU16;

use crate::client::iso::filesystem::AbsoluteSector;

use super::{
    IsoBuilderErr,
    sort::{DirectoryVisit, SortedTree},
};

/// A directory's 1-based position in the path table. The root is 1, and is its own parent.
///
/// The parent field on disc is 2 bytes, which limits an image to [`u16::MAX`] directories.
/// 0 is never a valid number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DirectoryNumber(NonZeroU16);

impl DirectoryNumber {
    pub(super) const ROOT: Self = Self(NonZeroU16::MIN);

    /// The number for the directory at `index` in [`SortedTree::directories_breadth_first`],
    /// which is `index + 1`. The root is at index 0 and gets number 1.
    /// `None` if the number doesn't fit in 2 bytes.
    ///
    /// [`SortedTree::directories_breadth_first`]: super::sort::SortedTree::directories_breadth_first
    pub(super) fn from_index(index: usize) -> Option<Self> {
        let number = u16::try_from(index.checked_add(1)?).ok()?;
        NonZeroU16::new(number).map(Self)
    }

    pub(super) fn get(self) -> u16 {
        self.0.get()
    }
}

/// There are two path tables with different endianess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathTableEndian {
    /// Type L table.
    Little,
    /// Type M table.
    Big,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PathTableRecord<'a> {
    /// Never empty, at most 255 bytes.
    identifier: &'a [u8],
    /// First sector of the directory's records. This is explicitly stored here because the path
    /// table entires needs to know where they live.
    extent: AbsoluteSector,
    parent: DirectoryNumber,
}

impl<'a> PathTableRecord<'a> {
    const HEADER_LEN: usize = 8;

    /// The root's identifier, the same byte as in its `.` and `..` directory records.
    const ROOT_IDENTIFIER: &'static [u8] = &[0x00];

    /// A record for any directory but the root.
    ///
    /// Panics if `identifier` is empty or over 255 bytes. Callers pass the directory's name from
    /// a [`SortedName`], which is never empty and at most 128 bytes (a Joliet name), so either
    /// case is a bug.
    ///
    /// [`SortedName`]: super::sort::SortedName
    pub(super) fn new(
        identifier: &'a [u8],
        extent: AbsoluteSector,
        parent: DirectoryNumber,
    ) -> Self {
        assert!(
            !identifier.is_empty(),
            "a path table identifier can't be empty; names come from SortedName"
        );
        assert!(
            u8::try_from(identifier.len()).is_ok(),
            "a path table identifier must fit its 1-byte length; names come from SortedName"
        );
        Self {
            identifier,
            extent,
            parent,
        }
    }

    /// The root's record. Its identifier is `0x00` and it is its own parent.
    pub(super) fn root(extent: AbsoluteSector) -> Self {
        Self {
            identifier: Self::ROOT_IDENTIFIER,
            extent,
            parent: DirectoryNumber::ROOT,
        }
    }

    /// Encoded size of a record whose identifier is `identifier_len` bytes, pad byte included.
    /// Needs no extent, so layout can measure a table before any sector is assigned.
    pub(super) fn encoded_len(identifier_len: usize) -> usize {
        Self::HEADER_LEN + identifier_len + identifier_len % 2
    }

    /// Appends the record to `out`. Does exactly [`Self::encoded_len`] bytes.
    pub(super) fn write(&self, out: &mut Vec<u8>, endian: PathTableEndian) {
        let identifier_len = u8::try_from(self.identifier.len())
            .expect("checked in `new`; `root` uses a 1-byte identifier");

        out.push(identifier_len);
        out.push(0); // No extended attribute record.
        match endian {
            PathTableEndian::Little => {
                out.extend_from_slice(&self.extent.0.to_le_bytes());
                out.extend_from_slice(&self.parent.get().to_le_bytes());
            }
            PathTableEndian::Big => {
                out.extend_from_slice(&self.extent.0.to_be_bytes());
                out.extend_from_slice(&self.parent.get().to_be_bytes());
            }
        }
        out.extend_from_slice(self.identifier);
        if self.identifier.len() % 2 == 1 {
            out.push(0);
        }
    }
}

/// One encoding's path table, which is its directories in path table order, without any sectors.
pub(super) struct PathTable<'s> {
    /// Index + 1 is the [`DirectoryNumber`]. Never empty. The root is first.
    directories: Vec<DirectoryVisit<'s>>,
}

impl<'s> PathTable<'s> {
    /// Fails if there are more directories than a 2-byte [`DirectoryNumber`] can count. That is
    /// the only check, so nothing afterwards can fail.
    pub(super) fn new(sorted: &'s SortedTree<'_>) -> Result<Self, IsoBuilderErr> {
        let directories = sorted.directories_breadth_first();
        DirectoryNumber::from_index(directories.len() - 1)
            .ok_or(IsoBuilderErr::TooManyDirectories)?;
        Ok(Self { directories })
    }

    /// In path table order. The same order layout must give [`Self::to_bytes`] the extents in.
    pub(super) fn directories(&self) -> &[DirectoryVisit<'s>] {
        &self.directories
    }

    /// The table's size in bytes, for the volume descriptor's `path_table_size`. Not rounded to
    /// whole sectors.
    pub(super) fn byte_len(&self) -> u32 {
        let len: usize = self
            .directories
            .iter()
            .map(|visit| PathTableRecord::encoded_len(identifier(visit).len()))
            .sum();
        // At most u16::MAX records of at most 8 + 255 + 1 bytes, about 17 MB.
        u32::try_from(len).expect("checked in `new`: the directory count bounds the size")
    }

    /// The encoded table, `byte_len` bytes, without padding to a whole sector.
    /// VERY IMPORTANT TO NOTE. Path table entries are allowed to cross sectors, and readers are
    /// expected to read it as a continous stream of bytes.
    ///
    /// `extents[i]` is the first sector of `directories()[i]`. Panics if the lengths differ, which
    /// would be a bug in layout.
    pub(super) fn to_bytes(&self, extents: &[AbsoluteSector], endian: PathTableEndian) -> Vec<u8> {
        assert_eq!(
            extents.len(),
            self.directories.len(),
            "layout must give one extent per directory"
        );
        let mut out = Vec::with_capacity(self.byte_len() as usize);
        for (visit, &extent) in self.directories.iter().zip(extents) {
            let record = match visit.entry {
                None => PathTableRecord::root(extent),
                Some(entry) => {
                    let parent = DirectoryNumber::from_index(visit.parent)
                        .expect("checked in `new`: a parent comes before its children");
                    PathTableRecord::new(entry.name().directory_identifier(), extent, parent)
                }
            };
            record.write(&mut out, endian);
        }
        out
    }
}

/// A directory's identifier in this table. `0x00` for the root, else its sorted name.
fn identifier<'s>(visit: &DirectoryVisit<'s>) -> &'s [u8] {
    match visit.entry {
        None => PathTableRecord::ROOT_IDENTIFIER,
        Some(entry) => entry.name().directory_identifier(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::iso::{
        encoding::Iso9660NameEncoding,
        writer::tree::{FileData, Tree},
    };

    #[test]
    fn root_is_number_one() {
        assert_eq!(DirectoryNumber::ROOT.get(), 1);
        assert_eq!(DirectoryNumber::from_index(0), Some(DirectoryNumber::ROOT));
    }

    #[test]
    fn number_is_index_plus_one() {
        assert_eq!(
            DirectoryNumber::from_index(1).map(DirectoryNumber::get),
            Some(2)
        );
        assert_eq!(
            DirectoryNumber::from_index(41).map(DirectoryNumber::get),
            Some(42)
        );
    }

    #[test]
    fn largest_number_fits_in_two_bytes() {
        let last = usize::from(u16::MAX) - 1;
        assert_eq!(
            DirectoryNumber::from_index(last).map(DirectoryNumber::get),
            Some(u16::MAX)
        );
        assert_eq!(DirectoryNumber::from_index(last + 1), None);
        assert_eq!(DirectoryNumber::from_index(usize::MAX), None);
    }

    fn parse_record(bytes: &[u8], endian: PathTableEndian) -> (PathTableRecord<'_>, &[u8]) {
        let identifier_len = usize::from(bytes[0]);
        assert_eq!(bytes[1], 0, "extended attribute record length");
        let extent: [u8; 4] = bytes[2..6].try_into().unwrap();
        let parent: [u8; 2] = bytes[6..8].try_into().unwrap();
        let (extent, parent) = match endian {
            PathTableEndian::Little => (u32::from_le_bytes(extent), u16::from_le_bytes(parent)),
            PathTableEndian::Big => (u32::from_be_bytes(extent), u16::from_be_bytes(parent)),
        };
        let identifier = &bytes[8..8 + identifier_len];
        let len = PathTableRecord::encoded_len(identifier_len);
        if identifier_len % 2 == 1 {
            assert_eq!(bytes[len - 1], 0, "pad byte");
        }
        let record = PathTableRecord {
            identifier,
            extent: AbsoluteSector(extent),
            parent: DirectoryNumber(NonZeroU16::new(parent).expect("parent is never 0")),
        };
        (record, &bytes[len..])
    }

    fn encode(record: &PathTableRecord<'_>, endian: PathTableEndian) -> Vec<u8> {
        let mut out = Vec::new();
        record.write(&mut out, endian);
        out
    }

    fn number(n: u16) -> DirectoryNumber {
        DirectoryNumber(NonZeroU16::new(n).unwrap())
    }

    #[test]
    fn seed_root_record_bytes() {
        let root = PathTableRecord::root(AbsoluteSector(23));
        assert_eq!(
            encode(&root, PathTableEndian::Little),
            [0x01, 0x00, 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            encode(&root, PathTableEndian::Big),
            [0x01, 0x00, 0x00, 0x00, 0x00, 0x17, 0x00, 0x01, 0x00, 0x00]
        );
    }

    #[test]
    fn odd_identifier_gets_a_pad_byte() {
        let record = PathTableRecord::new(b"ALPHA", AbsoluteSector(25), DirectoryNumber::ROOT);
        assert_eq!(
            encode(&record, PathTableEndian::Little),
            [
                0x05, 0x00, 0x19, 0x00, 0x00, 0x00, 0x01, 0x00, b'A', b'L', b'P', b'H', b'A', 0x00
            ]
        );
    }

    #[test]
    fn even_identifier_has_no_pad_byte() {
        let record = PathTableRecord::new(b"ZETA", AbsoluteSector(0x0102_0304), number(0x0506));
        assert_eq!(
            encode(&record, PathTableEndian::Big),
            [
                0x04, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, b'Z', b'E', b'T', b'A'
            ]
        );
    }

    #[test]
    fn encoded_len_matches_write() {
        for len in [1, 2, 7, 8, 127, 128, 255] {
            let identifier = vec![b'A'; len];
            let record = PathTableRecord::new(&identifier, AbsoluteSector(1), number(2));
            for endian in [PathTableEndian::Little, PathTableEndian::Big] {
                assert_eq!(
                    encode(&record, endian).len(),
                    PathTableRecord::encoded_len(len),
                    "identifier of {len} bytes, {endian:?}"
                );
            }
        }
    }

    #[test]
    fn round_trip_in_both_byte_orders() {
        let joliet_name: Vec<u8> = "network-config"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let records = [
            PathTableRecord::root(AbsoluteSector(23)),
            PathTableRecord::new(b"X", AbsoluteSector(u32::MAX), number(u16::MAX)),
            PathTableRecord::new(&joliet_name, AbsoluteSector(0x1234_5678), number(3)),
        ];
        for endian in [PathTableEndian::Little, PathTableEndian::Big] {
            let mut bytes = Vec::new();
            for record in &records {
                record.write(&mut bytes, endian);
            }
            let mut rest = bytes.as_slice();
            for expected in &records {
                let (parsed, after) = parse_record(rest, endian);
                assert_eq!(&parsed, expected, "{endian:?}");
                rest = after;
            }
            assert!(rest.is_empty());
        }
    }

    #[test]
    #[should_panic(expected = "can't be empty")]
    fn empty_identifier_panics() {
        PathTableRecord::new(b"", AbsoluteSector(1), DirectoryNumber::ROOT);
    }

    #[test]
    #[should_panic(expected = "1-byte length")]
    fn identifier_over_255_bytes_panics() {
        PathTableRecord::new(&[b'A'; 256], AbsoluteSector(1), DirectoryNumber::ROOT);
    }

    const ISO: Iso9660NameEncoding = Iso9660NameEncoding::Iso9660;
    const JOLIET: Iso9660NameEncoding = Iso9660NameEncoding::Joliet;
    const BOTH_ENDIANS: [PathTableEndian; 2] = [PathTableEndian::Little, PathTableEndian::Big];

    fn ucs2(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    fn parse_table(mut bytes: &[u8], endian: PathTableEndian) -> Vec<(Vec<u8>, u32, u16)> {
        let mut records = Vec::new();
        while !bytes.is_empty() {
            let (record, rest) = parse_record(bytes, endian);
            records.push((
                record.identifier.to_vec(),
                record.extent.0,
                record.parent.get(),
            ));
            bytes = rest;
        }
        records
    }

    fn extents_for(table: &PathTable<'_>) -> Vec<AbsoluteSector> {
        (100..)
            .take(table.directories().len())
            .map(AbsoluteSector)
            .collect()
    }

    fn nested_tree() -> Tree {
        let mut tree = Tree::new();
        tree.add_dir("Zeta/y").unwrap();
        tree.add_dir("alpha/x").unwrap();
        tree.add_file("alpha/x/file.txt", FileData::new(b"x".to_vec()).unwrap())
            .unwrap();
        tree
    }

    #[test]
    fn seed_tables_are_just_the_root() {
        let mut tree = Tree::new();
        for name in ["user-data", "meta-data", "network-config"] {
            tree.add_file(name, FileData::new(b"x".to_vec()).unwrap())
                .unwrap();
        }
        for (encoding, root_extent) in [(ISO, 23), (JOLIET, 24)] {
            let sorted = SortedTree::new(&tree, encoding);
            let table = PathTable::new(&sorted).unwrap();
            assert_eq!(table.byte_len(), 10);
            assert_eq!(
                table.to_bytes(&[AbsoluteSector(root_extent)], PathTableEndian::Little),
                encode(
                    &PathTableRecord::root(AbsoluteSector(root_extent)),
                    PathTableEndian::Little
                )
            );
        }
    }

    #[test]
    fn iso_table_records() {
        let tree = nested_tree();
        let sorted = SortedTree::new(&tree, ISO);
        let table = PathTable::new(&sorted).unwrap();
        let bytes = table.to_bytes(&extents_for(&table), PathTableEndian::Little);
        assert_eq!(
            parse_table(&bytes, PathTableEndian::Little),
            [
                (vec![0x00], 100, 1),
                (b"ALPHA".to_vec(), 101, 1),
                (b"ZETA".to_vec(), 102, 1),
                (b"X".to_vec(), 103, 2),
                (b"Y".to_vec(), 104, 3),
            ]
        );
    }

    #[test]
    fn joliet_table_records() {
        let tree = nested_tree();
        let sorted = SortedTree::new(&tree, JOLIET);
        let table = PathTable::new(&sorted).unwrap();
        let bytes = table.to_bytes(&extents_for(&table), PathTableEndian::Big);
        assert_eq!(
            parse_table(&bytes, PathTableEndian::Big),
            [
                (vec![0x00], 100, 1),
                (ucs2("Zeta"), 101, 1),
                (ucs2("alpha"), 102, 1),
                (ucs2("y"), 103, 2),
                (ucs2("x"), 104, 3),
            ]
        );
    }

    #[test]
    fn byte_len_is_per_encoding_and_matches_to_bytes() {
        let tree = nested_tree();
        for (encoding, expected) in [(ISO, 56), (JOLIET, 64)] {
            let sorted = SortedTree::new(&tree, encoding);
            let table = PathTable::new(&sorted).unwrap();
            assert_eq!(table.byte_len(), expected, "{encoding:?}");
            for endian in BOTH_ENDIANS {
                let bytes = table.to_bytes(&extents_for(&table), endian);
                assert_eq!(bytes.len(), expected as usize, "{encoding:?} {endian:?}");
            }
        }
    }

    #[test]
    fn little_and_big_hold_the_same_records() {
        let tree = nested_tree();
        for encoding in [ISO, JOLIET] {
            let sorted = SortedTree::new(&tree, encoding);
            let table = PathTable::new(&sorted).unwrap();
            let extents = extents_for(&table);
            let [little, big] =
                BOTH_ENDIANS.map(|endian| parse_table(&table.to_bytes(&extents, endian), endian));
            assert_eq!(little, big, "{encoding:?}");
        }
    }

    #[test]
    #[should_panic(expected = "one extent per directory")]
    fn missing_extent_panics() {
        let tree = nested_tree();
        let sorted = SortedTree::new(&tree, ISO);
        let table = PathTable::new(&sorted).unwrap();
        table.to_bytes(&[AbsoluteSector(100)], PathTableEndian::Little);
    }
}
