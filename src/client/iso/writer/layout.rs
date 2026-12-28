// | Sectors | What |
// |---|---|
// | 0..16 | System area, zeros |
// | 16 | Primary volume descriptor |
// | 17 | Joliet supplementary volume descriptor |
// | 18 | Volume descriptor set terminator |
// | 19.. | ISO L and M path tables, Joliet L and M path tables |
// | | ISO directories, breadth-first |
// | | Joliet directories, breadth-first |
// | | File data, shared by both trees, breadth-first |

use std::num::NonZeroU32;

use crate::client::iso::{
    filesystem::{
        AbsoluteSector, DIRECTORY_RECORD_MIN_LEN, FileSystemRecord,
        PRIMARY_VOLUME_DESCRIPTOR_START_LOOKING_SECTOR_OFFSET, image::DataExtent,
    },
    sector::BYTES_PER_SECTOR,
};

use super::{
    IsoBuilderErr,
    packer::DirectoryPacker,
    path_table::PathTable,
    sort::{SortedDirectory, SortedTree},
    tree::{NodeId, NodeType, Tree},
};

/// The first sector after the 16-sector system area.
pub(super) const PRIMARY_DESCRIPTOR_SECTOR: AbsoluteSector =
    PRIMARY_VOLUME_DESCRIPTOR_START_LOOKING_SECTOR_OFFSET;
pub(super) const JOLIET_DESCRIPTOR_SECTOR: AbsoluteSector =
    AbsoluteSector(PRIMARY_DESCRIPTOR_SECTOR.0 + 1);
pub(super) const TERMINATOR_SECTOR: AbsoluteSector = AbsoluteSector(JOLIET_DESCRIPTOR_SECTOR.0 + 1);
/// Where [`SectorAllocator`] starts handing out sectors.
pub(super) const FIRST_FREE_SECTOR: AbsoluteSector = AbsoluteSector(TERMINATOR_SECTOR.0 + 1);

/// Hands out consecutive sectors from [`FIRST_FREE_SECTOR`]. Never moves backwards, so the order
/// of [`SectorAllocator::allocate`] calls is the order things sit on the volume.
struct SectorAllocator {
    next: AbsoluteSector,
}

impl SectorAllocator {
    fn new() -> Self {
        Self {
            next: FIRST_FREE_SECTOR,
        }
    }

    /// Reserves `sectors` consecutive sectors and returns the index of the first.
    fn allocate(&mut self, sectors: NonZeroU32) -> Result<AbsoluteSector, IsoBuilderErr> {
        let start = self.next;
        let end = start
            .0
            .checked_add(sectors.get())
            .ok_or(IsoBuilderErr::ImageTooLarge)?;
        self.next = AbsoluteSector(end);
        Ok(start)
    }

    /// Sectors used so far, the fixed ones included: the image's `volume_space_size`.
    fn total(&self) -> u32 {
        self.next.0
    }
}

/// Every node's extent in one encoding, indexed by [`NodeId`]. Holds that encoding's directories
/// and the files, which both encodings share.
struct ExtentsByNode(Vec<Option<DataExtent>>);

impl ExtentsByNode {
    /// Room for every node of a tree with `node_count` nodes, none placed yet.
    fn new(node_count: usize) -> Self {
        Self(vec![None; node_count])
    }

    /// Panics if `id` was already placed: each node is placed once per encoding.
    fn insert(&mut self, id: NodeId, extent: DataExtent) {
        let slot = &mut self.0[id.index()];
        assert!(slot.is_none(), "{id:?} was placed twice");
        *slot = Some(extent);
    }

    /// Panics if `id` was never placed. Layout places every node, so that's a layout bug.
    fn get(&self, id: NodeId) -> DataExtent {
        self.0[id.index()].unwrap_or_else(|| panic!("{id:?} was never placed"))
    }
}

/// Where one encoding's path tables and directories are, and the files its records point to.
pub(super) struct EncodingLayout<'s> {
    path_table: PathTable<'s>,
    l_path_table: AbsoluteSector,
    m_path_table: AbsoluteSector,
    extents: ExtentsByNode,
}

impl<'s> EncodingLayout<'s> {
    pub(super) fn path_table(&self) -> &PathTable<'s> {
        &self.path_table
    }

    /// The type L (little-endian) path table's first sector.
    pub(super) fn l_path_table(&self) -> AbsoluteSector {
        self.l_path_table
    }

    /// The type M (big-endian) path table's first sector.
    pub(super) fn m_path_table(&self) -> AbsoluteSector {
        self.m_path_table
    }

    /// What a record for `id` points to in this encoding, whether `id` is a file or a directory.
    pub(super) fn extent(&self, id: NodeId) -> DataExtent {
        self.extents.get(id)
    }

    /// Each directory's first sector, in [`PathTable::directories`] order, for
    /// [`PathTable::to_bytes`].
    pub(super) fn path_table_extents(&self) -> Vec<AbsoluteSector> {
        self.path_table
            .directories()
            .iter()
            .map(|visit| self.extent(visit.directory.id()).start)
            .collect()
    }
}

/// Every sector of the image, decided before any byte is written.
pub(super) struct Layout<'s> {
    iso: EncodingLayout<'s>,
    joliet: EncodingLayout<'s>,
    /// Non-empty files in the order their data is written. Sectors only increase along it.
    file_order: Vec<NodeId>,
    total_sectors: u32,
}

impl<'s> Layout<'s> {
    /// Places path tables, then ISO directories, then Joliet directories, then file data, in the
    /// order of the module doc table.
    ///
    /// Panics if `iso` and `joliet` aren't sorted from the same [`Tree`].
    pub(super) fn new(
        iso: &'s SortedTree<'_>,
        joliet: &'s SortedTree<'_>,
    ) -> Result<Self, IsoBuilderErr> {
        let tree = iso.tree();
        assert!(
            std::ptr::eq(tree, joliet.tree()),
            "both encodings must be sorted from the same tree"
        );

        let iso_table = PathTable::new(iso)?;
        let joliet_table = PathTable::new(joliet)?;

        let mut allocator = SectorAllocator::new();
        let iso_l = allocator.allocate(path_table_sectors(&iso_table))?;
        let iso_m = allocator.allocate(path_table_sectors(&iso_table))?;
        let joliet_l = allocator.allocate(path_table_sectors(&joliet_table))?;
        let joliet_m = allocator.allocate(path_table_sectors(&joliet_table))?;

        let mut iso_extents = ExtentsByNode::new(tree.len());
        let mut joliet_extents = ExtentsByNode::new(tree.len());
        place_directories(&mut allocator, &iso_table, &mut iso_extents)?;
        place_directories(&mut allocator, &joliet_table, &mut joliet_extents)?;

        let file_order = place_files(
            &mut allocator,
            tree,
            &iso_table,
            &mut iso_extents,
            &mut joliet_extents,
        )?;

        Ok(Self {
            iso: EncodingLayout {
                path_table: iso_table,
                l_path_table: iso_l,
                m_path_table: iso_m,
                extents: iso_extents,
            },
            joliet: EncodingLayout {
                path_table: joliet_table,
                l_path_table: joliet_l,
                m_path_table: joliet_m,
                extents: joliet_extents,
            },
            file_order,
            total_sectors: allocator.total(),
        })
    }

    pub(super) fn iso(&self) -> &EncodingLayout<'s> {
        &self.iso
    }

    pub(super) fn joliet(&self) -> &EncodingLayout<'s> {
        &self.joliet
    }

    /// Non-empty files in the order emit writes their data.
    pub(super) fn file_order(&self) -> &[NodeId] {
        &self.file_order
    }

    /// Every sector of the image, the fixed ones included: the descriptors' `volume_space_size`.
    pub(super) fn total_sectors(&self) -> u32 {
        self.total_sectors
    }
}

/// Sectors one copy (L or M) of a path table takes. Never 0: a table always holds the root.
fn path_table_sectors(table: &PathTable<'_>) -> NonZeroU32 {
    let sectors = table
        .byte_len()
        .div_ceil(u32::try_from(BYTES_PER_SECTOR).unwrap());
    NonZeroU32::new(sectors).expect("a path table always holds the root")
}

/// Places each directory of one encoding in path table order. A directory's length is always
/// whole sectors.
fn place_directories(
    allocator: &mut SectorAllocator,
    table: &PathTable<'_>,
    extents: &mut ExtentsByNode,
) -> Result<(), IsoBuilderErr> {
    for visit in table.directories() {
        let sectors = directory_sectors(visit.directory)?;
        let len = sectors
            .get()
            .checked_mul(u32::try_from(BYTES_PER_SECTOR).unwrap())
            .ok_or(IsoBuilderErr::ImageTooLarge)?;
        let start = allocator.allocate(sectors)?;
        extents.insert(visit.directory.id(), DataExtent { start, len });
    }
    Ok(())
}

/// Sectors the records of `directory` fill: `.`, `..`, then one per entry, as
/// [`DirectoryPacker`] will pack them.
fn directory_sectors(directory: &SortedDirectory) -> Result<NonZeroU32, IsoBuilderErr> {
    let dots = [DIRECTORY_RECORD_MIN_LEN; 2];
    let entries = directory
        .entries()
        .iter()
        .map(|entry| FileSystemRecord::encoded_len(entry.name().byte_len(), 0));
    let sectors = DirectoryPacker::sectors_needed(dots.into_iter().chain(entries));
    let sectors = u32::try_from(sectors).map_err(|_| IsoBuilderErr::ImageTooLarge)?;
    Ok(NonZeroU32::new(sectors).expect("`.` and `..` always take a sector"))
}

/// Places every file's data once, in ISO breadth-first order, and gives both encodings the same
/// extent. Empty files get [`DataExtent::EMPTY`] and take no sectors. Returns the non-empty files
/// in the order they were placed.
fn place_files(
    allocator: &mut SectorAllocator,
    tree: &Tree,
    iso_table: &PathTable<'_>,
    iso_extents: &mut ExtentsByNode,
    joliet_extents: &mut ExtentsByNode,
) -> Result<Vec<NodeId>, IsoBuilderErr> {
    let mut order = Vec::new();
    let files = iso_table
        .directories()
        .iter()
        .flat_map(|visit| visit.directory.entries())
        .filter(|entry| entry.directory().is_none());
    for entry in files {
        let id = entry.id();
        let NodeType::File(data) = &tree.node(id).kind else {
            unreachable!("an entry without a sorted directory is a file");
        };
        let extent = match NonZeroU32::new(
            data.len()
                .div_ceil(u32::try_from(BYTES_PER_SECTOR).unwrap()),
        ) {
            None => DataExtent::EMPTY,
            Some(sectors) => {
                order.push(id);
                DataExtent {
                    start: allocator.allocate(sectors)?,
                    len: data.len(),
                }
            }
        };
        iso_extents.insert(id, extent);
        joliet_extents.insert(id, extent);
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::iso::{encoding::Iso9660NameEncoding, writer::tree::FileData};

    fn extent(start: u32, len: u32) -> DataExtent {
        DataExtent {
            start: AbsoluteSector(start),
            len,
        }
    }

    const ISO: Iso9660NameEncoding = Iso9660NameEncoding::Iso9660;
    const JOLIET: Iso9660NameEncoding = Iso9660NameEncoding::Joliet;

    /// The cidata seed: three small files in the root, inserted out of order.
    fn seed_tree() -> (Tree, [NodeId; 3]) {
        let mut tree = Tree::new();
        let user_data = tree
            .add_file("user-data", FileData::new(vec![b'u'; 300]).unwrap())
            .unwrap();
        let meta_data = tree
            .add_file("meta-data", FileData::new(vec![b'm'; 100]).unwrap())
            .unwrap();
        let network_config = tree
            .add_file("network-config", FileData::new(vec![b'n'; 200]).unwrap())
            .unwrap();
        (tree, [meta_data, network_config, user_data])
    }

    #[test]
    fn seed_layout() {
        let (tree, [meta_data, network_config, user_data]) = seed_tree();
        let iso = SortedTree::new(&tree, ISO);
        let joliet = SortedTree::new(&tree, JOLIET);
        let layout = Layout::new(&iso, &joliet).unwrap();

        // Each path table is just the root's 10-byte record, so one sector each.
        assert_eq!(layout.iso().l_path_table(), AbsoluteSector(19));
        assert_eq!(layout.iso().m_path_table(), AbsoluteSector(20));
        assert_eq!(layout.joliet().l_path_table(), AbsoluteSector(21));
        assert_eq!(layout.joliet().m_path_table(), AbsoluteSector(22));

        // Each root's records fit in one sector, and a directory's length is whole sectors.
        assert_eq!(layout.iso().extent(NodeId::ROOT), extent(23, 2048));
        assert_eq!(layout.joliet().extent(NodeId::ROOT), extent(24, 2048));
        assert_eq!(layout.iso().path_table_extents(), [AbsoluteSector(23)]);
        assert_eq!(layout.joliet().path_table_extents(), [AbsoluteSector(24)]);

        // Files in ISO sorted order, with exact lengths, the same extent in both encodings.
        for (id, expected) in [
            (meta_data, extent(25, 100)),
            (network_config, extent(26, 200)),
            (user_data, extent(27, 300)),
        ] {
            assert_eq!(layout.iso().extent(id), expected);
            assert_eq!(layout.joliet().extent(id), expected);
        }
        assert_eq!(layout.file_order(), [meta_data, network_config, user_data]);

        assert_eq!(layout.total_sectors(), 28);
    }

    #[test]
    #[should_panic(expected = "both encodings must be sorted from the same tree")]
    fn trees_from_different_builders_panic() {
        let (first, _) = seed_tree();
        let (second, _) = seed_tree();
        let iso = SortedTree::new(&first, ISO);
        let joliet = SortedTree::new(&second, JOLIET);
        let _ = Layout::new(&iso, &joliet);
    }

    fn file(len: usize) -> FileData {
        FileData::new(vec![b'x'; len]).unwrap()
    }

    /// A root of `count` one-byte files named `file0000`, `file0001`, ... Each is an 11-byte ISO
    /// identifier (`FILE0000.;1`, a 44-byte record) and a 16-byte Joliet one (a 50-byte record).
    fn root_of_files(count: usize) -> Tree {
        let mut tree = Tree::new();
        for i in 0..count {
            tree.add_file(&format!("file{i:04}"), file(1)).unwrap();
        }
        tree
    }

    #[test]
    fn each_encoding_measures_its_own_directories() {
        // ISO: 68 + 45 * 44 = 2048, one sector. Joliet: 68 + 45 * 50 = 2318, two sectors.
        let tree = root_of_files(45);
        let iso = SortedTree::new(&tree, ISO);
        let joliet = SortedTree::new(&tree, JOLIET);
        let layout = Layout::new(&iso, &joliet).unwrap();

        assert_eq!(layout.iso().extent(NodeId::ROOT), extent(23, 2048));
        assert_eq!(layout.joliet().extent(NodeId::ROOT), extent(24, 4096));
        // Files start after the Joliet root's two sectors.
        assert_eq!(
            layout.iso().extent(layout.file_order()[0]).start,
            AbsoluteSector(26)
        );
        assert_eq!(layout.total_sectors(), 26 + 45);
    }

    #[test]
    fn directory_spilling_into_a_second_sector_moves_everything_after_it() {
        // ISO: 68 + 46 * 44 = 2092, so the 46th record starts a second sector.
        let tree = root_of_files(46);
        let iso = SortedTree::new(&tree, ISO);
        let joliet = SortedTree::new(&tree, JOLIET);
        let layout = Layout::new(&iso, &joliet).unwrap();

        assert_eq!(layout.iso().extent(NodeId::ROOT), extent(23, 4096));
        assert_eq!(layout.joliet().extent(NodeId::ROOT), extent(25, 4096));
        let starts: Vec<u32> = layout
            .file_order()
            .iter()
            .map(|&id| layout.iso().extent(id).start.0)
            .collect();
        assert_eq!(starts, (27..27 + 46).collect::<Vec<_>>());
        assert_eq!(layout.total_sectors(), 27 + 46);
    }

    #[test]
    fn empty_files_take_no_sectors() {
        let mut tree = Tree::new();
        let a = tree.add_file("a", file(10)).unwrap();
        let b = tree.add_file("b", file(0)).unwrap();
        let c = tree.add_file("c", file(10)).unwrap();
        let iso = SortedTree::new(&tree, ISO);
        let joliet = SortedTree::new(&tree, JOLIET);
        let layout = Layout::new(&iso, &joliet).unwrap();

        assert_eq!(layout.iso().extent(a), extent(25, 10));
        assert_eq!(layout.iso().extent(b), DataExtent::EMPTY);
        assert_eq!(layout.joliet().extent(b), DataExtent::EMPTY);
        // `c` takes the sector right after `a`; `b` left no gap.
        assert_eq!(layout.iso().extent(c), extent(26, 10));
        // Emit has nothing to write for `b`.
        assert_eq!(layout.file_order(), [a, c]);
        assert_eq!(layout.total_sectors(), 27);
    }

    #[test]
    fn files_take_whole_sectors_but_keep_exact_lengths() {
        let mut tree = Tree::new();
        let a = tree.add_file("a", file(2048)).unwrap();
        let b = tree.add_file("b", file(2049)).unwrap();
        let c = tree.add_file("c", file(1)).unwrap();
        let iso = SortedTree::new(&tree, ISO);
        let joliet = SortedTree::new(&tree, JOLIET);
        let layout = Layout::new(&iso, &joliet).unwrap();

        assert_eq!(layout.iso().extent(a), extent(25, 2048));
        assert_eq!(layout.iso().extent(b), extent(26, 2049));
        // `b` needed two sectors, 26 and 27.
        assert_eq!(layout.iso().extent(c), extent(28, 1));
        assert_eq!(layout.total_sectors(), 29);
    }

    #[test]
    fn nested_tree_layout() {
        let mut tree = Tree::new();
        // Inserted depth-first, and the deeper file first, to show neither matters.
        let file_txt = tree.add_file("alpha/x/file.txt", file(10)).unwrap();
        let z_txt = tree.add_file("Zeta/z.txt", file(10)).unwrap();
        let y = tree.add_dir("Zeta/y").unwrap();
        let alpha = tree.add_dir("alpha").unwrap();
        let x = tree.add_dir("alpha/x").unwrap();
        let zeta = tree.add_dir("Zeta").unwrap();
        let iso = SortedTree::new(&tree, ISO);
        let joliet = SortedTree::new(&tree, JOLIET);
        let layout = Layout::new(&iso, &joliet).unwrap();

        // Both path tables fit one sector (ISO 56 bytes, Joliet 64).
        assert_eq!(layout.iso().l_path_table(), AbsoluteSector(19));
        assert_eq!(layout.joliet().m_path_table(), AbsoluteSector(22));

        // ISO breadth-first: root, ALPHA, ZETA, X, Y. Every directory here is one sector.
        let iso_dirs = [NodeId::ROOT, alpha, zeta, x, y];
        for (id, start) in iso_dirs.into_iter().zip(23..) {
            assert_eq!(layout.iso().extent(id), extent(start, 2048));
        }
        // Joliet sorts by UCS-2 code units, so `Zeta` comes before `alpha`: root, Zeta, alpha,
        // y, x. Each directory has its own copy, at a different sector than the ISO one.
        let joliet_dirs = [NodeId::ROOT, zeta, alpha, y, x];
        for (id, start) in joliet_dirs.into_iter().zip(28..) {
            assert_eq!(layout.joliet().extent(id), extent(start, 2048));
        }

        // The path table's extents follow each encoding's own order.
        let sectors = |range: std::ops::Range<u32>| range.map(AbsoluteSector).collect::<Vec<_>>();
        assert_eq!(layout.iso().path_table_extents(), sectors(23..28));
        assert_eq!(layout.joliet().path_table_extents(), sectors(28..33));

        // Files in ISO breadth-first order: ZETA's z.txt before X's file.txt, though inserted
        // after it. One extent each, shared by both encodings.
        assert_eq!(layout.file_order(), [z_txt, file_txt]);
        for (id, expected) in [(z_txt, extent(33, 10)), (file_txt, extent(34, 10))] {
            assert_eq!(layout.iso().extent(id), expected);
            assert_eq!(layout.joliet().extent(id), expected);
        }
        assert_eq!(layout.total_sectors(), 35);
    }

    /// Every name and its extent, both encodings, in on-disc order. Without [`NodeId`]s, so trees
    /// built in different orders can be compared.
    fn placements(layout: &Layout<'_>) -> Vec<(Vec<u8>, DataExtent)> {
        let mut out = Vec::new();
        for encoding in [layout.iso(), layout.joliet()] {
            out.push((vec![0], encoding.extent(NodeId::ROOT)));
            for visit in encoding.path_table().directories() {
                for entry in visit.directory.entries() {
                    out.push((entry.name().to_bytes(), encoding.extent(entry.id())));
                }
            }
        }
        out
    }

    #[test]
    fn insertion_order_does_not_change_the_layout() {
        let files: [(&str, usize); 6] = [
            ("b/two.txt", 300),
            ("a/one.txt", 100),
            ("c", 2049),
            ("a/z/deep", 1),
            ("empty", 0),
            ("B.TXT", 5),
        ];
        let build = |order: &mut dyn Iterator<Item = &(&str, usize)>| {
            let mut tree = Tree::new();
            for &(path, len) in order {
                tree.add_file(path, file(len)).unwrap();
            }
            tree
        };
        let forward = build(&mut files.iter());
        let backward = build(&mut files.iter().rev());

        let (forward_iso, forward_joliet) = (
            SortedTree::new(&forward, ISO),
            SortedTree::new(&forward, JOLIET),
        );
        let (backward_iso, backward_joliet) = (
            SortedTree::new(&backward, ISO),
            SortedTree::new(&backward, JOLIET),
        );
        let forward = Layout::new(&forward_iso, &forward_joliet).unwrap();
        let backward = Layout::new(&backward_iso, &backward_joliet).unwrap();

        assert_eq!(placements(&forward), placements(&backward));
        assert_eq!(forward.total_sectors(), backward.total_sectors());
    }

    #[test]
    fn fixed_sectors_follow_the_system_area() {
        assert_eq!(PRIMARY_DESCRIPTOR_SECTOR, AbsoluteSector(16));
        assert_eq!(JOLIET_DESCRIPTOR_SECTOR, AbsoluteSector(17));
        assert_eq!(TERMINATOR_SECTOR, AbsoluteSector(18));
        assert_eq!(FIRST_FREE_SECTOR, AbsoluteSector(19));
    }

    #[test]
    fn allocator_starts_after_the_descriptors() {
        let allocator = SectorAllocator::new();
        assert_eq!(allocator.total(), 19);
    }

    #[test]
    fn allocations_are_consecutive() {
        let mut allocator = SectorAllocator::new();
        assert_eq!(
            allocator.allocate(NonZeroU32::new(1).unwrap()).unwrap(),
            AbsoluteSector(19)
        );
        assert_eq!(
            allocator.allocate(NonZeroU32::new(3).unwrap()).unwrap(),
            AbsoluteSector(20)
        );
        assert_eq!(
            allocator.allocate(NonZeroU32::new(1).unwrap()).unwrap(),
            AbsoluteSector(23)
        );
        assert_eq!(allocator.total(), 24);
    }

    #[test]
    fn allocation_can_end_exactly_at_the_last_addressable_sector() {
        let mut allocator = SectorAllocator {
            next: AbsoluteSector(u32::MAX - 2),
        };
        assert_eq!(
            allocator.allocate(NonZeroU32::new(2).unwrap()).unwrap(),
            AbsoluteSector(u32::MAX - 2)
        );
        assert_eq!(allocator.total(), u32::MAX);
    }

    #[test]
    fn allocation_past_u32_is_image_too_large() {
        let mut allocator = SectorAllocator {
            next: AbsoluteSector(u32::MAX - 2),
        };
        assert!(matches!(
            allocator.allocate(NonZeroU32::new(3).unwrap()),
            Err(IsoBuilderErr::ImageTooLarge)
        ));
        // A failed allocation doesn't move the allocator.
        assert_eq!(allocator.total(), u32::MAX - 2);
    }

    #[test]
    fn data_extent_sectors_round_up() {
        assert_eq!(DataExtent::EMPTY.sectors(), 0);
        assert_eq!(extent(25, 1).sectors(), 1);
        assert_eq!(extent(25, 2048).sectors(), 1);
        assert_eq!(extent(25, 2049).sectors(), 2);
        assert_eq!(extent(25, u32::MAX).sectors(), 2_097_152);
    }

    #[test]
    fn extents_are_found_by_node() {
        let mut tree = Tree::new();
        let dir = tree.add_dir("dir").unwrap();
        let file = tree
            .add_file("dir/file", FileData::new(vec![1]).unwrap())
            .unwrap();

        let mut extents = ExtentsByNode::new(tree.len());
        extents.insert(NodeId::ROOT, extent(23, 2048));
        extents.insert(dir, extent(24, 2048));
        extents.insert(file, extent(25, 1));

        assert_eq!(extents.get(NodeId::ROOT), extent(23, 2048));
        assert_eq!(extents.get(dir), extent(24, 2048));
        assert_eq!(extents.get(file), extent(25, 1));
    }

    #[test]
    #[should_panic(expected = "was never placed")]
    fn unplaced_node_panics() {
        ExtentsByNode::new(1).get(NodeId::ROOT);
    }

    #[test]
    #[should_panic(expected = "was placed twice")]
    fn placing_a_node_twice_panics() {
        let mut extents = ExtentsByNode::new(1);
        extents.insert(NodeId::ROOT, extent(23, 2048));
        extents.insert(NodeId::ROOT, extent(24, 2048));
    }
}
