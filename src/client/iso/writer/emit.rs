use std::io::{self, Write};

use crate::client::iso::{
    filesystem::{AbsoluteSector, FileSystemRecord, FileSystemRecordIdentifier, image::DataExtent},
    sector::{BYTES_PER_SECTOR, IsoSector},
};

use super::{
    IsoBuilderErr, IsoWriteError,
    descriptor::{
        VIRTCI_APPLICATION_ID, VolumeDescriptorFields, joliet_volume_descriptor,
        primary_volume_descriptor, set_terminator,
    },
    layout::{
        EncodingLayout, JOLIET_DESCRIPTOR_SECTOR, Layout, PRIMARY_DESCRIPTOR_SECTOR,
        TERMINATOR_SECTOR,
    },
    path_table::PathTableEndian,
    timestamp::RecordingDate,
    tree::NodeId,
};

const ZERO_SECTOR: [u8; BYTES_PER_SECTOR] = [0; BYTES_PER_SECTOR];

/// Writes whole sectors to `out` and counts them. Every write ends on a sector boundary, so the
/// position is always a whole sector.
pub(super) struct SectorWriter<W: Write> {
    out: W,
    /// The next sector to be written.
    position: AbsoluteSector,
}

impl<W: Write> SectorWriter<W> {
    pub(super) fn new(out: W) -> Self {
        Self {
            out,
            position: AbsoluteSector(0),
        }
    }

    /// The next sector to be written.
    pub(super) fn position(&self) -> AbsoluteSector {
        self.position
    }

    /// Panics unless the next sector to be written is `sector`. A mismatch means layout and
    /// emit disagree, and the image would point at the wrong data.
    pub(super) fn expect_at(&self, sector: AbsoluteSector) {
        assert_eq!(
            self.position, sector,
            "layout placed this region at {sector:?}, but emit is at {:?}",
            self.position
        );
    }

    /// `count` zeroed sectors, such as the system area.
    pub(super) fn write_zero_sectors(&mut self, count: u32) -> io::Result<()> {
        for _ in 0..count {
            self.out.write_all(&ZERO_SECTOR)?;
            self.advance(1);
        }
        Ok(())
    }

    /// One sector, such as a volume descriptor.
    pub(super) fn write_sector(&mut self, sector: &IsoSector) -> io::Result<()> {
        self.out.write_all(&sector.bytes)?;
        self.advance(1);
        Ok(())
    }

    /// Consecutive sectors, such as a packed directory.
    pub(super) fn write_sectors(&mut self, sectors: &[IsoSector]) -> io::Result<()> {
        sectors
            .iter()
            .try_for_each(|sector| self.write_sector(sector))
    }

    /// `bytes`, then zeros up to the next sector boundary, such as a path table or file data.
    /// Empty `bytes` write nothing.
    pub(super) fn write_padded(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.out.write_all(bytes)?;
        let used = bytes.len() % BYTES_PER_SECTOR;
        if used != 0 {
            self.out.write_all(&ZERO_SECTOR[used..])?;
        }
        let sectors = u32::try_from(bytes.len().div_ceil(BYTES_PER_SECTOR))
            .expect("layout keeps every region within u32 sectors");
        self.advance(sectors);
        Ok(())
    }

    /// Flushes and hands back the sink. Without the flush, a buffered writer's last error
    /// would be lost when it is dropped.
    pub(super) fn finish(mut self) -> io::Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }

    fn advance(&mut self, sectors: u32) {
        self.position.0 = self
            .position
            .0
            .checked_add(sectors)
            .expect("layout keeps the image within u32 sectors");
    }
}

/// The volume identifiers. Validated by [`super::IsoBuilder::new`].
#[derive(Clone, Copy, Debug)]
pub(super) struct VolumeIds<'a> {
    /// d-characters, such as `CIDATA`.
    pub(super) primary: &'a str,
    /// UCS-2 encodable, such as `cidata`.
    pub(super) joliet: &'a str,
}

/// Sectors 0 through 18, which is the system area, the primary and Joliet volume descriptors, and
/// the set terminator.
pub(super) fn write_volume_descriptors<W: Write>(
    out: &mut SectorWriter<W>,
    layout: &Layout<'_>,
    ids: VolumeIds<'_>,
    date: RecordingDate,
) -> Result<(), IsoWriteError> {
    let primary = volume_descriptor(
        layout,
        layout.iso(),
        ids.primary,
        date,
        primary_volume_descriptor,
    )?;
    let joliet = volume_descriptor(
        layout,
        layout.joliet(),
        ids.joliet,
        date,
        joliet_volume_descriptor,
    )?;

    out.expect_at(AbsoluteSector(0));
    out.write_zero_sectors(PRIMARY_DESCRIPTOR_SECTOR.0)?;
    out.expect_at(PRIMARY_DESCRIPTOR_SECTOR);
    out.write_sector(&primary)?;
    out.expect_at(JOLIET_DESCRIPTOR_SECTOR);
    out.write_sector(&joliet)?;

    out.expect_at(TERMINATOR_SECTOR);
    out.write_sector(&set_terminator())?;
    Ok(())
}

/// The L and M path tables of the ISO 9660 tree, then of the Joliet tree, each zero padded to
/// whole sectors.
pub(super) fn write_path_tables<W: Write>(
    out: &mut SectorWriter<W>,
    layout: &Layout<'_>,
) -> io::Result<()> {
    for encoding in [layout.iso(), layout.joliet()] {
        let extents = encoding.path_table_extents();
        for (sector, endian) in [
            (encoding.l_path_table(), PathTableEndian::Little),
            (encoding.m_path_table(), PathTableEndian::Big),
        ] {
            out.expect_at(sector);
            out.write_padded(&encoding.path_table().to_bytes(&extents, endian))?;
        }
    }
    Ok(())
}

/// The root directory's own record, as a volume descriptor holds it. The same record is the root
/// directory's `.` entry.
fn root_record(
    encoding: &EncodingLayout<'_>,
    date: RecordingDate,
) -> Result<FileSystemRecord, IsoBuilderErr> {
    directory_record(
        FileSystemRecordIdentifier::SelfDir,
        encoding.extent(NodeId::ROOT),
        date,
    )
}

/// A directory record pointing at `extent`.
fn directory_record(
    identifier: FileSystemRecordIdentifier,
    extent: DataExtent,
    date: RecordingDate,
) -> Result<FileSystemRecord, IsoBuilderErr> {
    FileSystemRecord::new_directory(
        identifier,
        extent.start,
        extent.len,
        date.to_file_system_date_time(),
    )
    .map_err(IsoBuilderErr::Record)
}

/// One encoding's volume descriptor, its fields taken from `layout`. `write` is
/// [`primary_volume_descriptor`] or [`joliet_volume_descriptor`].
fn volume_descriptor(
    layout: &Layout<'_>,
    encoding: &EncodingLayout<'_>,
    volume_id: &str,
    date: RecordingDate,
    write: fn(&VolumeDescriptorFields<'_>) -> Result<IsoSector, IsoBuilderErr>,
) -> Result<IsoSector, IsoBuilderErr> {
    let root = root_record(encoding, date)?;
    write(&VolumeDescriptorFields {
        system_id: VIRTCI_APPLICATION_ID,
        volume_id,
        volume_space_size: layout.total_sectors(),
        path_table_size: encoding.path_table().byte_len(),
        l_path_table: encoding.l_path_table(),
        m_path_table: encoding.m_path_table(),
        root: &root,
        created: date.to_dec_datetime(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled(byte: u8) -> IsoSector {
        IsoSector {
            bytes: [byte; BYTES_PER_SECTOR],
        }
    }

    #[test]
    fn starts_at_sector_zero() {
        let writer = SectorWriter::new(Vec::new());
        assert_eq!(writer.position(), AbsoluteSector(0));
        assert!(writer.finish().unwrap().is_empty());
    }

    #[test]
    fn zero_sectors_are_zero() {
        let mut writer = SectorWriter::new(Vec::new());
        writer.write_zero_sectors(16).unwrap();
        assert_eq!(writer.position(), AbsoluteSector(16));
        let out = writer.finish().unwrap();
        assert_eq!(out.len(), 16 * BYTES_PER_SECTOR);
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn sectors_are_written_in_order() {
        let mut writer = SectorWriter::new(Vec::new());
        writer.write_sector(&filled(1)).unwrap();
        writer.write_sectors(&[filled(2), filled(3)]).unwrap();
        assert_eq!(writer.position(), AbsoluteSector(3));
        let out = writer.finish().unwrap();
        assert_eq!(out.len(), 3 * BYTES_PER_SECTOR);
        for (fill, sector) in [1, 2, 3].into_iter().zip(out.chunks(BYTES_PER_SECTOR)) {
            assert!(
                sector.iter().all(|&b| b == fill),
                "sector filled with {fill}"
            );
        }
    }

    #[test]
    fn padded_bytes_end_in_zeros_up_to_the_sector_boundary() {
        let mut writer = SectorWriter::new(Vec::new());
        writer.write_padded(&[0xAB; 2049]).unwrap();
        assert_eq!(writer.position(), AbsoluteSector(2));
        let out = writer.finish().unwrap();
        assert_eq!(out.len(), 2 * BYTES_PER_SECTOR);
        assert!(out[..2049].iter().all(|&b| b == 0xAB));
        assert!(out[2049..].iter().all(|&b| b == 0));
    }

    #[test]
    fn whole_sectors_of_bytes_get_no_padding() {
        let mut writer = SectorWriter::new(Vec::new());
        writer.write_padded(&[0xAB; 2 * BYTES_PER_SECTOR]).unwrap();
        assert_eq!(writer.position(), AbsoluteSector(2));
        let out = writer.finish().unwrap();
        assert_eq!(out.len(), 2 * BYTES_PER_SECTOR);
        assert!(out.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn empty_bytes_write_nothing() {
        let mut writer = SectorWriter::new(Vec::new());
        writer.write_padded(&[]).unwrap();
        assert_eq!(writer.position(), AbsoluteSector(0));
        assert!(writer.finish().unwrap().is_empty());
    }

    #[test]
    fn regions_follow_each_other() {
        let mut writer = SectorWriter::new(Vec::new());
        writer.write_zero_sectors(16).unwrap();
        writer.expect_at(AbsoluteSector(16));
        writer.write_sector(&filled(1)).unwrap();
        writer.expect_at(AbsoluteSector(17));
        writer.write_padded(b"short").unwrap();
        writer.expect_at(AbsoluteSector(18));
        assert_eq!(writer.finish().unwrap().len(), 18 * BYTES_PER_SECTOR);
    }

    #[test]
    #[should_panic(
        expected = "layout placed this region at AbsoluteSector(25), but emit is at \
                               AbsoluteSector(24)"
    )]
    fn expect_at_panics_on_drift() {
        let mut writer = SectorWriter::new(Vec::new());
        writer.write_zero_sectors(24).unwrap();
        writer.expect_at(AbsoluteSector(25));
    }

    #[derive(Debug)]
    struct BrokenSink;

    impl Write for BrokenSink {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    #[test]
    fn write_errors_are_returned_and_do_not_move_the_position() {
        let mut writer = SectorWriter::new(BrokenSink);
        assert_eq!(
            writer.write_zero_sectors(1).unwrap_err().to_string(),
            "disk full"
        );
        assert!(writer.write_sector(&filled(1)).is_err());
        assert!(writer.write_sectors(&[filled(1)]).is_err());
        assert!(writer.write_padded(b"data").is_err());
        assert_eq!(writer.position(), AbsoluteSector(0));
    }

    #[test]
    fn finish_returns_flush_errors() {
        let writer = SectorWriter::new(BrokenSink);
        assert_eq!(writer.finish().unwrap_err().to_string(), "flush failed");
    }

    #[derive(Default)]
    struct FlushSpy {
        flushed: bool,
    }

    impl Write for FlushSpy {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }

    #[test]
    fn finish_flushes() {
        let mut spy = FlushSpy::default();
        let mut writer = SectorWriter::new(&mut spy);
        writer.write_padded(b"data").unwrap();
        writer.finish().unwrap();
        assert!(spy.flushed);
    }

    use std::io::Cursor;

    use crate::client::iso::{
        encoding::{Iso9660NameEncoding, NameEncodeError},
        filesystem::VolumeDescriptorSet,
        writer::{
            descriptor::{
                CREATION_DATE, L_PATH_TABLE, M_PATH_TABLE, PATH_TABLE_SIZE, ROOT_RECORD,
                VOLUME_SPACE_SIZE,
            },
            sort::SortedTree,
            timestamp::TimezoneOffset,
            tree::{FileData, Tree},
        },
    };

    const SEED_IDS: VolumeIds<'static> = VolumeIds {
        primary: "CIDATA",
        joliet: "cidata",
    };

    /// Intentionally not [`RecordingDate::DEFAULT`], so a field left at its default would show.
    fn date() -> RecordingDate {
        let tz = TimezoneOffset::try_from(-16).unwrap();
        RecordingDate::new(2026, 7, 22, 12, 53, 41, tz).unwrap()
    }

    fn seed_tree() -> Tree {
        let mut tree = Tree::new();
        for (name, len) in [
            ("user-data", 300),
            ("meta-data", 100),
            ("network-config", 200),
        ] {
            tree.add_file(name, FileData::new(vec![b'x'; len]).unwrap())
                .unwrap();
        }
        tree
    }

    struct Front {
        bytes: Vec<u8>,
        position: AbsoluteSector,
        iso_root: AbsoluteSector,
        joliet_root: AbsoluteSector,
    }

    fn write_front(tree: &Tree) -> Front {
        let iso = SortedTree::new(tree, Iso9660NameEncoding::Iso9660);
        let joliet = SortedTree::new(tree, Iso9660NameEncoding::Joliet);
        let layout = Layout::new(&iso, &joliet).unwrap();
        let mut out = SectorWriter::new(Vec::new());
        write_volume_descriptors(&mut out, &layout, SEED_IDS, date()).unwrap();
        write_path_tables(&mut out, &layout).unwrap();
        Front {
            position: out.position(),
            bytes: out.finish().unwrap(),
            iso_root: layout.iso().extent(NodeId::ROOT).start,
            joliet_root: layout.joliet().extent(NodeId::ROOT).start,
        }
    }

    fn sector(bytes: &[u8], lba: u32) -> &[u8] {
        let start = lba as usize * BYTES_PER_SECTOR;
        &bytes[start..start + BYTES_PER_SECTOR]
    }

    fn u32_le(bytes: &[u8]) -> u32 {
        u32::from_le_bytes(bytes[..4].try_into().unwrap())
    }

    fn u32_be(bytes: &[u8]) -> u32 {
        u32::from_be_bytes(bytes[..4].try_into().unwrap())
    }

    fn u32_both(bytes: &[u8]) -> u32 {
        let le = u32_le(bytes);
        assert_eq!(le, u32_be(&bytes[4..]), "both-endian halves differ");
        le
    }

    #[test]
    fn seed_front_ends_where_the_directories_start() {
        let front = write_front(&seed_tree());
        assert_eq!(front.position, AbsoluteSector(23));
        assert_eq!(front.position, front.iso_root);
        assert_eq!(front.bytes.len(), 23 * BYTES_PER_SECTOR);
        assert!(front.bytes[..16 * BYTES_PER_SECTOR].iter().all(|&b| b == 0));
        assert_eq!(sector(&front.bytes, 18), set_terminator().bytes);
    }

    #[test]
    fn our_reader_finds_both_descriptors() {
        let front = write_front(&seed_tree());
        let set = VolumeDescriptorSet::from_stream(&mut Cursor::new(&front.bytes)).unwrap();
        assert_eq!(set.primary_sector, Some(AbsoluteSector(16)));
        assert_eq!(set.joliet_sector, Some(AbsoluteSector(17)));
        assert_eq!(set.el_torito_boot_record_sector, None);
    }

    #[test]
    fn descriptors_carry_the_layout() {
        let front = write_front(&seed_tree());
        for (lba, l, m, root) in [(16, 19, 20, 23), (17, 21, 22, 24)] {
            let d = sector(&front.bytes, lba);
            assert_eq!(u32_both(&d[VOLUME_SPACE_SIZE]), 28, "sector {lba}");
            assert_eq!(u32_both(&d[PATH_TABLE_SIZE]), 10, "sector {lba}");
            assert_eq!(u32_le(&d[L_PATH_TABLE]), l, "sector {lba}");
            assert_eq!(u32_be(&d[M_PATH_TABLE]), m, "sector {lba}");

            let root_record = FileSystemRecord::parse(&d[ROOT_RECORD]).unwrap();
            assert!(root_record.is_directory());
            assert!(matches!(
                root_record.file_identifier,
                FileSystemRecordIdentifier::SelfDir
            ));
            assert_eq!(root_record.location_of_extent, AbsoluteSector(root));
            assert_eq!(root_record.data_length, 2048);
            assert_eq!(
                root_record.recording_date_time.to_bytes(),
                date().to_file_system_date_time().to_bytes()
            );
            assert_eq!(d[CREATION_DATE], date().to_dec_datetime().to_bytes());
        }
    }

    #[test]
    fn descriptors_carry_the_volume_ids() {
        let front = write_front(&seed_tree());
        let volume_id = 40..72;
        let pvd = &sector(&front.bytes, 16)[volume_id.clone()];
        assert_eq!(&pvd[..6], b"CIDATA");
        assert!(pvd[6..].iter().all(|&b| b == b' '));

        let svd = &sector(&front.bytes, 17)[volume_id];
        let ucs2: Vec<u8> = "cidata".encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(&svd[..12], ucs2);
    }

    #[test]
    fn seed_path_tables() {
        let front = write_front(&seed_tree());
        for (lba, expected) in [
            (19, [1, 0, 23, 0, 0, 0, 1, 0, 0, 0]),
            (20, [1, 0, 0, 0, 0, 23, 0, 1, 0, 0]),
            (21, [1, 0, 24, 0, 0, 0, 1, 0, 0, 0]),
            (22, [1, 0, 0, 0, 0, 24, 0, 1, 0, 0]),
        ] {
            let table = sector(&front.bytes, lba);
            assert_eq!(table[..10], expected, "sector {lba}");
            assert!(table[10..].iter().all(|&b| b == 0), "sector {lba}");
        }
    }

    #[test]
    fn path_tables_spanning_sectors_are_padded_to_whole_sectors() {
        let mut tree = Tree::new();
        for i in 0..300 {
            tree.add_dir(&format!("d{i:03}")).unwrap();
        }
        let front = write_front(&tree);
        assert_eq!(front.position, AbsoluteSector(19 + 2 + 2 + 3 + 3));
        assert_eq!(front.position, front.iso_root);

        let le = |root: AbsoluteSector| root.0.to_le_bytes();
        let be = |root: AbsoluteSector| root.0.to_be_bytes();
        for (lba, root) in [
            (19, le(front.iso_root)),
            (21, be(front.iso_root)),
            (23, le(front.joliet_root)),
            (26, be(front.joliet_root)),
        ] {
            assert_eq!(sector(&front.bytes, lba)[2..6], root, "sector {lba}");
        }
        assert!(
            sector(&front.bytes, 22)[3610 - 2048..]
                .iter()
                .all(|&b| b == 0)
        );
    }

    #[test]
    fn a_bad_volume_id_fails_before_anything_is_written() {
        let tree = seed_tree();
        let iso = SortedTree::new(&tree, Iso9660NameEncoding::Iso9660);
        let joliet = SortedTree::new(&tree, Iso9660NameEncoding::Joliet);
        let layout = Layout::new(&iso, &joliet).unwrap();
        let mut sink = Vec::new();
        let mut out = SectorWriter::new(&mut sink);
        let ids = VolumeIds {
            primary: "cidata",
            ..SEED_IDS
        };
        let err = write_volume_descriptors(&mut out, &layout, ids, date()).unwrap_err();
        assert!(matches!(
            err,
            IsoWriteError::Build(IsoBuilderErr::InvalidIdentifier {
                reason: NameEncodeError::NotDCharacters,
                ..
            })
        ));
        assert_eq!(out.position(), AbsoluteSector(0));
        assert!(out.finish().unwrap().is_empty());
    }

    #[test]
    fn sink_errors_are_io_errors() {
        let tree = seed_tree();
        let iso = SortedTree::new(&tree, Iso9660NameEncoding::Iso9660);
        let joliet = SortedTree::new(&tree, Iso9660NameEncoding::Joliet);
        let layout = Layout::new(&iso, &joliet).unwrap();
        let mut out = SectorWriter::new(BrokenSink);
        assert!(matches!(
            write_volume_descriptors(&mut out, &layout, SEED_IDS, date()),
            Err(IsoWriteError::Io(_))
        ));
    }
}
