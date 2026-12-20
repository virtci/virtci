use crate::client::iso::{
    filesystem::{DIRECTORY_RECORD_MIN_LEN, FileSystemRecord, FileSystemRecordWriteError},
    sector::{BYTES_PER_SECTOR, IsoSector},
};

/// The records of one directory, packed into zeroed sectors.
pub(super) struct DirectoryPacker {
    sectors: Vec<IsoSector>,
    /// Where the last pushed record ended, which is where the next one tries to start.
    end: RecordPosition,
}

impl DirectoryPacker {
    /// How many sectors records of these lengths fill, in this order. Panics on a length outside
    /// what a directory record can be (see [`RecordPosition::place`]).
    pub(super) fn sectors_needed(record_lens: impl IntoIterator<Item = usize>) -> usize {
        let end = record_lens
            .into_iter()
            .fold(RecordPosition::START, |end, len| end.place(len).after(len));
        end.sector + 1
    }

    /// An empty directory. Just one zeroed sector.
    pub(super) fn new() -> Self {
        Self {
            sectors: vec![IsoSector::zeroed()],
            end: RecordPosition::START,
        }
    }

    /// Copies `record` after the previous one, moving to a new sector if it doesn't fit.
    pub(super) fn push(
        &mut self,
        record: &FileSystemRecord,
    ) -> Result<(), FileSystemRecordWriteError> {
        let bytes = record.to_bytes()?;
        let start = self.end.place(bytes.len());
        if start.sector == self.sectors.len() {
            self.sectors.push(IsoSector::zeroed());
        }
        let sector = &mut self.sectors[start.sector];
        sector.bytes[start.offset..start.offset + bytes.len()].copy_from_slice(&bytes);
        self.end = start.after(bytes.len());
        Ok(())
    }

    /// The filled sectors, to be written at the directory's extent.
    pub(super) fn into_sectors(self) -> Vec<IsoSector> {
        self.sectors
    }
}

/// A byte position within a directory's extent, counted from its first sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecordPosition {
    sector: usize,
    offset: usize,
}

impl RecordPosition {
    const START: Self = Self {
        sector: 0,
        offset: 0,
    };

    /// Where a record of `len` bytes starts, when the previous record ended at `self`.
    ///
    /// Panics if `len` is outside `34..=255`, which is shorter than a record with a 1-byte
    /// identifier, or too long for the record's 1-byte length. [`FileSystemRecord`] never encodes
    /// to either.
    fn place(self, len: usize) -> Self {
        assert!(
            (DIRECTORY_RECORD_MIN_LEN..=usize::from(u8::MAX)).contains(&len),
            "a directory record is 34 to 255 bytes, got {len}"
        );
        if self.offset + len <= BYTES_PER_SECTOR {
            self
        } else {
            Self {
                sector: self.sector + 1,
                offset: 0,
            }
        }
    }

    /// Where a record of `len` bytes starting at `self` ends.
    fn after(self, len: usize) -> Self {
        Self {
            sector: self.sector,
            offset: self.offset + len,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::iso::filesystem::{AbsoluteSector, FileSystemDateTime};

    /// `.` and `..` together.
    const DOTS: usize = 2 * DIRECTORY_RECORD_MIN_LEN;

    fn at(sector: usize, offset: usize) -> RecordPosition {
        RecordPosition { sector, offset }
    }

    /// A file record whose encoding is `len` bytes, with an identifier made of `fill`.
    ///
    /// 33 fixed bytes plus the identifier, plus a pad byte when the identifier length is even, so
    /// every record without a system use area is an even length: an odd identifier of `len - 33`.
    fn record(len: usize, fill: u8) -> FileSystemRecord {
        assert!(
            len.is_multiple_of(2),
            "records without system use are even lengths"
        );
        let record = FileSystemRecord::new_file(
            vec![fill; len - 33],
            AbsoluteSector(100),
            0,
            FileSystemDateTime::from_bytes([126, 1, 1, 0, 0, 0, 0]),
        )
        .unwrap();
        assert_eq!(record.to_bytes().unwrap().len(), len);
        record
    }

    fn packed(records: &[FileSystemRecord]) -> Vec<IsoSector> {
        let mut packer = DirectoryPacker::new();
        for record in records {
            packer.push(record).unwrap();
        }
        packer.into_sectors()
    }

    #[test]
    fn record_that_fits_starts_where_the_last_ended() {
        assert_eq!(at(0, 100).place(44), at(0, 100));
    }

    #[test]
    fn record_that_exactly_fills_the_sector_stays() {
        assert_eq!(
            at(0, BYTES_PER_SECTOR - 44).place(44),
            at(0, BYTES_PER_SECTOR - 44)
        );
    }

    #[test]
    fn record_one_byte_too_long_moves_to_the_next_sector() {
        assert_eq!(at(0, BYTES_PER_SECTOR - 43).place(44), at(1, 0));
    }

    #[test]
    fn full_sector_moves_the_next_record() {
        assert_eq!(at(2, BYTES_PER_SECTOR).place(34), at(3, 0));
    }

    #[test]
    #[should_panic(expected = "a directory record is 34 to 255 bytes, got 33")]
    fn record_shorter_than_34_panics() {
        RecordPosition::START.place(33);
    }

    #[test]
    #[should_panic(expected = "a directory record is 34 to 255 bytes, got 256")]
    fn record_longer_than_255_panics() {
        RecordPosition::START.place(256);
    }

    #[test]
    fn no_records_is_one_sector() {
        assert_eq!(DirectoryPacker::sectors_needed([]), 1);
        assert_eq!(DirectoryPacker::new().into_sectors().len(), 1);
    }

    #[test]
    fn seed_root_is_one_sector() {
        // `.`, `..`, then three `NAME_EXT.;1` records of 44 bytes.
        assert_eq!(DirectoryPacker::sectors_needed([34, 34, 44, 44, 44]), 1);
    }

    #[test]
    fn forty_five_children_exactly_fill_one_sector() {
        // 68 + 45 * 44 = 2048.
        let lens = [34, 34].into_iter().chain([44; 45]);
        assert_eq!(DirectoryPacker::sectors_needed(lens), 1);
    }

    #[test]
    fn forty_sixth_child_needs_a_second_sector() {
        let lens = [34, 34].into_iter().chain([44; 46]);
        assert_eq!(DirectoryPacker::sectors_needed(lens), 2);
    }

    #[test]
    fn largest_records_fill_eight_per_sector() {
        // 8 * 255 = 2040, so the ninth starts the next sector.
        assert_eq!(DirectoryPacker::sectors_needed([255; 8]), 1);
        assert_eq!(DirectoryPacker::sectors_needed([255; 9]), 2);
        assert_eq!(DirectoryPacker::sectors_needed([255; 17]), 3);
    }

    #[test]
    fn records_are_written_back_to_back() {
        let first = record(34, b'A');
        let second = record(44, b'B');
        let sectors = packed(&[first.clone(), second.clone()]);

        assert_eq!(sectors.len(), 1);
        assert_eq!(sectors[0].bytes[..34], first.to_bytes().unwrap());
        assert_eq!(sectors[0].bytes[34..78], second.to_bytes().unwrap());
        assert!(sectors[0].bytes[78..].iter().all(|&b| b == 0));
    }

    #[test]
    fn record_that_does_not_fit_leaves_zero_padding() {
        // After 68 bytes of dots, 43 records of 46 bytes reach 2046, leaving 2 bytes.
        let dots = [record(34, b'.'), record(34, b'.')];
        let fillers = (0..43).map(|_| record(46, b'F'));
        let last = record(46, b'L');
        let records: Vec<_> = dots
            .into_iter()
            .chain(fillers)
            .chain([last.clone()])
            .collect();
        let sectors = packed(&records);

        assert_eq!(sectors.len(), 2);
        assert_eq!(
            sectors[0].bytes[DOTS + 42 * 46..DOTS + 43 * 46],
            record(46, b'F').to_bytes().unwrap()
        );
        assert_eq!(sectors[0].bytes[2046..], [0, 0]);
        assert_eq!(sectors[1].bytes[..46], last.to_bytes().unwrap());
        assert!(sectors[1].bytes[46..].iter().all(|&b| b == 0));
    }

    #[test]
    fn push_agrees_with_sectors_needed() {
        let cases: [&[usize]; 5] = [
            &[34, 34],
            &[34, 34, 44, 44, 44],
            &[34, 34, 52, 62, 52],
            &[254; 9],
            &[46; 50],
        ];
        for lens in cases {
            let records: Vec<_> = lens.iter().map(|&len| record(len, b'X')).collect();
            assert_eq!(
                packed(&records).len(),
                DirectoryPacker::sectors_needed(lens.iter().copied()),
                "lengths {lens:?}"
            );
        }
    }
}
