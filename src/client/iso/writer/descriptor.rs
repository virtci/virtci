// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

//! Volume descriptor serialization stuff.
//! The primary volume descriptor (PVD), the Joliet supplementary volume descriptor (SVD), and the
//! set terminator.

use std::ops::Range;

use crate::client::iso::{
    encoding::{
        Iso9660NameEncoding, NameEncodeError, is_a_characters, is_d_characters, write_u16_le_be,
        write_u32_le_be,
    },
    filesystem::{
        AbsoluteSector, DIRECTORY_RECORD_MIN_LEN, FileSystemRecord,
        image::{VOLUME_ID_BYTE_SIZE, VOLUME_ID_OFFSET_END, VOLUME_ID_OFFSET_START},
    },
    sector::{BYTES_PER_SECTOR, Iso9660SectorType, IsoSector, IsoStandardIdentifier},
    writer::IsoBuilderErr,
};

/// Written into the application identifier field of every volume descriptor.
pub const VIRTCI_APPLICATION_ID: &str = "VIRTCI";

// Byte ranges within a PVD / SVD sector.
const SYSTEM_ID: Range<usize> = 8..40;
const VOLUME_ID: Range<usize> = VOLUME_ID_OFFSET_START..VOLUME_ID_OFFSET_END;
const VOLUME_SPACE_SIZE: Range<usize> = 80..88;
/// Unused in the PVD. Escape sequences in an SVD.
const ESCAPE_SEQUENCES: Range<usize> = 88..120;
const VOLUME_SET_SIZE: Range<usize> = 120..124;
const VOLUME_SEQUENCE_NUMBER: Range<usize> = 124..128;
const LOGICAL_BLOCK_SIZE: Range<usize> = 128..132;
const PATH_TABLE_SIZE: Range<usize> = 132..140;
const L_PATH_TABLE: Range<usize> = 140..144;
const M_PATH_TABLE: Range<usize> = 148..152;
const ROOT_RECORD: Range<usize> = 156..190;
const VOLUME_SET_ID: Range<usize> = 190..318;
const PUBLISHER_ID: Range<usize> = 318..446;
const DATA_PREPARER_ID: Range<usize> = 446..574;
const APPLICATION_ID: Range<usize> = 574..702;
const COPYRIGHT_FILE_ID: Range<usize> = 702..739;
const ABSTRACT_FILE_ID: Range<usize> = 739..776;
const BIBLIOGRAPHIC_FILE_ID: Range<usize> = 776..813;
const CREATION_DATE: Range<usize> = 813..830;
const MODIFICATION_DATE: Range<usize> = 830..847;
const EXPIRATION_DATE: Range<usize> = 847..864;
const EFFECTIVE_DATE: Range<usize> = 864..881;
const FILE_STRUCTURE_VERSION: usize = 881;

const JOLIET_ESCAPE_SEQUENCE: &[u8; 3] = b"%/E";

/// The values of a PVD / SVD that come from the image layout.
pub struct VolumeDescriptorFields<'a> {
    /// a-characters for the PVD. Such as [`VIRTCI_APPLICATION_ID`].
    pub system_id: &'a str,
    /// d-characters for the PVD. At most 32 bytes once encoded (16 characters for Joliet).
    pub volume_id: &'a str,
    /// Total sectors in the image, including the system area.
    pub volume_space_size: u32,
    /// Bytes, unpadded.
    pub path_table_size: u32,
    pub l_path_table: AbsoluteSector,
    pub m_path_table: AbsoluteSector,
    /// Must serialize to exactly 34 bytes (identifier `[0x00]`, no system use).
    /// Required for volume descriptors!
    pub root: &'a FileSystemRecord,
    /// Used for both the creation and the modification date.
    pub created: DecDateTime,
}

/// The primary volume descriptor, with ISO 9660 (ASCII) text fields.
pub fn primary_volume_descriptor(
    fields: &VolumeDescriptorFields<'_>,
) -> Result<IsoSector, IsoBuilderErr> {
    write_volume_descriptor(
        Iso9660SectorType::PrimaryVolumeDescriptor,
        Iso9660NameEncoding::Iso9660,
        fields,
    )
}

/// The Joliet supplementary volume descriptor, with UCS-2 BE text fields.
pub fn joliet_volume_descriptor(
    fields: &VolumeDescriptorFields<'_>,
) -> Result<IsoSector, IsoBuilderErr> {
    write_volume_descriptor(
        Iso9660SectorType::SupplementaryVolumeDescriptor,
        Iso9660NameEncoding::Joliet,
        fields,
    )
}

/// The volume descriptor set terminator.
pub fn set_terminator() -> IsoSector {
    let mut sector = IsoSector::zeroed();
    write_header(
        &mut sector.bytes,
        Iso9660SectorType::VolumeDescriptorSetTerminator,
    );
    sector
}

pub fn validate_volume_id(
    volume_id: &str,
    encoding: Iso9660NameEncoding,
) -> Result<(), IsoBuilderErr> {
    let mut scratch = [0u8; VOLUME_ID_BYTE_SIZE];
    write_text_field(
        &mut scratch,
        volume_id,
        encoding,
        Charset::D,
        "volume identifier",
    )
}

/// Type, `CD001`, version. Common to every volume descriptor.
fn write_header(bytes: &mut [u8; BYTES_PER_SECTOR], sector_type: Iso9660SectorType) {
    bytes[0] = sector_type as u8;
    bytes[1..6].copy_from_slice(IsoStandardIdentifier::CD001.as_str().as_bytes());
    bytes[6] = 1;
}

fn write_volume_descriptor(
    sector_type: Iso9660SectorType,
    encoding: Iso9660NameEncoding,
    fields: &VolumeDescriptorFields<'_>,
) -> Result<IsoSector, IsoBuilderErr> {
    let mut sector = IsoSector::zeroed();
    let b = &mut sector.bytes;

    write_header(b, sector_type);
    // Byte 7 is unused in the PVD and the volume flags in an SVD. Joliet writes 0, already zero.

    write_text_field(
        &mut b[SYSTEM_ID],
        fields.system_id,
        encoding,
        Charset::A,
        "system identifier",
    )?;
    write_text_field(
        &mut b[VOLUME_ID],
        fields.volume_id,
        encoding,
        Charset::D,
        "volume identifier",
    )?;
    write_u32_le_be(&mut b[VOLUME_SPACE_SIZE], fields.volume_space_size);

    if encoding == Iso9660NameEncoding::Joliet {
        b[ESCAPE_SEQUENCES][..JOLIET_ESCAPE_SEQUENCE.len()].copy_from_slice(JOLIET_ESCAPE_SEQUENCE);
    }

    write_u16_le_be(&mut b[VOLUME_SET_SIZE], 1);
    write_u16_le_be(&mut b[VOLUME_SEQUENCE_NUMBER], 1);
    #[allow(clippy::cast_possible_truncation)] // 2048 fits in u16
    write_u16_le_be(&mut b[LOGICAL_BLOCK_SIZE], BYTES_PER_SECTOR as u16);
    write_u32_le_be(&mut b[PATH_TABLE_SIZE], fields.path_table_size);
    b[L_PATH_TABLE].copy_from_slice(&fields.l_path_table.0.to_le_bytes());
    b[M_PATH_TABLE].copy_from_slice(&fields.m_path_table.0.to_be_bytes());

    let root = fields.root.to_bytes().map_err(IsoBuilderErr::Record)?;
    if root.len() != DIRECTORY_RECORD_MIN_LEN {
        return Err(IsoBuilderErr::RootRecordNotMinimal);
    }
    b[ROOT_RECORD].copy_from_slice(&root);

    // Fields nothing reads. Written blank (spaces in the field's encoding), application id aside.
    for (range, text, charset, name) in [
        (VOLUME_SET_ID, "", Charset::D, "volume set identifier"),
        (PUBLISHER_ID, "", Charset::A, "publisher identifier"),
        (DATA_PREPARER_ID, "", Charset::A, "data preparer identifier"),
        (
            APPLICATION_ID,
            VIRTCI_APPLICATION_ID,
            Charset::A,
            "application identifier",
        ),
        (
            COPYRIGHT_FILE_ID,
            "",
            Charset::D,
            "copyright file identifier",
        ),
        (ABSTRACT_FILE_ID, "", Charset::D, "abstract file identifier"),
        (
            BIBLIOGRAPHIC_FILE_ID,
            "",
            Charset::D,
            "bibliographic file identifier",
        ),
    ] {
        write_text_field(&mut b[range], text, encoding, charset, name)?;
    }

    let created = fields.created.to_bytes();
    b[CREATION_DATE].copy_from_slice(&created);
    b[MODIFICATION_DATE].copy_from_slice(&created);
    b[EXPIRATION_DATE].copy_from_slice(&DecDateTime::UNSPECIFIED);
    b[EFFECTIVE_DATE].copy_from_slice(&DecDateTime::UNSPECIFIED);

    b[FILE_STRUCTURE_VERSION] = 1;
    // Application use (883..1395) and reserved (1395..) stay zero.

    Ok(sector)
}

/// strD / strA.
#[derive(Clone, Copy)]
enum Charset {
    /// d-characters: `A-Z 0-9 _`.
    D,
    /// a-characters: d-characters, space, and ``! " % & ' ( ) * + , - . / : ; < = > ?``.
    A,
}

impl Charset {
    fn check(self, s: &str) -> Result<(), NameEncodeError> {
        match self {
            Self::D if !is_d_characters(s) => Err(NameEncodeError::NotDCharacters),
            Self::A if !is_a_characters(s) => Err(NameEncodeError::NotACharacters),
            _ => Ok(()),
        }
    }
}

/// Writes `text` into `field` and pads the rest with spaces in `encoding`. An empty `text` leaves
/// the field blank.
///
/// - ISO 9660: `text` must be in `charset`. Padded with `0x20` (spaces).
/// - Joliet: `text` is UCS-2 BE, padded with `00 20` per unit. A field with an odd length (the
///   37-byte file identifier fields) ends in a single `0x00`.
fn write_text_field(
    field: &mut [u8],
    text: &str,
    encoding: Iso9660NameEncoding,
    charset: Charset,
    name: &'static str,
) -> Result<(), IsoBuilderErr> {
    let invalid = |reason| IsoBuilderErr::InvalidIdentifier {
        field: name,
        reason,
    };

    if encoding == Iso9660NameEncoding::Iso9660 && !text.is_empty() {
        charset.check(text).map_err(invalid)?;
    }
    let encoded = Iso9660NameEncoding::encode_from_utf8(encoding, text).map_err(invalid)?;
    if encoded.len() > field.len() {
        return Err(IsoBuilderErr::IdentifierTooLong { field: name });
    }

    match encoding {
        Iso9660NameEncoding::Iso9660 => field.fill(b' '),
        Iso9660NameEncoding::Joliet => {
            let mut units = field.chunks_exact_mut(2);
            for unit in &mut units {
                unit.copy_from_slice(&[0x00, b' ']);
            }
            units.into_remainder().fill(0x00);
        }
    }
    field[..encoded.len()].copy_from_slice(&encoded);
    Ok(())
}

/// dec-datetime, the 17-byte volume descriptor date.
///
/// Always valid once constructed. Day is checked against 1..=31 only, not against the month, which
/// is a bit weird but is how it works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecDateTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    hundredths: u8,
    timezone_offset: i8,
}

impl DecDateTime {
    /// "Not specified": sixteen ASCII `'0'` digits and a zero timezone byte.
    pub const UNSPECIFIED: [u8; 17] = *b"0000000000000000\0";

    /// - `year`: 1..=9999
    /// - `month`: 1..=12
    /// - `day`: 1..=31
    /// - `hour`: 0..=23
    /// - `minute`, `second`: 0..=59
    /// - `hundredths`: 0..=99
    /// - `timezone_offset`: -48..=52, offset from GMT in 15 minute intervals. Signed: the osdev
    ///   wiki claims 0 to 100, but real images (genisoimage) contain negative values.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        hundredths: u8,
        timezone_offset: i8,
    ) -> Result<Self, DecDateTimeErr> {
        let checks = [
            ((1..=9999).contains(&year), DecDateTimeErr::Year),
            ((1..=12).contains(&month), DecDateTimeErr::Month),
            ((1..=31).contains(&day), DecDateTimeErr::Day),
            (hour <= 23, DecDateTimeErr::Hour),
            (minute <= 59, DecDateTimeErr::Minute),
            (second <= 59, DecDateTimeErr::Second),
            (hundredths <= 99, DecDateTimeErr::Hundredths),
            (
                (-48..=52).contains(&timezone_offset),
                DecDateTimeErr::TimezoneOffset,
            ),
        ];
        if let Some((_, err)) = checks.into_iter().find(|(ok, _)| !ok) {
            return Err(err);
        }
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            hundredths,
            timezone_offset,
        })
    }

    pub fn to_bytes(self) -> [u8; 17] {
        let digits = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.hundredths
        );
        let mut out = [0u8; 17];
        // Ranges checked in `new` guarantee exactly 16 digits.
        out[..16].copy_from_slice(digits.as_bytes());
        out[16] = self.timezone_offset.to_ne_bytes()[0];
        out
    }
}

/// The [`DecDateTime`] field that was out of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecDateTimeErr {
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    Hundredths,
    TimezoneOffset,
}

impl DecDateTimeErr {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Year => "dec-datetime year must be 1..=9999",
            Self::Month => "dec-datetime month must be 1..=12",
            Self::Day => "dec-datetime day must be 1..=31",
            Self::Hour => "dec-datetime hour must be 0..=23",
            Self::Minute => "dec-datetime minute must be 0..=59",
            Self::Second => "dec-datetime second must be 0..=59",
            Self::Hundredths => "dec-datetime hundredths must be 0..=99",
            Self::TimezoneOffset => "dec-datetime timezone offset must be -48..=52",
        }
    }
}

impl std::fmt::Display for DecDateTimeErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for DecDateTimeErr {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::iso::filesystem::{
        FileBitFlags, FileSystemDateTime, FileSystemRecordIdentifier,
    };

    fn root_record(system_use: Vec<u8>) -> FileSystemRecord {
        FileSystemRecord {
            len: 0, // ignored by to_bytes
            extended_attr_record_len: 0,
            location_of_extent: AbsoluteSector(23),
            data_length: 2048,
            recording_date_time: FileSystemDateTime {
                years_since_1900: 126,
                month_of_year: 1,
                day_of_month: 1,
                hour: 0,
                minute: 0,
                second: 0,
                gmt_offset: 0,
            },
            file_flags: FileBitFlags::IsDirectory as u8,
            file_unit_size_interleaved_mode: 0,
            interleave_gap_size: 0,
            volume_sequence_number: 1,
            file_name_length: 0, // ignored by to_bytes
            file_identifier: FileSystemRecordIdentifier::SelfDir,
            system_use,
        }
    }

    fn fields(root: &FileSystemRecord) -> VolumeDescriptorFields<'_> {
        VolumeDescriptorFields {
            system_id: "VIRTCI",
            volume_id: "cidata",
            volume_space_size: 28,
            path_table_size: 10,
            l_path_table: AbsoluteSector(19),
            m_path_table: AbsoluteSector(20),
            root,
            created: DecDateTime::new(2026, 7, 22, 12, 53, 41, 0, -16).unwrap(),
        }
    }

    fn ucs2_spaces(n_units: usize) -> Vec<u8> {
        [0x00, b' '].repeat(n_units)
    }

    #[test]
    fn pvd_layout() {
        let root = root_record(Vec::new());
        let mut f = fields(&root);
        f.volume_id = "CIDATA";
        let s = primary_volume_descriptor(&f).unwrap().bytes;

        assert_eq!(&s[0..8], b"\x01CD001\x01\x00");
        assert_eq!(&s[SYSTEM_ID], format!("{:<32}", "VIRTCI").as_bytes());
        assert_eq!(&s[VOLUME_ID], format!("{:<32}", "CIDATA").as_bytes());
        assert_eq!(&s[VOLUME_SPACE_SIZE], &[28, 0, 0, 0, 0, 0, 0, 28]);
        assert!(s[ESCAPE_SEQUENCES].iter().all(|&x| x == 0));
        assert_eq!(&s[LOGICAL_BLOCK_SIZE], &[0x00, 0x08, 0x08, 0x00]);
        assert_eq!(&s[L_PATH_TABLE], &[19, 0, 0, 0]);
        assert_eq!(&s[M_PATH_TABLE], &[0, 0, 0, 20]);
        assert_eq!(&s[ROOT_RECORD][..3], &[34, 0, 23]);
        assert_eq!(&s[APPLICATION_ID], format!("{:<128}", "VIRTCI").as_bytes());
        // The odd-length fields are entirely spaces in the PVD.
        assert_eq!(&s[COPYRIGHT_FILE_ID], [b' '; 37].as_slice());
        assert_eq!(&s[BIBLIOGRAPHIC_FILE_ID], [b' '; 37].as_slice());
        assert_eq!(&s[CREATION_DATE], b"2026072212534100\xF0");
        assert_eq!(&s[EXPIRATION_DATE], &DecDateTime::UNSPECIFIED);
        assert_eq!(s[FILE_STRUCTURE_VERSION], 1);
        assert!(s[883..].iter().all(|&x| x == 0));
    }

    #[test]
    fn joliet_svd_layout() {
        let root = root_record(Vec::new());
        let s = joliet_volume_descriptor(&fields(&root)).unwrap().bytes;

        assert_eq!(&s[0..8], b"\x02CD001\x01\x00");
        assert_eq!(&s[ESCAPE_SEQUENCES][..3], b"%/E");
        assert!(s[ESCAPE_SEQUENCES][3..].iter().all(|&x| x == 0));

        let mut volume_id = b"\0c\0i\0d\0a\0t\0a".to_vec();
        volume_id.extend(ucs2_spaces(10));
        assert_eq!(&s[VOLUME_ID], volume_id.as_slice());

        let mut app_id = b"\0V\0I\0R\0T\0C\0I".to_vec();
        app_id.extend(ucs2_spaces(58));
        assert_eq!(&s[APPLICATION_ID], app_id.as_slice());

        let mut file_id = ucs2_spaces(18);
        file_id.push(0x00);
        assert_eq!(&s[COPYRIGHT_FILE_ID], file_id.as_slice());
        assert_eq!(&s[ABSTRACT_FILE_ID], file_id.as_slice());
        assert_eq!(&s[BIBLIOGRAPHIC_FILE_ID], file_id.as_slice());

        // Dates stay ASCII in the SVD.
        assert_eq!(&s[CREATION_DATE], b"2026072212534100\xF0");
    }

    #[test]
    fn pvd_and_svd_differ_only_in_encoded_fields() {
        let root = root_record(Vec::new());
        let mut f = fields(&root);
        f.volume_id = "CIDATA";
        let pvd = primary_volume_descriptor(&f).unwrap().bytes;
        let svd = joliet_volume_descriptor(&f).unwrap().bytes;
        for range in [
            VOLUME_SPACE_SIZE,
            VOLUME_SET_SIZE.start..ROOT_RECORD.end,
            CREATION_DATE.start..BYTES_PER_SECTOR,
        ] {
            assert_eq!(pvd[range.clone()], svd[range.clone()], "{range:?}");
        }
    }

    #[test]
    fn pvd_rejects_lowercase_volume_id() {
        let root = root_record(Vec::new());
        let err = primary_volume_descriptor(&fields(&root)).err().unwrap();
        assert_eq!(
            err,
            IsoBuilderErr::InvalidIdentifier {
                field: "volume identifier",
                reason: NameEncodeError::NotDCharacters
            }
        );
    }

    #[test]
    fn volume_id_too_long() {
        assert_eq!(
            validate_volume_id(&"A".repeat(33), Iso9660NameEncoding::Iso9660),
            Err(IsoBuilderErr::IdentifierTooLong {
                field: "volume identifier"
            })
        );
        assert!(validate_volume_id(&"a".repeat(16), Iso9660NameEncoding::Joliet).is_ok());
        assert_eq!(
            validate_volume_id(&"a".repeat(17), Iso9660NameEncoding::Joliet),
            Err(IsoBuilderErr::IdentifierTooLong {
                field: "volume identifier"
            })
        );
    }

    #[test]
    fn root_record_with_system_use_is_rejected() {
        let root = root_record(vec![0; 2]);
        assert_eq!(
            joliet_volume_descriptor(&fields(&root)).err().unwrap(),
            IsoBuilderErr::RootRecordNotMinimal
        );
    }

    #[test]
    fn terminator() {
        let s = set_terminator().bytes;
        assert_eq!(&s[0..7], b"\xFFCD001\x01");
        assert!(s[7..].iter().all(|&x| x == 0));
    }

    #[test]
    fn dec_datetime_bounds() {
        assert_eq!(
            DecDateTime::new(1, 1, 1, 0, 0, 0, 0, -48)
                .unwrap()
                .to_bytes(),
            *b"0001010100000000\xD0"
        );
        assert_eq!(
            DecDateTime::new(9999, 12, 31, 23, 59, 59, 99, 52)
                .unwrap()
                .to_bytes(),
            *b"9999123123595999\x34"
        );
        for (args, err) in [
            ((0, 1, 1, 0, 0, 0, 0, 0), DecDateTimeErr::Year),
            ((10000, 1, 1, 0, 0, 0, 0, 0), DecDateTimeErr::Year),
            ((2026, 0, 1, 0, 0, 0, 0, 0), DecDateTimeErr::Month),
            ((2026, 13, 1, 0, 0, 0, 0, 0), DecDateTimeErr::Month),
            ((2026, 1, 0, 0, 0, 0, 0, 0), DecDateTimeErr::Day),
            ((2026, 1, 32, 0, 0, 0, 0, 0), DecDateTimeErr::Day),
            ((2026, 1, 1, 24, 0, 0, 0, 0), DecDateTimeErr::Hour),
            ((2026, 1, 1, 0, 60, 0, 0, 0), DecDateTimeErr::Minute),
            ((2026, 1, 1, 0, 0, 60, 0, 0), DecDateTimeErr::Second),
            ((2026, 1, 1, 0, 0, 0, 100, 0), DecDateTimeErr::Hundredths),
            (
                (2026, 1, 1, 0, 0, 0, 0, -49),
                DecDateTimeErr::TimezoneOffset,
            ),
            ((2026, 1, 1, 0, 0, 0, 0, 53), DecDateTimeErr::TimezoneOffset),
        ] {
            let (y, mo, d, h, mi, s, hs, tz) = args;
            assert_eq!(
                DecDateTime::new(y, mo, d, h, mi, s, hs, tz),
                Err(err),
                "{args:?}"
            );
        }
    }
}
