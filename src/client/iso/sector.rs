use std::str::FromStr;

use crate::client::iso::{
    encoding::{Iso9660NameEncoding, NameEncodeError, write_u16_le_be, write_u32_le_be},
    filesystem::{
        AbsoluteSector, FileSystemRecord, IsoError, image::VOLUME_ID_BYTE_SIZE, udf::UdfSectorType,
    },
};

pub const BYTES_PER_SECTOR: usize = 2048;

pub struct IsoSector {
    bytes: [u8; BYTES_PER_SECTOR],
}

impl IsoSector {
    /// Uses "VIRTCI" as the system id and application id.
    pub fn new_virtci_pvd_with_layout<'a>(
        volume_descriptor_fields: VolumeDescriptorFields<'a>,
    ) -> Result<Self, String> {
        let mut sector = Self::default();
        sector.bytes[0] = Iso9660SectorType::PrimaryVolumeDescriptor as u8;
        sector.bytes[1..6].copy_from_slice(IsoStandardIdentifier::CD001.as_str().as_bytes());

        volume_descriptor_fields.write_into_sector(&mut sector, Iso9660NameEncoding::Iso9660)?;

        Ok(sector)
    }

    pub fn new_virtci_svd_with_layout<'a>(
        volume_descriptor_fields: VolumeDescriptorFields<'a>,
    ) -> Result<Self, String> {
        let mut sector = Self::default();
        sector.bytes[0] = Iso9660SectorType::SupplementaryVolumeDescriptor as u8;
        sector.bytes[1..6].copy_from_slice(IsoStandardIdentifier::CD001.as_str().as_bytes());
        sector.bytes[6] = 0x01;
        sector.bytes[7] = 0x00;

        volume_descriptor_fields.write_into_sector(&mut sector, Iso9660NameEncoding::Joliet)?;

        Ok(sector)
    }

    pub fn new_set_terminator() -> Self {
        let mut sector = Self {
            bytes: [0u8; BYTES_PER_SECTOR],
        };
        sector.bytes[0] = Iso9660SectorType::VolumeDescriptorSetTerminator as u8;
        sector.bytes[1..6].copy_from_slice(IsoStandardIdentifier::CD001.as_str().as_bytes());
        sector.bytes[6] = 0x01;
        sector
    }

    /// Returns either the right sector type, or the byte value which is an unknown sector type.
    pub fn volume_descriptor_sector_type(&self) -> Result<Iso9660SectorType, u8> {
        return Iso9660SectorType::try_from(self.bytes[0]);
    }

    pub fn udf_sector_type(&self) -> Result<UdfSectorType, u16> {
        return UdfSectorType::try_from(u16::from_le_bytes([self.bytes[0], self.bytes[1]]));
    }

    pub fn standard_identifier(
        &self,
    ) -> Result<Option<IsoStandardIdentifier>, IsoStandardIdentifierParseErr> {
        let part = &self.bytes[1..6];
        if part.iter().all(|&x| x == 0) {
            return Ok(None);
        }
        let s = match str::from_utf8(part) {
            Ok(string) => string,
            // if not valid utf8, definitely not valid ascii
            Err(_) => return Err(IsoStandardIdentifierParseErr::InvalidAscii),
        };
        match IsoStandardIdentifier::from_str(s) {
            Ok(id) => Ok(Some(id)),
            Err(e) => Err(e),
        }
    }

    /// Get the system identifier of this sector using `encoding`.
    pub fn system_identifier(&self, encoding: Iso9660NameEncoding) -> Result<String, String> {
        match encoding.decode(&self.bytes[8..40]) {
            Ok(id) => Ok(id),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Sets the system identifier of this sector. This should only be used for the primary volume
    /// descriptor or supplementary volume descriptor.
    pub fn set_system_identifier(
        &mut self,
        system_id: &str,
        encoding: Iso9660NameEncoding,
    ) -> Result<(), String> {
        set_identifier_for_encoding(
            self,
            system_id,
            8,
            40,
            encoding,
            super::encoding::is_a_characters,
        )
    }

    /// Get the volume identifier of this sector using `encoding`.
    pub fn volume_identifier(&self, encoding: Iso9660NameEncoding) -> Result<String, String> {
        match encoding.decode(
            &self.bytes[super::filesystem::image::VOLUME_ID_OFFSET_START
                ..super::filesystem::image::VOLUME_ID_OFFSET_END],
        ) {
            Ok(id) => Ok(id),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Sets the volume identifier of this sector. This should only be used for the primary volume
    /// descriptor or supplementary volume descriptor.
    pub fn set_volume_identifier(
        &mut self,
        volume_id: &str,
        encoding: Iso9660NameEncoding,
    ) -> Result<(), String> {
        set_identifier_for_encoding(
            self,
            volume_id,
            super::filesystem::image::VOLUME_ID_OFFSET_START,
            super::filesystem::image::VOLUME_ID_OFFSET_END,
            encoding,
            super::encoding::is_d_characters,
        )
    }

    // layout / set_layout
}

impl Default for IsoSector {
    fn default() -> Self {
        let mut sector = Self {
            bytes: [0u8; BYTES_PER_SECTOR],
        };

        sector.bytes[6] = 0x01;
        sector.bytes[7] = 0x00;

        // a few things should be filled with spaces.
        sector.bytes[190..318].fill(b' '); // volume set identifier
        sector.bytes[318..446].fill(b' '); // publisher identifier
        sector.bytes[446..574].fill(b' '); // data prepared identifier

        {
            // application identifier
            sector.bytes[574..702].fill(b' ');
            sector.bytes[574..580].copy_from_slice(b"VIRTCI");
        }

        sector.bytes[702..739].fill(b' '); // copyright file identifier
        sector.bytes[739..776].fill(b' '); // abstract file identifier
        sector.bytes[776..813].fill(b' '); // bibliographic file identifier

        // volume expiration datetime
        sector.bytes[847..864].copy_from_slice(b"0000000000000000\0");
        // volume effective datetime
        sector.bytes[864..881].copy_from_slice(b"0000000000000000\0");

        sector.bytes[881] = 0x01;
        sector
    }
}

pub struct VolumeDescriptorFields<'a> {
    /// This can be "VIRTCI" for example.
    pub system_id: &'a str,
    pub volume_id: &'a str,
    pub volume_space_size: u32,
    pub path_table_size: u32,
    pub l_path_table: AbsoluteSector,
    pub m_path_table: AbsoluteSector,
    pub root: &'a FileSystemRecord,
    pub created: DecDateTime,
}

impl<'a> VolumeDescriptorFields<'a> {
    fn write_into_sector(
        &self,
        sector: &mut IsoSector,
        encoding: Iso9660NameEncoding,
    ) -> Result<(), String> {
        sector.set_system_identifier(self.system_id, encoding)?;
        sector.set_volume_identifier(self.volume_id, encoding)?;
        write_u32_le_be(&mut sector.bytes[80..88], self.volume_space_size);

        match encoding {
            Iso9660NameEncoding::Iso9660 => (),
            Iso9660NameEncoding::Joliet => {
                // joliet escape sequence
                sector.bytes[88..91].copy_from_slice(b"%/E");
            }
        }

        write_u16_le_be(&mut sector.bytes[120..124], 1); // only 1 disk
        write_u16_le_be(&mut sector.bytes[124..128], 1); // this is disk 1
        write_u16_le_be(&mut sector.bytes[128..132], BYTES_PER_SECTOR as u16);
        write_u32_le_be(&mut sector.bytes[132..140], self.path_table_size);
        sector.bytes[140..144].copy_from_slice(&self.l_path_table.0.to_le_bytes());
        sector.bytes[148..152].copy_from_slice(&self.m_path_table.0.to_be_bytes());

        let root_bytes = self.root.to_bytes().map_err(|e| e.as_str().to_string())?;
        if root_bytes.len() != 34 {
            return Err("Root record must be exactly 34 bytes".to_string());
        }
        sector.bytes[156..190].copy_from_slice(&root_bytes);

        // volume creation
        self.created
            .write_to_buffer(&mut sector.bytes[813..830])
            .map_err(|e| match e {
                DecDateTimeErr::BufferTooSmall => unreachable!(),
                DecDateTimeErr::InvalidValue => "Invalid dec-datetime value".to_string(),
            })?;
        // volume modification
        self.created
            .write_to_buffer(&mut sector.bytes[830..847])
            .map_err(|e| match e {
                DecDateTimeErr::BufferTooSmall => unreachable!(),
                DecDateTimeErr::InvalidValue => "Invalid dec-datetime value".to_string(),
            })?;

        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Iso9660SectorType {
    BootRecord = 0,
    PrimaryVolumeDescriptor = 1,
    SupplementaryVolumeDescriptor = 2,
    VolumePartitionDescriptor = 3,
    VolumeDescriptorSetTerminator = 255,
}

impl TryFrom<u8> for Iso9660SectorType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Iso9660SectorType::BootRecord),
            1 => Ok(Iso9660SectorType::PrimaryVolumeDescriptor),
            2 => Ok(Iso9660SectorType::SupplementaryVolumeDescriptor),
            3 => Ok(Iso9660SectorType::VolumePartitionDescriptor),
            255 => Ok(Iso9660SectorType::VolumeDescriptorSetTerminator),
            _ => Err(value),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsoStandardIdentifier {
    CD001,
    /// Beginning Extended Area. This is only present for Universal Disk Format (UDF).
    BEA01,
    /// ECMA-167 Revision 2. UDF 1.x
    NSR02,
    /// ECMA-167 Revision 3. UDF 2.0+
    NSR03,
    /// Terminating Extended Area. Complementary with `'BEA01'` to mark its end.
    TEA01,
    BOOT2,
    CDW02,
}

impl IsoStandardIdentifier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CD001 => "CD001",
            Self::BEA01 => "BEA01",
            Self::NSR02 => "NSR02",
            Self::NSR03 => "NSR03",
            Self::TEA01 => "TEA01",
            Self::BOOT2 => "BOOT2",
            Self::CDW02 => "CDW02",
        }
    }
}

impl std::fmt::Display for IsoStandardIdentifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsoStandardIdentifierParseErr {
    InvalidAscii,
    Unknown,
}

impl FromStr for IsoStandardIdentifier {
    type Err = IsoStandardIdentifierParseErr;

    /// `s`: Must always be 5 ASCII characters.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        debug_assert_eq!(s.len(), 5);

        match s {
            "CD001" => Ok(IsoStandardIdentifier::CD001),
            "BEA01" => Ok(IsoStandardIdentifier::BEA01),
            "NSR02" => Ok(IsoStandardIdentifier::NSR02),
            "NSR03" => Ok(IsoStandardIdentifier::NSR03),
            "TEA01" => Ok(IsoStandardIdentifier::TEA01),
            "BOOT2" => Ok(IsoStandardIdentifier::BOOT2),
            "CDW02" => Ok(IsoStandardIdentifier::CDW02),
            _ => Err(IsoStandardIdentifierParseErr::Unknown),
        }
    }
}

impl IsoStandardIdentifierParseErr {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidAscii => "Iso standard identifier not ascii",
            Self::Unknown => "Iso standard identifier unknown",
        }
    }

    pub fn at_sector(self, sector: AbsoluteSector) -> IsoError {
        IsoError::Malformed {
            sector,
            what: self.as_str(),
        }
    }
}

impl std::fmt::Display for IsoStandardIdentifierParseErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for IsoStandardIdentifierParseErr {}

/// dec-datetime
pub struct DecDateTime {
    /// Range [1, 9999]
    pub year: u16,
    /// Range [1, 12]
    pub month: u8,
    /// Range [1, 31]
    pub day: u8,
    /// Range [0, 23]
    pub hour: u8,
    /// Range [0, 59]
    pub minute: u8,
    /// Range [0, 59]
    pub second: u8,
    /// Range [0, 99]
    pub hundredths_of_seconds: u8,
    /// Range [-48, 52]
    /// Time zone offset from GMT in 15 minute intervals. osdev wiki claims 0 to 100 but actual isos
    /// have -48 to 52.
    pub timezone_offset: i8,
}

impl DecDateTime {
    pub fn write_to_buffer(&self, buf: &mut [u8]) -> Result<(), DecDateTimeErr> {
        use std::io::{Cursor, Write};

        if buf.len() < 17 {
            return Err(DecDateTimeErr::BufferTooSmall);
        }

        let mut cursor = Cursor::new(&mut buf[..16]);

        if self.year < 1 || self.year > 9999 {
            return Err(DecDateTimeErr::InvalidValue);
        }
        if self.month < 1 || self.month > 12 {
            return Err(DecDateTimeErr::InvalidValue);
        }
        if self.day < 1 || self.day > 31 {
            return Err(DecDateTimeErr::InvalidValue);
        }
        if self.hour > 23 {
            return Err(DecDateTimeErr::InvalidValue);
        }
        if self.minute > 59 {
            return Err(DecDateTimeErr::InvalidValue);
        }
        if self.second > 59 {
            return Err(DecDateTimeErr::InvalidValue);
        }
        if self.hundredths_of_seconds > 99 {
            return Err(DecDateTimeErr::InvalidValue);
        }
        if self.timezone_offset < -48 || self.timezone_offset > 52 {
            return Err(DecDateTimeErr::InvalidValue);
        }

        write!(&mut cursor, "{:04}", self.year).expect("Already checked buffer was sufficient");
        write!(&mut cursor, "{:02}", self.month).expect("Already checked buffer was sufficient");
        write!(&mut cursor, "{:02}", self.day).expect("Already checked buffer was sufficient");
        write!(&mut cursor, "{:02}", self.hour).expect("Already checked buffer was sufficient");
        write!(&mut cursor, "{:02}", self.minute).expect("Already checked buffer was sufficient");
        write!(&mut cursor, "{:02}", self.second).expect("Already checked buffer was sufficient");
        write!(&mut cursor, "{:02}", self.hundredths_of_seconds)
            .expect("Already checked buffer was sufficient");
        buf[16] = self.timezone_offset as u8; // keeps bit pattern
        Ok(())
    }
}

pub enum DecDateTimeErr {
    BufferTooSmall,
    InvalidValue,
}

fn set_identifier_for_encoding(
    iso_sector: &mut IsoSector,
    id: &str,
    start: usize,
    end: usize,
    encoding: Iso9660NameEncoding,
    fn_validate_if_iso9660: fn(&str) -> bool,
) -> Result<(), String> {
    const SYSTEM_OR_VOLUME_ID_SIZE: usize = 32;

    match encoding {
        Iso9660NameEncoding::Iso9660 => {
            if !fn_validate_if_iso9660(id) {
                return Err("Not encoded properly".to_string());
            }
        }
        Iso9660NameEncoding::Joliet => (), // can do whatever ucs2
                                           // TODO validate joliet is proper ucs2
    }

    let id_encoded = match Iso9660NameEncoding::encode_from_utf8(encoding, id) {
        Ok(v) => {
            if v.len() > SYSTEM_OR_VOLUME_ID_SIZE {
                return Err("Volume Identifier too long".to_string());
            }

            let mut buf = [0u8; SYSTEM_OR_VOLUME_ID_SIZE];
            match encoding {
                Iso9660NameEncoding::Iso9660 => buf[v.len()..].fill(b' '),
                Iso9660NameEncoding::Joliet => buf[v.len()..]
                    .chunks_exact_mut(2)
                    .for_each(|c| c.copy_from_slice(&[0x00, b' '])),
            }
            buf[..v.len()].copy_from_slice(&v);
            buf
        }
        Err(e) => match e {
            super::encoding::NameEncodeError::NotAscii => unreachable!(),
        },
    };

    iso_sector.bytes[start..end].copy_from_slice(&id_encoded);
    Ok(())
}
