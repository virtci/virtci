use std::str::FromStr;

use crate::client::iso::{
    encoding::{Iso9660NameEncoding, NameDecodeError},
    filesystem::{
        AbsoluteSector, IsoError,
        image::{VOLUME_ID_OFFSET_END, VOLUME_ID_OFFSET_START},
        udf::UdfSectorType,
    },
};

pub const BYTES_PER_SECTOR: usize = 2048;

pub struct IsoSector {
    pub bytes: [u8; BYTES_PER_SECTOR],
}

impl IsoSector {
    pub fn zeroed() -> Self {
        Self {
            bytes: [0u8; BYTES_PER_SECTOR],
        }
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
    pub fn system_identifier(
        &self,
        encoding: Iso9660NameEncoding,
    ) -> Result<String, NameDecodeError> {
        encoding.decode(&self.bytes[8..40])
    }

    /// Get the volume identifier of this sector using `encoding`.
    pub fn volume_identifier(
        &self,
        encoding: Iso9660NameEncoding,
    ) -> Result<String, NameDecodeError> {
        encoding.decode(&self.bytes[VOLUME_ID_OFFSET_START..VOLUME_ID_OFFSET_END])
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
