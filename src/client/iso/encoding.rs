use crate::client::iso::filesystem::{AbsoluteSector, IsoError, image::VOLUME_ID_BYTE_SIZE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Iso9660NameEncoding {
    Iso9660,
    Joliet,
    // RockRidge,
}

impl Iso9660NameEncoding {
    pub fn decode(self, identifier: &[u8]) -> Result<String, NameDecodeError> {
        let raw = match self {
            Self::Iso9660 => {
                if !identifier.is_ascii() {
                    return Err(NameDecodeError::NotAscii);
                }
                String::from_utf8(identifier.to_vec()).expect("ASCII is valid UTF-8")
            }
            Self::Joliet => {
                if identifier.len() % 2 != 0 {
                    return Err(NameDecodeError::OddJolietLength);
                }
                let units = identifier
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]));
                char::decode_utf16(units)
                    .collect::<Result<String, _>>()
                    .map_err(|_| NameDecodeError::InvalidUtf16)?
            }
        };
        let name = strip_version(&raw);
        if name.is_empty() {
            return Err(NameDecodeError::Empty);
        }
        if name.contains(['/', '\0']) {
            return Err(NameDecodeError::ForbiddenCharacter);
        }
        Ok(name.to_owned())
    }

    /// If `encoding` is [`Iso9660NameEncoding::Joliet`], does ucs2 big endian.
    pub fn encode_from_utf8(encoding: Self, s: &str) -> Result<Vec<u8>, NameEncodeError> {
        match encoding {
            Iso9660NameEncoding::Iso9660 => {
                if !s.is_ascii() {
                    return Err(NameEncodeError::NotAscii);
                }
                Ok(s.as_bytes().try_into().expect("Should become vec"))
            }
            Iso9660NameEncoding::Joliet => {
                // Joliet uses ucs2 big endian
                Ok(s.bytes().flat_map(|b| [0, b]).collect())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameDecodeError {
    NotAscii,
    // UCS-2 is 2 bytes per unit
    OddJolietLength,
    // unpaired surrogate
    InvalidUtf16,
    // example: ".;1"
    Empty,
    // '/' or NUL. Would break path lookup
    ForbiddenCharacter,
}

impl NameDecodeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAscii => "Not valid ASCII name",
            Self::OddJolietLength => "Joliet name length must be even, since its 2 bytes per unit",
            Self::InvalidUtf16 => "Invalid UTF16 name",
            Self::Empty => "Empty name",
            Self::ForbiddenCharacter => "Forbidden character in name",
        }
    }

    pub fn at_sector(self, sector: AbsoluteSector) -> IsoError {
        IsoError::Malformed {
            sector,
            what: self.as_str(),
        }
    }
}

impl std::fmt::Display for NameDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for NameDecodeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameEncodeError {
    NotAscii,
}

impl NameEncodeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAscii => "Not valid ASCII name",
        }
    }

    pub fn at_sector(self, sector: AbsoluteSector) -> IsoError {
        IsoError::Malformed {
            sector,
            what: self.as_str(),
        }
    }
}

impl std::fmt::Display for NameEncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for NameEncodeError {}

/// - "GRUB.CFG;1" -> "GRUB.CFG"
/// - "README.;1" -> "README"
/// - "grub.cfg" -> "grub.cfg"
/// - "a.;x" -> "a.;x"
fn strip_version(name: &str) -> &str {
    match name.rsplit_once(';') {
        Some((base, version))
            if !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()) =>
        {
            base.strip_suffix('.').unwrap_or(base)
        }
        _ => name,
    }
}

/// `strD` encoding, d-characters.
pub fn is_d_characters(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// `strA` encoding, a-characters.
pub fn is_a_characters(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_uppercase()
                || c.is_ascii_digit()
                || c == '_'
                || c == '!'
                || c == '\"'
                || c == '%'
                || c == '&'
                || c == '\''
                || c == '('
                || c == ')'
                || c == '*'
                || c == '+'
                || c == ','
                || c == '-'
                || c == '.'
                || c == '/'
                || c == ':'
                || c == ';'
                || c == '<'
                || c == '='
                || c == '>'
                || c == '?'
                || c == ' '
        })
}

/// Writes `num` into `buf[0..4]` as little endian representation followed by big endian representation.
pub fn write_u16_le_be(buf: &mut [u8], num: u16) {
    buf[0..2].copy_from_slice(&num.to_le_bytes());
    buf[2..4].copy_from_slice(&num.to_be_bytes());
}

/// Writes `num` into `buf[0..8]` as little endian representation followed by big endian representation.
pub fn write_u32_le_be(buf: &mut [u8], num: u32) {
    buf[0..4].copy_from_slice(&num.to_le_bytes());
    buf[4..8].copy_from_slice(&num.to_be_bytes());
}
