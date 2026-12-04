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
    ///
    /// This only validates what the encoding itself can represent. Field specific rules, such as
    /// d-characters for the primary volume descriptor's volume identifier, are up to the caller.
    pub fn encode_from_utf8(encoding: Self, s: &str) -> Result<Vec<u8>, NameEncodeError> {
        match encoding {
            Iso9660NameEncoding::Iso9660 => {
                if !s.is_ascii() {
                    return Err(NameEncodeError::NotAscii);
                }
                Ok(s.as_bytes().to_vec())
            }
            Iso9660NameEncoding::Joliet => encode_joliet(s),
        }
    }
}

/// Joliet is UCS-2 big endian. UCS-2 is UTF-16 without surrogate pairs, so only characters in the
/// Basic Multilingual Plane (U+0000 to U+FFFF) can be represented.
fn encode_joliet(s: &str) -> Result<Vec<u8>, NameEncodeError> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for c in s.chars() {
        if is_joliet_forbidden(c) {
            return Err(NameEncodeError::JolietForbiddenCharacter);
        }
        let unit = u16::try_from(u32::from(c)).map_err(|_| NameEncodeError::NotUcs2)?;
        out.extend_from_slice(&unit.to_be_bytes());
    }
    Ok(out)
}

/// Joliet specification section 3.3: control characters (U+0000 to U+001F) and `* / : ; ? \` are
/// not allowed in identifiers. The `;1` version suffix on file names is added by the writer, not
/// passed in here.
fn is_joliet_forbidden(c: char) -> bool {
    ('\u{00}'..='\u{1F}').contains(&c) || matches!(c, '*' | '/' | ':' | ';' | '?' | '\\')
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
    /// ISO 9660 names must be ASCII.
    NotAscii,
    /// Joliet is UCS-2, so characters outside the Basic Multilingual Plane (such as most emoji)
    /// cannot be represented.
    NotUcs2,
    /// Control characters or one of `* / : ; ? \`.
    JolietForbiddenCharacter,
    NotDCharacters,
    NotACharacters,
}

impl NameEncodeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAscii => "Not valid ASCII name",
            Self::NotUcs2 => {
                "Joliet name contains a character outside the Basic Multilingual Plane"
            }
            Self::JolietForbiddenCharacter => {
                "Joliet name contains a control character or one of * / : ; ? \\"
            }
            Self::NotDCharacters => "Not d character string",
            Self::NotACharacters => "Not a character string",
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
pub fn strip_version(name: &str) -> &str {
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

pub fn is_valid_iso9660_file_path(path: &str) -> Option<Vec<String>> {
    todo!()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn joliet(s: &str) -> Result<Vec<u8>, NameEncodeError> {
        Iso9660NameEncoding::encode_from_utf8(Iso9660NameEncoding::Joliet, s)
    }

    fn raw_ucs2(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    #[test]
    fn joliet_encodes_ascii_as_ucs2_be() {
        assert_eq!(joliet("cidata").unwrap(), b"\0c\0i\0d\0a\0t\0a");
    }

    #[test]
    fn joliet_encodes_bmp_by_code_point_not_utf8_bytes() {
        // U+00E9 is 2 bytes of UTF-8 (C3 A9) but a single UCS-2 unit.
        assert_eq!(joliet("é").unwrap(), [0x00, 0xE9]);
        assert_eq!(joliet("日").unwrap(), [0x65, 0xE5]);
    }

    #[test]
    fn joliet_rejects_outside_bmp() {
        assert_eq!(joliet("a😀").unwrap_err(), NameEncodeError::NotUcs2);
    }

    #[test]
    fn joliet_rejects_forbidden_characters() {
        for name in ["a*b", "a/b", "a:b", "a;1", "a?b", "a\\b", "a\nb", "\0"] {
            assert_eq!(
                joliet(name).unwrap_err(),
                NameEncodeError::JolietForbiddenCharacter,
                "{name:?}"
            );
        }
    }

    #[test]
    fn joliet_round_trips_through_decode() {
        for name in ["user-data", "meta-data", "Ünïcödé name.txt"] {
            let encoded = joliet(name).unwrap();
            assert_eq!(Iso9660NameEncoding::Joliet.decode(&encoded).unwrap(), name);
        }
    }

    #[test]
    fn iso9660_rejects_non_ascii() {
        assert_eq!(
            Iso9660NameEncoding::encode_from_utf8(Iso9660NameEncoding::Iso9660, "é").unwrap_err(),
            NameEncodeError::NotAscii
        );
    }

    #[test]
    fn strip_version_examples() {
        assert_eq!(strip_version("GRUB.CFG;1"), "GRUB.CFG");
        assert_eq!(strip_version("README.;1"), "README");
        assert_eq!(strip_version("grub.cfg"), "grub.cfg");
        assert_eq!(strip_version("a.;x"), "a.;x");
    }

    #[test]
    fn strip_version_keeps_trailing_dot_without_version() {
        assert_eq!(strip_version("a."), "a.");
        assert_eq!(strip_version("a;"), "a;");
        assert_eq!(strip_version("A;32767"), "A");
    }

    #[test]
    fn decode_iso9660_strips_version() {
        let enc = Iso9660NameEncoding::Iso9660;
        assert_eq!(enc.decode(b"GRUB.CFG;1").unwrap(), "GRUB.CFG");
        assert_eq!(enc.decode(b"README.;1").unwrap(), "README");
        assert_eq!(enc.decode(b"BOOT").unwrap(), "BOOT");
    }

    #[test]
    fn decode_iso9660_rejects_non_ascii() {
        assert_eq!(
            Iso9660NameEncoding::Iso9660.decode(&[0xC3, 0xA9]),
            Err(NameDecodeError::NotAscii)
        );
    }

    #[test]
    fn decode_joliet_ucs2_be() {
        let enc = Iso9660NameEncoding::Joliet;
        assert_eq!(enc.decode(&raw_ucs2("grub.cfg;1")).unwrap(), "grub.cfg");
        assert_eq!(
            enc.decode(&joliet("user-data").unwrap()).unwrap(),
            "user-data"
        );
        assert_eq!(
            enc.decode(&joliet("café_日本").unwrap()).unwrap(),
            "café_日本"
        );
    }

    #[test]
    fn decode_joliet_rejects_odd_length() {
        assert_eq!(
            Iso9660NameEncoding::Joliet.decode(&[0, b'a', 0]),
            Err(NameDecodeError::OddJolietLength)
        );
    }

    #[test]
    fn decode_joliet_rejects_unpaired_surrogate() {
        assert_eq!(
            Iso9660NameEncoding::Joliet.decode(&[0xD8, 0x00, 0, b'a']),
            Err(NameDecodeError::InvalidUtf16)
        );
    }

    #[test]
    fn decode_rejects_empty_name_after_stripping() {
        assert_eq!(
            Iso9660NameEncoding::Iso9660.decode(b".;1"),
            Err(NameDecodeError::Empty)
        );
        assert_eq!(
            Iso9660NameEncoding::Joliet.decode(&raw_ucs2(";1")),
            Err(NameDecodeError::Empty)
        );
    }

    #[test]
    fn decode_rejects_slash_and_nul() {
        assert_eq!(
            Iso9660NameEncoding::Joliet.decode(&raw_ucs2("a/b")),
            Err(NameDecodeError::ForbiddenCharacter)
        );
        assert_eq!(
            Iso9660NameEncoding::Iso9660.decode(b"A\0B"),
            Err(NameDecodeError::ForbiddenCharacter)
        );
    }
}
