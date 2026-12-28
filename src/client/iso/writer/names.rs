// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

use std::collections::HashSet;

use crate::client::iso::encoding::Iso9660NameEncoding;

use super::IsoBuilderErr;

/// Joliet identifiers are at most 64 UCS-2 units (128 bytes).
pub const MAX_JOLIET_NAME_UNITS: usize = 64;

const MAX_NAME_LEN: usize = 8;
const MAX_EXT_LEN: usize = 3;
const MAX_SUFFIX: u32 = 99_999_999;

/// One child of a directory for naming collision resolution of iso9660 d chars.
#[derive(Debug, Clone, Copy)]
pub struct ChildName<'a> {
    /// The name the caller gave, such as `"user-data"`. Not encoded.
    pub original_name: &'a str,
    pub is_dir: bool,
}

impl ChildName<'_> {
    fn mangle(&self) -> IsoId {
        if self.is_dir {
            IsoId::Dir(mangle_directory_name_to_iso9660_d_chars(self.original_name))
        } else {
            IsoId::File(mangle_file_name_to_iso9660_d_chars(self.original_name))
        }
    }
}

/// Resolves the ISO 9660 identifiers of every child of one directory, so that no two are the same.
pub fn resolve_children_in_directory(children: &[ChildName<'_>]) -> Vec<IsoId> {
    assert!(
        children.len() <= MAX_SUFFIX as usize,
        "Cannot support 10^8 entries"
    );

    let mut order: Vec<usize> = (0..children.len()).collect();
    order.sort_by_key(|&i| children[i].original_name);

    let mut ids: Vec<IsoId> = children.iter().map(ChildName::mangle).collect();
    let mut used = HashSet::with_capacity(children.len());

    let collided: Vec<usize> = order
        .into_iter()
        .filter(|&i| !used.insert(ids[i].key()))
        .collect();

    for i in collided {
        let base = ids[i].name().to_owned();
        ids[i] = (1..=MAX_SUFFIX)
            .map(|n| ids[i].with_name(name_with_suffix(&base, n)))
            .find(|candidate| used.insert(candidate.key()))
            .expect("Already checked for too many children above");
    }

    ids
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IsoId {
    File(IsoFileId),
    /// 1 to 8 d-characters.
    Dir(String),
}

impl IsoId {
    /// The bytes written in the directory record and path table: `NAME.EXT;1` for files, `NAME`
    /// for directories.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::File(file) => file.to_full_name_bytes(),
            Self::Dir(name) => name.as_bytes().to_vec(),
        }
    }

    /// Length of [`IsoId::to_bytes`] without building it.
    pub fn byte_len(&self) -> usize {
        match self {
            Self::File(file) => file.full_name_len(),
            Self::Dir(name) => name.len(),
        }
    }

    pub fn key(&self) -> ([u8; MAX_NAME_LEN], [u8; MAX_EXT_LEN]) {
        match self {
            Self::File(file) => (padded(&file.name), padded(&file.ext)),
            Self::Dir(name) => (padded(name), padded("")),
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::File(file) => &file.name,
            Self::Dir(name) => name,
        }
    }

    fn with_name(&self, name: String) -> Self {
        match self {
            Self::File(file) => Self::File(IsoFileId {
                name,
                ext: file.ext.clone(),
            }),
            Self::Dir(_) => Self::Dir(name),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IsoFileId {
    /// 0 to 8 d chars. If `ext` is empty, this may not be empty.
    pub name: String,
    /// 0 to 3 d chars. If `name` is empty, this may not be empty.
    pub ext: String,
}

impl IsoFileId {
    /// `NAME.EXT;1`. The `.` is always present, even without an extension!
    pub fn to_full_name_bytes(&self) -> Vec<u8> {
        format!("{}.{};1", self.name, self.ext).into_bytes()
    }

    /// Length of [`IsoFileId::to_full_name_bytes`] without building it: the name, the extension,
    /// and `.` + `;1`.
    pub fn full_name_len(&self) -> usize {
        self.name.len() + self.ext.len() + 3
    }
}

/// A Joliet file or directory identifier: UCS-2 BE, 1 to [`MAX_JOLIET_NAME_UNITS`] units, no
/// forbidden characters, no `;1` suffix (genisoimage writes none either).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct JolietId(Vec<u8>);

impl JolietId {
    /// `name` is the real name. Emptiness and `.` / `..` are path rules, checked by the caller.
    pub fn encode(name: &str) -> Result<Self, IsoBuilderErr> {
        let bytes = Iso9660NameEncoding::encode_from_utf8(Iso9660NameEncoding::Joliet, name)
            .map_err(IsoBuilderErr::InvalidName)?;
        if bytes.len() > MAX_JOLIET_NAME_UNITS * 2 {
            return Err(IsoBuilderErr::JolietNameTooLong);
        }
        Ok(Self(bytes))
    }

    /// The bytes written in the directory record and path table. Also the Joliet sort key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub fn mangle_file_name_to_iso9660_d_chars(name: &str) -> IsoFileId {
    let leading_dot = usize::from(name.starts_with('.'));
    let (base, extension) = match name[leading_dot..].rsplit_once('.') {
        Some((base, extension)) => (&name[..leading_dot + base.len()], Some(extension)),
        None => (name, None),
    };

    let mut base = map_chars_to_iso9660_d_chars(base, MAX_NAME_LEN);
    let ext = extension.map_or_else(String::new, |ext| {
        map_chars_to_iso9660_d_chars(ext, MAX_EXT_LEN)
    });

    if base.is_empty() && ext.is_empty() {
        base = "_".to_string();
    }

    IsoFileId { name: base, ext }
}

pub fn mangle_directory_name_to_iso9660_d_chars(name: &str) -> String {
    let d = map_chars_to_iso9660_d_chars(name, MAX_NAME_LEN);
    if d.is_empty() { "_".to_string() } else { d }
}

fn map_chars_to_iso9660_d_chars(s: &str, max_len: usize) -> String {
    s.chars()
        .take(max_len)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn name_with_suffix(name: &str, n: u32) -> String {
    let digits = n.to_string();
    let keep = name.len().min(MAX_NAME_LEN.saturating_sub(digits.len()));
    format!("{}{digits}", &name[..keep])
}

fn padded<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [b' '; N];
    out[..s.len()].copy_from_slice(s.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(original_name: &str) -> ChildName<'_> {
        ChildName {
            original_name,
            is_dir: false,
        }
    }

    fn dir(original_name: &str) -> ChildName<'_> {
        ChildName {
            original_name,
            is_dir: true,
        }
    }

    fn resolved_strings(children: &[ChildName<'_>]) -> Vec<String> {
        resolve_children_in_directory(children)
            .iter()
            .map(|id| String::from_utf8(id.to_bytes()).unwrap())
            .collect()
    }

    #[test]
    fn mangling_table() {
        for (original, expected) in [
            ("user-data", "USER_DAT.;1"),
            ("meta-data", "META_DAT.;1"),
            ("network-config", "NETWORK_.;1"),
            ("vendor-data", "VENDOR_D.;1"),
            ("autounattend.xml", "AUTOUNAT.XML;1"),
            ("install.ps1", "INSTALL.PS1;1"),
            ("archive.tar.gz", "ARCHIVE_.GZ;1"),
            ("file.", "FILE.;1"),
            (".hidden", "_HIDDEN.;1"),
            (".config.yaml", "_CONFIG.YAM;1"),
            (".", "_.;1"),
            ("日本.txt", "__.TXT;1"),
        ] {
            assert_eq!(
                mangle_file_name_to_iso9660_d_chars(original).to_full_name_bytes(),
                expected.as_bytes(),
                "{original:?}"
            );
        }
        for (original, expected) in [("$OEM$", "_OEM_"), ("drivers", "DRIVERS"), ("a.b", "A_B")] {
            assert_eq!(
                mangle_directory_name_to_iso9660_d_chars(original),
                expected,
                "{original:?}"
            );
        }
    }

    #[test]
    fn seed_names_do_not_collide() {
        assert_eq!(
            resolved_strings(&[file("user-data"), file("meta-data"), file("network-config")]),
            ["USER_DAT.;1", "META_DAT.;1", "NETWORK_.;1"]
        );
    }

    #[test]
    fn collision_suffix_keeps_extension() {
        assert_eq!(
            resolved_strings(&[file("archive.tar.gz"), file("archive-x.gz")]),
            ["ARCHIVE1.GZ;1", "ARCHIVE_.GZ;1"]
        );
    }

    #[test]
    fn collision_that_only_differs_in_case() {
        assert_eq!(
            resolved_strings(&[file("a.txt"), file("A.txt")]),
            ["A1.TXT;1", "A.TXT;1"]
        );
    }

    #[test]
    fn different_extensions_do_not_collide() {
        assert_eq!(
            resolved_strings(&[file("readme.txt"), file("readme.md")]),
            ["README.TXT;1", "README.MD;1"]
        );
    }

    #[test]
    fn suffixes_never_take_a_natural_name() {
        assert_eq!(
            resolved_strings(&[
                file("user-data-2"),
                file("user_da1"),
                file("user-data-1"),
                dir("user-data"),
            ]),
            ["USER_DA3.;1", "USER_DA1.;1", "USER_DA2.;1", "USER_DAT"]
        );
    }

    #[test]
    fn directory_and_extensionless_file_share_a_namespace() {
        assert_eq!(
            resolved_strings(&[file("foo"), dir("FOO")]),
            ["FOO1.;1", "FOO"]
        );
        assert_eq!(
            resolved_strings(&[file("foo.txt"), dir("foo")]),
            ["FOO.TXT;1", "FOO"]
        );
    }

    #[test]
    fn suffix_grows_into_the_name() {
        let names: Vec<String> = (0..=10).map(|i| format!("user-data-{i:02}")).collect();
        let children: Vec<ChildName<'_>> = names.iter().map(|n| file(n)).collect();
        let resolved = resolved_strings(&children);
        assert_eq!(resolved[0], "USER_DAT.;1");
        assert_eq!(resolved[1], "USER_DA1.;1");
        assert_eq!(resolved[9], "USER_DA9.;1");
        assert_eq!(resolved[10], "USER_D10.;1");
    }

    #[test]
    fn result_does_not_depend_on_input_order() {
        let children = [
            file("user-data-2"),
            file("user_da1"),
            file("user-data-1"),
            dir("user-data"),
            file("archive.tar.gz"),
            file("archive-x.gz"),
        ];
        let expected: Vec<(&str, IsoId)> = children
            .iter()
            .map(|c| c.original_name)
            .zip(resolve_children_in_directory(&children))
            .collect();

        let mut reversed = children;
        reversed.reverse();
        let mut rotated = children;
        rotated.rotate_left(2);
        for permutation in [reversed, rotated] {
            let mut got: Vec<(&str, IsoId)> = permutation
                .iter()
                .map(|c| c.original_name)
                .zip(resolve_children_in_directory(&permutation))
                .collect();
            got.sort_by_key(|(name, _)| *name);
            let mut want = expected.clone();
            want.sort_by_key(|(name, _)| *name);
            assert_eq!(got, want);
        }
    }

    #[test]
    fn joliet_id_encoding() {
        assert_eq!(
            JolietId::encode("user-data").unwrap().as_bytes(),
            b"\0u\0s\0e\0r\0-\0d\0a\0t\0a"
        );
        assert_eq!(
            JolietId::encode(&"é".repeat(MAX_JOLIET_NAME_UNITS))
                .unwrap()
                .as_bytes()
                .len(),
            128
        );
        assert_eq!(
            JolietId::encode(&"é".repeat(MAX_JOLIET_NAME_UNITS + 1)),
            Err(IsoBuilderErr::JolietNameTooLong)
        );
        assert_eq!(
            JolietId::encode("a;1"),
            Err(IsoBuilderErr::InvalidName(
                crate::client::iso::encoding::NameEncodeError::JolietForbiddenCharacter
            ))
        );
    }

    #[test]
    fn key_gives_ecma_119_order() {
        let a_b = IsoId::File(IsoFileId {
            name: "A".into(),
            ext: "B".into(),
        });
        let a_b1 = IsoId::File(IsoFileId {
            name: "A".into(),
            ext: "B1".into(),
        });
        assert!(a_b1.to_bytes() < a_b.to_bytes());
        assert!(a_b.key() < a_b1.key());
        assert_eq!(a_b.key(), (*b"A       ", *b"B  "));
    }
}
