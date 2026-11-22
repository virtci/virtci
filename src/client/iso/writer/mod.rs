use crate::client::iso::{encoding::Iso9660NameEncoding, filesystem::image::VOLUME_ID_BYTE_SIZE};

/// Build an ISO as Iso9660 + Joliet.
pub struct IsoBuilder {}

impl IsoBuilder {
    pub fn new(pvd_volume_id: &str, svd_volume_id: &str) -> Result<Self, IsoBuilderErr> {
        // let (volume_id_encoded_iso9660, volume_id_encoded_joliet) =
        //     convert_to_iso9660_and_joliet_volume_id_bytes(volume_id_d_encode)?;
    }
}

#[derive(Debug, Clone, Copy)]
pub enum IsoBuilderErr {
    PVDVolumeIdEncodingNotDCharacters,
    PVDVolumeIdTooLong,
    SVDVolumeIdTooLong,
}

// /// Returns `(iso9660 encoded ascii d-characters, joliet encoded ucs2)`
// fn convert_to_iso9660_and_joliet_volume_id_bytes(
//     volume_id_d_encode: &str,
// ) -> Result<([u8; VOLUME_ID_BYTE_SIZE], [u8; VOLUME_ID_BYTE_SIZE]), IsoBuilderErr> {
//     if !super::encoding::is_d_characters(volume_id_d_encode) {
//         return Err(IsoBuilderErr::VolumeIdEncodingNotDCharacters);
//     }

//     let volume_id_encoded_iso9660 = match Iso9660NameEncoding::encode_from_utf8(
//         Iso9660NameEncoding::Iso9660,
//         volume_id_d_encode,
//     ) {
//         Ok(v) => match TryInto::<[u8; VOLUME_ID_BYTE_SIZE]>::try_into(v) {
//             Ok(a) => a,
//             Err(_) => return Err(IsoBuilderErr::VolumeIdTooLong),
//         },
//         Err(e) => match e {
//             super::encoding::NameEncodeError::NotAscii => unreachable!(),
//         },
//     };

//     // Make lowercase for joliet, for example "CIDATA" -> "cidata"
//     let volume_id_lowercase = volume_id_d_encode.to_ascii_lowercase();

//     let volume_id_encoded_joliet = match Iso9660NameEncoding::encode_from_utf8(
//         Iso9660NameEncoding::Joliet,
//         &volume_id_lowercase,
//     ) {
//         Ok(v) => match TryInto::<[u8; VOLUME_ID_BYTE_SIZE]>::try_into(v) {
//             Ok(a) => a,
//             Err(_) => return Err(IsoBuilderErr::VolumeIdTooLong),
//         },
//         Err(e) => match e {
//             super::encoding::NameEncodeError::NotAscii => unreachable!(),
//         },
//     };

//     Ok((volume_id_encoded_iso9660, volume_id_encoded_joliet))
// }
