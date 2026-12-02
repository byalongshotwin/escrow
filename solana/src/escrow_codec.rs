use borsh::io::{ErrorKind, Read, Result};

// A text field cannot exceed the entire serialized Poll region. Use its wire
// capacity here so the decoder also accepts legacy records. Instruction-level
// validation applies the smaller question and option limits at publication.
const MAX_TEXT_BYTES: usize = crate::series::ROUND_META_OFFSET;
const LENGTH_BYTES: usize = core::mem::size_of::<u32>();
const MAX_TEXT_ITEMS: usize = MAX_TEXT_BYTES / LENGTH_BYTES;

fn read_length(reader: &mut impl Read) -> Result<usize> {
    let mut bytes = [0; LENGTH_BYTES];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes) as usize)
}

#[inline(never)]
pub(super) fn read_text<R: Read>(reader: &mut R) -> Result<String> {
    let length = read_length(reader)?;
    let mut buffer = [0; MAX_TEXT_BYTES];
    let bytes = buffer.get_mut(..length).ok_or(ErrorKind::InvalidData)?;
    reader.read_exact(bytes)?;
    let text = core::str::from_utf8(bytes).map_err(|_| ErrorKind::InvalidData)?;
    Ok(text.to_owned())
}

pub(super) fn read_texts<R: Read>(reader: &mut R) -> Result<Vec<String>> {
    let length = read_length(reader)?;
    if length > MAX_TEXT_ITEMS {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut items = Vec::with_capacity(length.min(crate::MAX_POOL_OPTIONS));
    for _ in 0..length {
        items.push(read_text(reader)?);
    }
    Ok(items)
}

pub(super) fn read_bool<R: Read>(reader: &mut R) -> Result<bool> {
    let mut byte = [0];
    reader.read_exact(&mut byte)?;
    match byte[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use borsh::{BorshDeserialize, BorshSerialize};

    #[derive(Debug, PartialEq, Eq, BorshDeserialize, BorshSerialize)]
    struct Record {
        #[borsh(deserialize_with = "read_text")]
        question: String,
        #[borsh(deserialize_with = "read_texts")]
        options: Vec<String>,
        #[borsh(deserialize_with = "read_bool")]
        flag: bool,
    }

    #[test]
    fn reads_stock_borsh_and_preserves_trailing_bytes() {
        let golden = b"\x02\x00\x00\x00\xc3\xa9\x02\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\xf0\x9f\x9a\x80\x01";
        let expected = ("é".to_owned(), vec![String::new(), "🚀".to_owned()], true);
        assert_eq!(borsh::to_vec(&expected).unwrap().as_slice(), golden);
        let decoded = Record::try_from_slice(golden).unwrap();
        assert_eq!((decoded.question, decoded.options, decoded.flag), expected);

        let mut with_suffix = golden.to_vec();
        with_suffix.push(0xa5);
        let mut reader = with_suffix.as_slice();
        assert!(Record::deserialize(&mut reader).is_ok());
        assert_eq!(reader, &[0xa5]);
        assert!(Record::try_from_slice(&with_suffix).is_err());
    }

    #[test]
    fn rejects_invalid_utf8_and_truncated_fields_like_borsh() {
        for bytes in [
            &b"\x01\x00\x00\x00\xff"[..],
            b"\x01\x00\x00\x00",
            b"\x01\x00",
        ] {
            assert!(read_text(&mut &bytes[..]).is_err());
            assert!(String::try_from_slice(bytes).is_err());
        }
        for bytes in [
            &b"\x01\x00\x00\x00\x01\x00\x00\x00\xff"[..],
            b"\x02\x00\x00\x00\x00\x00\x00\x00",
        ] {
            assert!(read_texts(&mut &bytes[..]).is_err());
            assert!(Vec::<String>::try_from_slice(bytes).is_err());
        }
    }

    #[test]
    fn bounds_lengths_by_the_wire_capacity() {
        let text = "x".repeat(MAX_TEXT_BYTES);
        assert_eq!(
            read_text(&mut borsh::to_vec(&text).unwrap().as_slice()).unwrap(),
            text
        );
        let items = vec![String::new(); MAX_TEXT_ITEMS];
        assert_eq!(
            read_texts(&mut borsh::to_vec(&items).unwrap().as_slice()).unwrap(),
            items
        );

        let oversized_text = ((MAX_TEXT_BYTES + 1) as u32).to_le_bytes();
        assert!(read_text(&mut oversized_text.as_slice()).is_err());
        assert!(String::try_from_slice(&oversized_text).is_err());
        let oversized_items = ((MAX_TEXT_ITEMS + 1) as u32).to_le_bytes();
        assert!(read_texts(&mut oversized_items.as_slice()).is_err());
        assert!(Vec::<String>::try_from_slice(&oversized_items).is_err());
    }

    #[test]
    fn bool_accepts_only_stock_borsh_representations() {
        for bytes in [&[0][..], &[1], &[2], &[255], &[]] {
            let decoded = read_bool(&mut &bytes[..]).ok();
            assert_eq!(decoded, bool::try_from_slice(bytes).ok());
        }
    }
}
