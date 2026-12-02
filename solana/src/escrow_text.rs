use crate::{MAX_POOL_OPTIONS, MAX_POOL_OPTION_BYTES};

struct LowercaseRun {
    start: u32,
    delta: i32,
    span: u8,
    every_other: bool,
}

struct PropertyBlock {
    start: u32,
    offset: u16,
    count: u8,
    contains: bool,
}

struct Property {
    blocks: &'static [PropertyBlock],
    gaps: &'static [u8],
}

#[path = "escrow_unicode_data.rs"]
mod data;

// The largest UTF-8 expansion in Unicode 16 lowercase is 2 bytes to 3 bytes.
const MAX_LOWERCASE_BYTES: usize = MAX_POOL_OPTION_BYTES * 3 / 2;

pub(crate) fn has_duplicate_options(options: &[String]) -> Option<bool> {
    let mut normalized = [(0, [0; MAX_LOWERCASE_BYTES]); MAX_POOL_OPTIONS];
    for (index, option) in options.iter().enumerate() {
        let (prior, rest) = normalized.split_at_mut_checked(index)?;
        let (len, buffer) = rest.first_mut()?;
        let current = lowercase(option, buffer)?;
        *len = current.len();
        if prior
            .iter()
            .any(|(len, buffer)| buffer.get(..*len) == Some(current))
        {
            return Some(true);
        }
    }
    Some(false)
}

fn lowercase<'a>(text: &str, buffer: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut len = 0;
    for (index, scalar) in text.char_indices() {
        let mapped = match scalar {
            'İ' => {
                write_scalar('i', buffer, &mut len)?;
                '\u{307}'
            }
            'Σ' => {
                // Final_Sigma examines the original string on both sides of Σ.
                let before = text.get(..index)?;
                let after = text.get(index + scalar.len_utf8()..)?;
                if nearest_cased(before.chars().rev()) && !nearest_cased(after.chars()) {
                    'ς'
                } else {
                    'σ'
                }
            }
            _ => simple_lowercase(scalar),
        };
        write_scalar(mapped, buffer, &mut len)?;
    }
    buffer.get(..len)
}

fn write_scalar(scalar: char, buffer: &mut [u8], len: &mut usize) -> Option<()> {
    let end = *len + scalar.len_utf8();
    scalar.encode_utf8(buffer.get_mut(*len..end)?);
    *len = end;
    Some(())
}

fn simple_lowercase(scalar: char) -> char {
    if scalar.is_ascii() {
        return scalar.to_ascii_lowercase();
    }
    let code = scalar as u32;
    let index = data::LOWERCASE_RUNS.partition_point(|run| run.start <= code);
    if let Some(run) = data::LOWERCASE_RUNS.get(index.wrapping_sub(1)) {
        let offset = code - run.start;
        if offset <= u32::from(run.span) && (!run.every_other || offset % 2 == 0) {
            return char::from_u32(code.wrapping_add_signed(run.delta)).unwrap_or(scalar);
        }
    }
    scalar
}

fn nearest_cased(chars: impl Iterator<Item = char>) -> bool {
    chars
        .skip_while(|&scalar| data::CASE_IGNORABLE.contains(scalar))
        .next()
        .is_some_and(|scalar| data::CASED.contains(scalar))
}

impl Property {
    #[inline(never)]
    fn contains(&self, scalar: char) -> bool {
        let code = scalar as u32;
        let index = self.blocks.partition_point(|block| block.start <= code);
        let Some(block) = self.blocks.get(index.wrapping_sub(1)) else {
            return false;
        };
        let start = usize::from(block.offset);
        let end = start + usize::from(block.count);
        let mut remaining = code - block.start;
        let mut contains = block.contains;
        for &gap in self.gaps.get(start..end).unwrap_or_default() {
            let Some(next) = remaining.checked_sub(u32::from(gap)) else {
                break;
            };
            remaining = next;
            contains = !contains;
        }
        contains
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_lowercase(input: &str, expected: &str) {
        let mut buffer = [0; MAX_LOWERCASE_BYTES];
        assert_eq!(
            lowercase(input, &mut buffer),
            Some(expected.as_bytes()),
            "{input:?}"
        );
    }

    #[test]
    fn pinned_lowercase_context() {
        for (input, expected) in [
            ("Σ", "σ"),
            ("ΟΣ", "ος"),
            ("ΟΣΑ", "οσα"),
            ("AΣ.\u{345}C", "aσ.\u{345}c"),
            ("AΣ'\u{345}!", "aς'\u{345}!"),
            ("AΣ\u{345}", "aς\u{345}"),
            ("\u{345}Σ", "\u{345}σ"),
            ("A!Σ", "a!σ"),
            ("AΣ!B", "aς!b"),
            ("𝐀Σ", "𝐀ς"),
            ("ſΣ", "ſς"),
            ("\u{a7cb}", "\u{264}"),
            ("İ", "i\u{307}"),
            ("ß\u{0}বাংলা", "ß\u{0}বাংলা"),
        ] {
            check_lowercase(input, expected);
        }
        check_lowercase(&"İ".repeat(30), &"i\u{307}".repeat(30));
    }

    #[test]
    fn all_scalars_match_the_unicode_16_standard_library() {
        // The generator checks its data against the platform compiler on newer hosts.
        if char::UNICODE_VERSION != (16, 0, 0) {
            eprintln!(
                "Skipping Unicode 16 standard-library comparison on Unicode {:?}",
                char::UNICODE_VERSION
            );
            return;
        }
        for scalar in (0..=0x10ffff).filter_map(char::from_u32) {
            let mut encoded = [0; 4];
            let input = scalar.encode_utf8(&mut encoded);
            check_lowercase(input, &input.to_lowercase());
            let before = format!("{scalar}Σ");
            check_lowercase(&before, &before.to_lowercase());
            let after = format!("AΣ{scalar}A");
            check_lowercase(&after, &after.to_lowercase());
            let tail = format!("AΣ{scalar}");
            check_lowercase(&tail, &tail.to_lowercase());
        }
    }

    #[test]
    fn detects_duplicates_across_option_slots() {
        let options = ["One", "ΟΣ", "İ", "açaí", "বাংলা", "ος"].map(String::from);
        assert_eq!(has_duplicate_options(&options), Some(true));
        assert_eq!(has_duplicate_options(&options[..5]), Some(false));
        let options = ["ΟΣ", "οσ", "İ", "i\u{307}"].map(String::from);
        assert_eq!(has_duplicate_options(&options[..2]), Some(false));
        assert_eq!(has_duplicate_options(&options), Some(true));
    }
}
