//! Conservative later-revision classification for signed PDFs. Objects are
//! byte-scanned rather than xref-trusted; unanalyzable structure degrades to
//! `unknown`. New objects are inert unless wired in through a modification.

pub fn classify_later_modifications(bytes: &[u8], signed_end: usize) -> &'static str {
    let signed_end = signed_end.min(bytes.len());
    if bytes[signed_end..]
        .iter()
        .all(|byte| byte.is_ascii_whitespace())
    {
        return "none";
    }
    let signed = &bytes[..signed_end];
    let trailing = &bytes[signed_end..];
    // #HH escapes must not hide object/xref streams; decoding is used only
    // for detection, never comparison (it can corrupt strings toward equality).
    let decoded_signed = decode_names(signed);
    let decoded_trailing = decode_names(trailing);
    if contains(&decoded_signed, b"/ObjStm")
        || contains(&decoded_trailing, b"/ObjStm")
        || contains(&decoded_trailing, b"/XRef")
        || xref_anomaly(trailing, signed_end)
    {
        return "unknown";
    }
    let Some(added) = scan_objects(trailing, true) else {
        return "unknown";
    };
    if added.is_empty() {
        return "unknown";
    }
    let inventory = scan_objects(signed, false).unwrap_or_default();
    // Scanning cannot distinguish real pre-signature redefinitions from
    // phantom objects inside signed stream data; duplicates are unanalyzable.
    let mut numbers = std::collections::HashSet::new();
    if inventory
        .iter()
        .any(|object| !numbers.insert(object.number))
    {
        return "unknown";
    }
    let mut unknown = false;
    for object in &added {
        let Some(old) = inventory
            .iter()
            .rev()
            .find(|candidate| candidate.number == object.number)
        else {
            continue;
        };
        match classify_modification(&old.body, &object.body) {
            Verdict::Confined => {}
            Verdict::Forbidden => return "forbidden",
            Verdict::Unknown => unknown = true,
        }
    }
    if unknown { "unknown" } else { "permitted" }
}

fn decode_names(region: &[u8]) -> Vec<u8> {
    let hex = |byte: &u8| (*byte as char).to_digit(16);
    let mut out = Vec::with_capacity(region.len());
    let mut index = 0usize;
    while index < region.len() {
        let (high, low) = (
            region.get(index + 1).and_then(hex),
            region.get(index + 2).and_then(hex),
        );
        if region[index] == b'#'
            && let (Some(high), Some(low)) = (high, low)
        {
            out.push((high * 16 + low) as u8);
            index += 3;
        } else {
            out.push(region[index]);
            index += 1;
        }
    }
    out
}

fn xref_entries(region: &[u8]) -> Vec<(usize, u8)> {
    region
        .split(|byte| *byte == b'\n' || *byte == b'\r')
        .filter_map(|line| {
            let shape = (line.len() == 18 || line.len() == 19)
                && line[..10].iter().all(u8::is_ascii_digit)
                && line[10] == b' '
                && line[11..16].iter().all(u8::is_ascii_digit)
                && line[16] == b' '
                && matches!(line[17], b'n' | b'f');
            if !shape {
                return None;
            }
            let offset: usize = std::str::from_utf8(&line[..10]).ok()?.parse().ok()?;
            Some((offset, line[17]))
        })
        .collect()
}

// xref anomalies the scanner cannot account for: free entries signal deletions
// (the object-zero head entry at offset 0 is always present and ignored), and
// entries pointing back into the signed region enable aliasing redefinitions.
fn xref_anomaly(region: &[u8], signed_end: usize) -> bool {
    xref_entries(region).iter().any(|(offset, kind)| {
        (*kind == b'n' && *offset < signed_end) || (*kind == b'f' && *offset != 0)
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    Confined,
    Forbidden,
    Unknown,
}

struct ObjectDef {
    number: u32,
    body: Vec<u8>,
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

// Strict mode treats a header without endobj as anomalous: readers tolerate
// it when xref supplies the extent, so silence would hide objects.
fn scan_objects(region: &[u8], strict: bool) -> Option<Vec<ObjectDef>> {
    let mut objects = Vec::new();
    let mut index = 0usize;
    while index + 8 < region.len() {
        if let Some((number, body_start)) = object_header(region, index) {
            let Some(end) = find_endobj(region, body_start) else {
                if strict {
                    return None;
                }
                index += 1;
                continue;
            };
            objects.push(ObjectDef {
                number,
                body: region[body_start..end].to_vec(),
            });
            index = end + 6;
            continue;
        }
        index += 1;
    }
    Some(objects)
}

// Readers locate objects through xref offsets regardless of preceding bytes.
fn object_header(region: &[u8], index: usize) -> Option<(u32, usize)> {
    if !region[index].is_ascii_digit() {
        return None;
    }
    let (number, after) = scan_number(region, index)?;
    let (_gen, gen_end) = scan_number(region, skip_ws(region, after))?;
    let after_gen = skip_ws(region, gen_end);
    (region.get(after_gen..after_gen + 3) == Some(b"obj")).then(|| (number, after_gen + 3))
}

fn skip_ws(region: &[u8], mut index: usize) -> usize {
    while index < region.len() && (region[index].is_ascii_whitespace() || region[index] == 0) {
        index += 1;
    }
    index
}

fn scan_number(region: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut end = start;
    while end < region.len() && region[end].is_ascii_digit() {
        end += 1;
    }
    if end == start {
        return None;
    }
    let text = std::str::from_utf8(&region[start..end]).ok()?;
    let number: u32 = text.parse().ok()?;
    Some((number, end))
}

fn find_endobj(region: &[u8], start: usize) -> Option<usize> {
    (start..region.len().saturating_sub(5)).find(|index| &region[*index..index + 6] == b"endobj")
}

fn verdict(pass: bool, fail: Verdict) -> Verdict {
    if pass { Verdict::Confined } else { fail }
}

fn classify_modification(old: &[u8], new: &[u8]) -> Verdict {
    if old == new {
        return Verdict::Confined;
    }
    if is_stream(old) || is_stream(new) {
        return if contains(old, b"/Metadata") {
            Verdict::Unknown
        } else {
            Verdict::Forbidden
        };
    }
    let (Some(old_entries), Some(new_entries)) = (shallow_entries(old), shallow_entries(new))
    else {
        return Verdict::Unknown;
    };
    let changed = changed_keys(&old_entries, &new_entries);
    if entry(&old_entries, b"Type") == Some(b"/Pages") {
        return Verdict::Forbidden;
    }
    if entry(&old_entries, b"Type") == Some(b"/Page") {
        let pass = changed == [b"Annots"] && extends(&old_entries, &new_entries, b"Annots");
        return verdict(pass, Verdict::Forbidden);
    }
    if entry(&old_entries, b"FT") == Some(b"/Sig") {
        return verdict(changed == [b"V"], Verdict::Unknown);
    }
    if entry(&old_entries, b"Type") == Some(b"/Catalog") {
        return Verdict::Unknown;
    }
    if value_of(&old_entries, b"Fields").is_some() {
        let pass = changed == [b"Fields"] && extends(&old_entries, &new_entries, b"Fields");
        return verdict(pass, Verdict::Unknown);
    }
    Verdict::Unknown
}

fn is_stream(body: &[u8]) -> bool {
    contains(body, b"\nstream") || contains(body, b"\rstream")
}

type Entries<'a> = Vec<(&'a [u8], Vec<&'a [u8]>)>;

fn value_of<'a>(entries: &Entries<'a>, key: &[u8]) -> Option<Vec<&'a [u8]>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value.clone())
}

fn entry<'a>(entries: &Entries<'a>, key: &[u8]) -> Option<&'a [u8]> {
    value_of(entries, key).and_then(|value| (value.len() == 1).then(|| value[0]))
}

fn changed_keys<'a>(old: &Entries<'a>, new: &Entries<'a>) -> Vec<&'a [u8]> {
    let mut keys: Vec<&[u8]> = old.iter().map(|(key, _)| *key).collect();
    for (key, _) in new {
        if !keys.contains(key) {
            keys.push(key);
        }
    }
    keys.into_iter()
        .filter(|key| value_of(old, key) != value_of(new, key))
        .collect()
}

fn extends(old: &Entries, new: &Entries, key: &[u8]) -> bool {
    fn inner(value: Vec<&[u8]>) -> Option<Vec<&[u8]>> {
        (value.len() >= 2 && value.first() == Some(&b"[".as_slice()))
            .then_some(value[1..value.len() - 1].to_vec())
    }
    let (Some(old_inner), Some(new_inner)) = (
        value_of(old, key).and_then(inner),
        value_of(new, key).and_then(inner),
    ) else {
        return false;
    };
    new_inner.len() > old_inner.len() && new_inner[..old_inner.len()] == old_inner[..]
}

fn shallow_entries(body: &[u8]) -> Option<Entries<'_>> {
    let tokens = tokenize(body);
    if tokens.first() != Some(&b"<<".as_slice()) {
        return None;
    }
    let mut entries = Vec::new();
    let mut index = 1usize;
    while index < tokens.len() {
        if tokens[index] == b">>" {
            return Some(entries);
        }
        let key = tokens[index];
        // duplicate keys are reader-dependent (first-vs-last wins): unanalyzable
        if !key.starts_with(b"/") || entries.iter().any(|(seen, _)| *seen == &key[1..]) {
            return None;
        }
        let (value, next) = read_value(&tokens, index + 1)?;
        entries.push((&key[1..], value));
        index = next;
    }
    None
}

fn read_value<'a>(tokens: &[&'a [u8]], start: usize) -> Option<(Vec<&'a [u8]>, usize)> {
    let first = *tokens.get(start)?;
    if first == b"[" || first == b"<<" {
        let mut depth = 0i32;
        let mut end = start;
        while end < tokens.len() {
            if matches!(tokens[end], b"[" | b"<<") {
                depth += 1;
            }
            if matches!(tokens[end], b"]" | b">>") {
                depth -= 1;
                if depth == 0 {
                    return Some((tokens[start..=end].to_vec(), end + 1));
                }
            }
            end += 1;
        }
        return None;
    }
    let numeric = |token: &[u8]| token.iter().all(u8::is_ascii_digit) && !token.is_empty();
    if numeric(first)
        && tokens.get(start + 1).is_some_and(|token| numeric(token))
        && tokens.get(start + 2) == Some(&b"R".as_slice())
    {
        return Some((tokens[start..start + 3].to_vec(), start + 3));
    }
    Some((vec![first], start + 1))
}

fn tokenize(body: &[u8]) -> Vec<&[u8]> {
    let mut tokens = Vec::new();
    let mut index = 0usize;
    while index < body.len() {
        let byte = body[index];
        if byte.is_ascii_whitespace() || byte == 0 {
            index += 1;
        } else if byte == b'%' {
            while index < body.len() && body[index] != b'\n' {
                index += 1;
            }
        } else if byte == b'<' {
            if index + 1 < body.len() && body[index + 1] == b'<' {
                tokens.push(&body[index..index + 2]);
                index += 2;
            } else {
                let start = index;
                while index < body.len() && body[index] != b'>' {
                    index += 1;
                }
                tokens.push(&body[start..(index + 1).min(body.len())]);
                index += 1;
            }
        } else if byte == b'>' {
            let wide = index + 1 < body.len() && body[index + 1] == b'>';
            let width = if wide { 2 } else { 1 };
            tokens.push(&body[index..index + width]);
            index += width;
        } else if byte == b'[' || byte == b']' || byte == b')' {
            tokens.push(&body[index..index + 1]);
            index += 1;
        } else if byte == b'(' {
            // literal strings are compared, never interpreted; unbalanced or
            // escaped parentheses mistokenize toward `unknown`, never toward pass
            let start = index;
            while index < body.len() && body[index] != b')' {
                index += 1;
            }
            tokens.push(&body[start..(index + 1).min(body.len())]);
            index += 1;
        } else {
            let start = index;
            while index < body.len()
                && !body[index].is_ascii_whitespace()
                && !matches!(
                    body[index],
                    b'<' | b'>' | b'[' | b']' | b'(' | b')' | b'%' | 0
                )
            {
                index += 1;
            }
            tokens.push(&body[start..index]);
        }
    }
    tokens
}
