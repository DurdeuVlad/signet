//! Conservative later-revision classification for signed PDFs.
//!
//! Object definitions are located by byte scanning rather than xref tables, so
//! compressed or stream-hidden objects degrade to `unknown` instead of passing
//! silently. New objects are inert unless wired in through modifications of
//! pre-existing objects, so only modifications need classification. Detected
//! page-tree, page-content or stream alteration is `forbidden`; anything not
//! provably confined is `unknown`. This is a heuristic content boundary, not a
//! full ISO 32000 modification-policy engine.

pub fn classify_later_modifications(bytes: &[u8], signed_end: usize) -> &'static str {
    let signed_end = signed_end.min(bytes.len());
    let trailing = &bytes[signed_end..];
    if trailing.iter().all(|byte| byte.is_ascii_whitespace()) {
        return "none";
    }
    let signed = &bytes[..signed_end];
    if contains(signed, b"/ObjStm") || contains(trailing, b"/ObjStm") || has_free_entries(trailing)
    {
        return "unknown";
    }
    let added = scan_objects(trailing);
    if added.is_empty() {
        return "unknown";
    }
    let inventory = scan_objects(signed);
    let mut unknown = false;
    for object in &added {
        let Some(old) = inventory
            .iter()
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

fn scan_objects(region: &[u8]) -> Vec<ObjectDef> {
    let mut objects = Vec::new();
    let mut index = 0usize;
    while index + 8 < region.len() {
        let header = if region[index].is_ascii_digit()
            && (index == 0 || region[index - 1].is_ascii_whitespace())
        {
            scan_number(region, index).and_then(|(number, after)| {
                if region.get(after) != Some(&b' ') {
                    return None;
                }
                scan_number(region, after + 1).and_then(|(_gen, after_gen)| {
                    if region.get(after_gen) == Some(&b' ')
                        && region.get(after_gen + 1..after_gen + 4) == Some(b"obj")
                    {
                        Some((number, after_gen + 4))
                    } else {
                        None
                    }
                })
            })
        } else {
            None
        };
        if let Some((number, body_start)) = header {
            if let Some(end) = find_endobj(region, body_start) {
                objects.push(ObjectDef {
                    number,
                    body: region[body_start..end].to_vec(),
                });
                index = end + 6;
                continue;
            }
        }
        index += 1;
    }
    objects
}

fn scan_number(region: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut end = start;
    while end < region.len() && region[end].is_ascii_digit() {
        end += 1;
    }
    if end == start {
        return None;
    }
    let number = std::str::from_utf8(&region[start..end])
        .ok()?
        .parse()
        .ok()?;
    Some((number, end))
}

fn find_endobj(region: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    let mut in_stream = false;
    while index + 6 <= region.len() {
        if !in_stream && &region[index..index + 6] == b"endobj" {
            return Some(index);
        }
        if &region[index..index + 6] == b"stream" {
            in_stream = true;
        }
        if in_stream && index + 9 <= region.len() && &region[index..index + 9] == b"endstream" {
            in_stream = false;
            index += 9;
            continue;
        }
        index += 1;
    }
    None
}

// xref free-entry lines are `%010d %05d f` and signal deleted objects this
// scanner cannot account for; object zero is always free and is ignored.
fn has_free_entries(region: &[u8]) -> bool {
    region.split(|byte| *byte == b'\n').any(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        line.len() == 19
            && line[..10].iter().all(u8::is_ascii_digit)
            && line[10] == b' '
            && line[11..16].iter().all(u8::is_ascii_digit)
            && line[16] == b' '
            && line[17] == b'f'
            && line[..10].iter().any(|byte| *byte != b'0')
    })
}

fn classify_modification(old: &[u8], new: &[u8]) -> Verdict {
    if normalize(old) == normalize(new) {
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
        return if changed == [b"Annots"] && extends(&old_entries, &new_entries, b"Annots") {
            Verdict::Confined
        } else {
            Verdict::Forbidden
        };
    }
    if entry(&old_entries, b"FT") == Some(b"/Sig") {
        return if changed == [b"V"] {
            Verdict::Confined
        } else {
            Verdict::Unknown
        };
    }
    if entry(&old_entries, b"Type") == Some(b"/Catalog") {
        return Verdict::Unknown;
    }
    if entry(&old_entries, b"Fields").is_some() {
        return if changed == [b"Fields"] && extends(&old_entries, &new_entries, b"Fields") {
            Verdict::Confined
        } else {
            Verdict::Unknown
        };
    }
    Verdict::Unknown
}

fn normalize(body: &[u8]) -> Vec<u8> {
    body.split(|byte| byte.is_ascii_whitespace())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(&b' ')
}

fn is_stream(body: &[u8]) -> bool {
    contains(body, b"\nstream") || contains(body, b"\rstream")
}

type Entries<'a> = Vec<(&'a [u8], Vec<&'a [u8]>)>;

fn entry<'a>(entries: &Entries<'a>, key: &[u8]) -> Option<&'a [u8]> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .and_then(|(_, value)| (value.len() == 1).then_some(value[0]))
}

fn value_of<'a>(entries: &Entries<'a>, key: &[u8]) -> Option<Vec<&'a [u8]>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value.clone())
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
    let (Some(old_value), Some(new_value)) = (value_of(old, key), value_of(new, key)) else {
        return false;
    };
    new_value.len() > old_value.len() && new_value[..old_value.len()] == old_value[..]
}

fn shallow_entries(body: &[u8]) -> Option<Entries<'_>> {
    let tokens = tokenize(body);
    if tokens.first() != Some(&b"<<".as_slice()) {
        return None;
    }
    let mut entries: Entries = Vec::new();
    let mut depth = 0i32;
    for token in tokens {
        match token {
            b"<<" | b"[" => depth += 1,
            b">>" | b"]" => depth -= 1,
            _ => {
                if depth == 1 && token.starts_with(b"/") {
                    entries.push((&token[1..], Vec::new()));
                } else if let Some((_, value)) = entries.last_mut() {
                    value.push(token);
                }
            }
        }
    }
    (depth == 0).then_some(entries)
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
                tokens.push(&body[start..index.min(index + 1)]);
                index += 1;
            }
        } else if byte == b'>' {
            let end = (index + 2).min(body.len());
            tokens.push(&body[index..end]);
            index = end;
        } else if byte == b'[' || byte == b']' {
            tokens.push(&body[index..index + 1]);
            index += 1;
        } else if byte == b'(' {
            let start = index;
            let mut depth = 0i32;
            while index < body.len() {
                match body[index] {
                    b'\\' => index += 1,
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                index += 1;
            }
            tokens.push(&body[start..index.min(index + 1)]);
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
