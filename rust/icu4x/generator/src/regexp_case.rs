use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

type Mappings = BTreeMap<u32, u32>;

fn codepoint(text: &str) -> Result<u32, Box<dyn Error>> {
    Ok(u32::from_str_radix(text.trim(), 16)?)
}

fn records(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines().filter_map(|line| {
        let line = line.split('#').next()?.trim();
        (!line.is_empty()).then(|| line.split(';').map(str::trim).collect())
    })
}

fn simple_folds(ucd: &Path) -> Result<Mappings, Box<dyn Error>> {
    let mut mappings = Mappings::new();
    for fields in records(&fs::read_to_string(ucd.join("CaseFolding.txt"))?) {
        let [source, status, target, ..] = fields.as_slice() else {
            return Err("invalid CaseFolding record".into());
        };
        if matches!(*status, "C" | "S") {
            mappings.insert(codepoint(source)?, codepoint(target)?);
        }
    }
    Ok(mappings)
}

fn legacy_uppercase(ucd: &Path) -> Result<Mappings, Box<dyn Error>> {
    let mut mappings = Mappings::new();
    for fields in records(&fs::read_to_string(ucd.join("UnicodeData.txt"))?) {
        let [source, .., upper, _, _] = fields.as_slice() else {
            return Err("invalid UnicodeData record".into());
        };
        if !upper.is_empty() {
            mappings.insert(codepoint(source)?, codepoint(upper)?);
        }
    }
    for fields in records(&fs::read_to_string(ucd.join("SpecialCasing.txt"))?) {
        let [source, _, _, uppercase, condition, ..] = fields.as_slice() else {
            return Err("invalid SpecialCasing record".into());
        };
        if condition.is_empty() {
            let source = codepoint(source)?;
            let mut upper = uppercase.split_whitespace();
            match (upper.next(), upper.next()) {
                (Some(target), None) => {
                    mappings.insert(source, codepoint(target)?);
                }
                _ => {
                    mappings.remove(&source);
                }
            }
        }
    }
    mappings.retain(|&source, target| {
        source <= 0xffff && *target <= 0xffff && (*target >= 0x80 || source < 0x80)
    });
    Ok(mappings)
}

fn emit_tables(output: &mut String, name: &str, mappings: Mappings) -> Result<(), Box<dyn Error>> {
    let mut classes = BTreeMap::<u32, Vec<u32>>::new();
    for (&point, &key) in &mappings {
        if mappings.get(&key).is_some_and(|&target| target != key) {
            return Err(format!("non-idempotent {name} case mapping at U+{point:04X}").into());
        }
        if point != key {
            classes.entry(key).or_insert_with(|| vec![key]).push(point);
        }
    }
    let mut index = BTreeMap::new();
    let mut members = Vec::new();
    for (key, mut class) in classes {
        class.sort_unstable();
        let offset = members.len();
        for &point in &class {
            index.insert(point, (key, offset));
        }
        members.push(class.len() as u32);
        members.extend(class);
    }
    writeln!(output, "constexpr CaseEntry k{name}Index[] = {{")?;
    for (point, (key, offset)) in index {
        writeln!(output, "    {{0x{point:X}, 0x{key:X}, {offset}}},")?;
    }
    writeln!(output, "}};\nconstexpr uint32_t k{name}Members[] = {{")?;
    for chunk in members.chunks(12) {
        output.push_str("   ");
        for member in chunk {
            write!(output, " 0x{member:X},")?;
        }
        output.push('\n');
    }
    writeln!(output, "}};")?;
    Ok(())
}

pub(super) fn generate(ucd: &Path, output: &Path) -> Result<(), Box<dyn Error>> {
    let mut tables = String::from("// Generated from Unicode Character Database case mappings.\n");
    emit_tables(&mut tables, "Unicode", simple_folds(ucd)?)?;
    emit_tables(&mut tables, "Legacy", legacy_uppercase(ucd)?)?;
    fs::write(output.join("node-regexp-case-data.h"), tables)?;
    Ok(())
}
