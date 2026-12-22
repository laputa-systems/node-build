##! Segmenter UTF-16 witness generator for the frozen grapheme corpus.

use common

proc hex4(value: Int) -> Str {
  let digits = "0123456789ABCDEF"
  var text = ""
  var rest = value
  for _ in range(4) {
    text = digits[rest % 16..rest % 16 + 1] + text
    rest = rest / 16
  }
  text
}

proc parse_hex_digit(text: Str) -> Int {
  var value = 0
  for index in range(text.byte_len()) {
    let byte = text.byte_at(index) ?? 0
    let digit = if byte >= 48 and byte <= 57 {
      byte - 48
    } else if byte >= 65 and byte <= 70 {
      byte - 55
    } else if byte >= 97 and byte <= 102 {
      byte - 87
    } else {
      0
    }
    value = value * 16 + digit
  }
  value
}

proc utf16_units(encoded: Str) -> List[Int] {
  var units: List[Int] = []
  var index = 0
  let length = encoded.count_chars()
  while index < length {
    let character = encoded[index..index + 1]
    if character == "\\" {
      if index + 1 < length {
        let escaped = encoded[index + 1..index + 2]
        if escaped == "u" and index + 6 <= length {
          units += [parse_hex_digit(encoded[index + 2..index + 6])]
          index += 6
          continue
        }
        let mapped = if escaped == "n" { 10 } else if escaped == "t" { 9 } else if escaped == "r" { 13 } else if escaped == "b" { 8 } else if escaped == "f" { 12 } else if escaped == "\"" { 34 } else if escaped == "\\" { 92 } else if escaped == "/" { 47 } else { 0 }
        if mapped > 0 {
          units += [mapped]
          index += 2
          continue
        }
      }
    }
    let scalar = character.ord() ?? 0
    if scalar <= 65535 {
      units += [scalar]
    } else {
      let adjusted = scalar - 65536
      units += [55296 + adjusted / 1024, 56320 + adjusted % 1024]
    }
    index += 1
  }
  units
}

proc main() -> Result[Unit, Error] {
  let root = fs.cwd()?.resolve()?
  let text = (root / "tests" / "segmenter-small-icu.json").read_text()?
  let input_pattern = regex.compile("\"input\":\"((?:[^\"\\\\]|\\\\.)*)\"")?
  let entries_pattern = regex.compile("\"entries\":\\[(.*?)\\]")?
  for line in text.lines() {
    if !("\"granularity\":\"grapheme\"" in line) or !("\"result\":" in line) {
      continue
    }
    let input_capture = input_pattern.captures(line)
    if input_capture.len() < 2 {
      continue
    }
    let entries_capture = entries_pattern.captures(line)
    if entries_capture.len() < 2 {
      continue
    }
    var boundaries: Set[Int] = set.empty()
    let entry_bytes = entries_capture[1]
    var cursor = 0
    while cursor < entry_bytes.byte_len() {
      let rest = entry_bytes.byte_slice(cursor)
      let found = rest.find("\"index\":")
      if found == null {
        break
      }
      let start = cursor + (found ?? 0) + "\"index\":".byte_len()
      var end = start
      while end < entry_bytes.byte_len() {
        let byte = entry_bytes.byte_at(end) ?? 0
        if byte < 48 or byte > 57 {
          break
        }
        end += 1
      }
      let number = entry_bytes.byte_slice(start, end - start).parse_int() ?? 0
      boundaries = boundaries.add(number)
      cursor = end
    }
    let units = utf16_units(input_capture[1])
    var fields: List[Str] = []
    var unit_index = 0
    for unit in units {
      fields += [if unit_index in boundaries { "÷" } else { "×" }]
      fields += [hex4(unit)]
      unit_index += 1
    }
    fields += ["÷"]
    print (fields.join(separator: " "))
  }
  Ok(())
}

match main() {
  Ok(_) => { exit 0 }
  Err(failure) => {
    eprint $failure.message
    exit 1
  }
}
