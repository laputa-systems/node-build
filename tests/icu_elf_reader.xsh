##! Read observations from GNU readelf text without inferring linkage policy.
## A symbol row with its kind, binding, section and reported size.
export type Symbol = {name: Str, kind: Str, binding: Str, section: Str, size: Str}

## Extract symbol rows including defined and undefined entries.
export pure symbols(text: Str) -> List[Symbol] {
  collect {
    for line in text.split("\n") {
      let fields = [field for field in line.trim().split(" ") if field != ""]
      if fields.len() >= 8 and rx"^[0-9]+:$".matches(fields[0]) {
        yield Symbol(name: fields[7], kind: fields[3], binding: fields[4], section: fields[6], size: fields[2])
      }
    }
  }
}

## Extract DT_NEEDED names without classifying their contents.
export pure dependencies(text: Str) -> List[Str] {
  collect {
    for line in text.split("\n") {
      if line.find("(NEEDED)") != null {
        let opened = line.split("[")
        if opened.len() == 2 {
          let closed = opened[1].split("]")
          yield closed[0] when closed.len() == 2
        }
      }
    }
  }
}
