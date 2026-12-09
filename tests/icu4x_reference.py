import json
from pathlib import Path

reference = Path(__file__).with_name("segmenter-small-icu.json")
for case in json.loads(reference.read_text(encoding="utf-8"))["cases"]:
    if case["granularity"] != "grapheme":
        continue
    encoded = case["input"].encode("utf-16-le", errors="surrogatepass")
    boundaries = {entry["index"] for entry in case["result"]["entries"]}
    fields = []
    for index in range(0, len(encoded), 2):
        fields.append("÷" if index // 2 in boundaries else "×")
        fields.append(f"{int.from_bytes(encoded[index:index + 2], 'little'):04X}")
    print(*fields, "÷")
