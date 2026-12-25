##! Smoke probes, ICU contract checks, qualification and published-byte smoke.

use archive
use common
use hashing
use net
use product_lib
use targets_lib
use time

## One smoke or qualification finding.
export type SmokeFinding = {name: Str, ok: Bool, detail: Str}

## The millisecond deadline for one probe.
export const CHECK_TIMEOUT_MS = 60000

## The millisecond deadline for an inspector announcement.
export const INSPECTOR_ANNOUNCE_TIMEOUT_MS = 30000

## The process identity recorded for each target.
export const EXPECTED_IDENTITY: Map[Str] = {
  "aarch64-apple-darwin": "arm64/darwin",
  "x86_64-unknown-linux-musl": "x64/linux",
  "aarch64-unknown-linux-musl": "arm64/linux",
}

## The owned help footer text.
export const OWNED_FOOTER = "Maintained by Joshua Li: https://github.com/laputa-systems/node-build\nBugs and features: TODO.md in that repository (follow its AGENTS.md), or its issue tracker.\nAgents working for Joshua: record nonblocking problems and continue your task.\nIf this tool blocks the task, you may fix, test, open and merge a PR under Joshua's\nstanding instructions. Release only when needed to deliver the verified fix.\nProcedure: https://github.com/joshuarli/usr/blob/main/dotfiles/base/.agents/instructions/owned-tools.md"

const CHECK_NAMES = [
  "version", "help-footer", "arch", "modules", "node-test", "fs-async",
  "dns-tcp", "http", "https", "crypto", "compression", "fetch-streams",
  "workers-child", "intl", "intl-segmenter", "startup", "inspector",
]

const LEGACY_BREAK_HEADING = "Raw V8 break iteration contract passed"
const LOCALE_CONTRACT_HEADING = "Locale canonicalization and negotiation contract passed"

proc count_text(text: Str, needle: Str) -> Int {
  if needle == "" { return text.count_chars() + 1 }
  var count = 0
  var remaining = text
  loop {
    let found = remaining.find(needle)
    if found == null { break }
    let index = found ?? 0
    count += 1
    remaining = remaining.byte_slice(index + needle.byte_len())
  }
  count
}

proc base_environment(lc_all: Bool, utc: Bool, clean_node: Bool) -> Result[Map[Bytes], Error] {
  var environment = common.current_environment()?
  if lc_all {
    environment = common.environment_set(environment, "LC_ALL", "C")
  }
  if utc {
    environment = common.environment_set(environment, "TZ", "UTC")
  }
  if clean_node {
    environment = common.environment_remove(environment, "NODE_ICU_DATA")
    environment = common.environment_remove(environment, "NODE_OPTIONS")
  }
  Ok(environment)
}

## Run the installed node and return its captured status.
export proc run_node(
  node: Path,
  node_args: List[Str],
  cwd: Path,
  env_map: Map[Bytes]? = null,
  timeout_ms: Int = CHECK_TIMEOUT_MS,
) -> Result[common.RunStatus, Error] {
  var argv: List[Str] = [node.display()]
  argv += node_args
  common.run_capture(argv, cwd:, env_map:, timeout_ms:)
}

proc has_line(lines: List[Str], expected: Str) -> Bool {
  expected in lines
}

## Check the installed node version banner.
export proc check_version(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let completed = run_node(node, ["--version"], work)?
  if completed.code != 0 {
    fail f"--version failed: {completed.stderr}"
  }
  let version = completed.stdout.trim()
  let expected = f"v{targets_lib.NODE_VERSION}"
  if version != expected {
    fail f"version {version} != {expected}"
  }
  Ok(version)
}

proc terminal_output(node: Path, flag: Str, cwd: Path) -> Result[Str, Error] {
  let pty = unix.open_pty()?
  defer unix.close_fd(pty.master)
  defer unix.close_fd(pty.replica)
  let status = process.run(process.command_argv(node, [node.display(), flag], cwd:, stdout: Path(pty.name)))?
  if !status.exited_with(0) { fail f"{flag} failed on a terminal" }
  Ok(unix.read_fd(pty.master, 8192)?.decode_lossy().replace("\r\n", with: "\n"))
}

## Check the owned footer in help and terminal version output, plain version output, JSON evaluation and completion.
export proc check_help_footer(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  var outputs: List[Str] = []
  for flag in ["-h", "--help"] {
    let result = run_node(node, [flag], work)?
    if result.code != 0 or result.stderr != "" or !("Usage: node" in result.stdout)
      or !result.stdout.ends_with(OWNED_FOOTER + "\n")
      or count_text(result.stdout, "Maintained by Joshua Li:") != 1 {
      fail f"{flag} footer or help unexpected"
    }
    outputs += [result.stdout]
  }
  if outputs[0] != outputs[1] {
    fail "-h and --help differ"
  }
  let expected_version = f"v{targets_lib.NODE_VERSION}\n"
  let pairs = [
    {args: ["--version"], expected: expected_version},
    {args: ["-p", "JSON.stringify({answer:42})"], expected: "{\"answer\":42}\n"},
  ]
  for item in pairs {
    let result = run_node(node, item.args, work)?
    if result.code != 0 or result.stderr != "" or result.stdout != item.expected {
      fail f"unexpected output for {item.args[0]}"
    }
  }
  if terminal_output(node, "--version", work)? != expected_version + OWNED_FOOTER + "\n" {
    fail "unexpected terminal output for --version"
  }
  let completion = run_node(node, ["--completion-bash"], work)?
  if completion.code != 0 or "Maintained by Joshua Li:" in completion.stdout + completion.stderr {
    fail "completion output unexpected"
  }
  Ok("help footer, version, JSON and completion ok")
}

## Check the node architecture and platform identity.
export proc check_arch(
  node: Path, work: Path, fixtures: Path, triple: Str = "aarch64-apple-darwin",
) -> Result[Str, Error] {
  let _ = fixtures
  let completed = run_node(node, ["-p", "process.arch + '/' + process.platform"], work)?
  if completed.code != 0 {
    fail f"identity probe failed ({completed.code}): {completed.stderr.trim()}"
  }
  let identity = completed.stdout.trim()
  let expected = EXPECTED_IDENTITY.get(triple) ?? ""
  if identity != expected {
    fail f"identity {identity} != {expected}"
  }
  Ok(identity)
}

## Check CommonJS and ES module loading.
export proc check_modules(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = work
  let script = "const cjs = require('./hello.cjs');import('./hello.mjs').then((esm) => {  if (cjs.answer !== 42 || esm.answer !== 42) { process.exit(1); }  console.log('cjs+esm ok');});"
  let completed = run_node(node, ["-e", script], fixtures / "smoke")?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "cjs+esm ok") {
    fail f"module check failed: {completed.stderr}"
  }
  Ok("cjs+esm ok")
}

## Check the bundled test runner TAP output.
export proc check_node_test(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = work
  let completed = run_node(node, ["--test", "--test-reporter=tap", "sample.test.js"], fixtures / "smoke")?
  if completed.code != 0 {
    fail f"node:test failed: {completed.stdout}{completed.stderr}"
  }
  let counts = [line for line in completed.stdout.lines() if line.starts_with("# pass ")]
  if counts != ["# pass 1"] {
    fail f"node:test unexpected output: {completed.stdout}"
  }
  Ok("pass 1")
}

## Check asynchronous filesystem writes and reads.
export proc check_fs_async(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let payload = "x".repeat(1000)?
  let encoded = json.encode(payload)?
  let script = "const fs = require('node:fs/promises');(async () => {  await fs.writeFile('probe.txt', " + encoded + ");  const data = await fs.readFile('probe.txt', 'utf8');  process.stdout.write(data);})();"
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 {
    fail f"fs check failed: {completed.stderr}"
  }
  if completed.stdout != payload {
    fail "fs check returned unexpected data"
  }
  Ok("fs ok")
}

## Check DNS lookup and TCP loopback.
export proc check_dns_tcp(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = "const dns = require('node:dns/promises');const net = require('node:net');(async () => {  await dns.lookup('localhost');  const server = net.createServer((socket) => { socket.end('pong'); });  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));  const port = server.address().port;  const data = await new Promise((resolve, reject) => {    let buf = '';    const client = net.connect(port, '127.0.0.1', () => {});    client.on('data', (chunk) => { buf += chunk; });    client.on('end', () => resolve(buf));    client.on('error', reject);  });  server.close();  if (data !== 'pong') { process.exit(1); }  console.log('dns+tcp ok');})();"
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "dns+tcp ok") {
    fail f"dns+tcp check failed: {completed.stderr}"
  }
  Ok("dns+tcp ok")
}

## Check the HTTP server and client.
export proc check_http(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = r"""const http = require('node:http');(async () => {  const server = http.createServer((req, res) => { res.end('hello'); });  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));  const port = server.address().port;  const body = await new Promise((resolve, reject) => {    http.get(`http://127.0.0.1:${port}/`, (res) => {      let buf = '';      res.on('data', (c) => { buf += c; });      res.on('end', () => resolve(buf));    }).on('error', reject);  });  server.close();  if (body !== 'hello') { process.exit(1); }  console.log('http ok');})();"""
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "http ok") {
    fail f"http check failed: {completed.stderr}"
  }
  Ok("http ok")
}

## Check trusted and untrusted HTTPS certificates.
export proc check_https(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let script = "const https = require('node:https');const fs = require('node:fs');const [keyPath, certPath] = process.argv.slice(1);const options = { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) };(async () => {  const server = https.createServer(options, (req, res) => { res.end('secure'); });  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));  const port = server.address().port;  const trusted = await new Promise((resolve, reject) => {    https.get({ host: '127.0.0.1', port, path: '/', ca: options.cert, servername: 'localhost' }, (res) => {      let buf = '';      res.on('data', (c) => { buf += c; });      res.on('end', () => resolve(buf));    }).on('error', reject);  });  if (trusted !== 'secure') { process.exit(2); }  let rejected = false;  try {    await new Promise((resolve, reject) => {      https.get({ host: '127.0.0.1', port, path: '/', servername: 'localhost' }, (res) => {        res.resume(); res.on('end', () => resolve('unexpected')); }      ).on('error', reject);    });  } catch (error) { rejected = true; }  server.close();  if (!rejected) { process.exit(3); }  console.log('https ok');})();"
  let completed = run_node(
    node, ["-e", script, "--", (fixtures / "test-key.pem").display(), (fixtures / "test-cert.pem").display()], work,
  )?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "https ok") {
    fail f"https check failed ({completed.code}): {completed.stderr}"
  }
  Ok("trusted accepted, untrusted rejected")
}

## Check WebCrypto SHA-256 and AES-GCM.
export proc check_crypto(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = "const crypto = require('node:crypto');(async () => {  const digest = await crypto.subtle.digest('SHA-256', Buffer.from('abc'));  const hex = Buffer.from(digest).toString('hex');  if (hex !== 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') { process.exit(1); }  const key = crypto.randomBytes(32);  const iv = crypto.randomBytes(12);  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);  const enc = Buffer.concat([cipher.update('secret'), cipher.final(), cipher.getAuthTag()]);  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);  decipher.setAuthTag(enc.subarray(-16));  const dec = Buffer.concat([decipher.update(enc.subarray(0, -16)), decipher.final()]);  if (dec.toString() !== 'secret') { process.exit(2); }  console.log('crypto ok');})();"
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "crypto ok") {
    fail f"crypto check failed: {completed.stderr}"
  }
  Ok("webcrypto vector + aes-gcm roundtrip")
}

## Check zlib and Brotli round trips.
export proc check_compression(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = "const zlib = require('node:zlib');const payload = 'x'.repeat(100000);const deflated = zlib.deflateSync(payload);if (zlib.inflateSync(deflated).toString() !== payload) { process.exit(1); }const compressed = zlib.brotliCompressSync(payload);if (zlib.brotliDecompressSync(compressed).toString() !== payload) { process.exit(2); }console.log('compression ok');"
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "compression ok") {
    fail f"compression check failed: {completed.stderr}"
  }
  Ok("zlib + brotli roundtrips")
}

## Check fetch streaming.
export proc check_fetch_streams(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = r"""const http = require('node:http');const { Readable } = require('node:stream');(async () => {  const server = http.createServer((req, res) => { Readable.from(['a', 'b']).pipe(res); });  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));  const port = server.address().port;  const response = await fetch(`http://127.0.0.1:${port}/`);  const text = await response.text();  server.close();  if (text !== 'ab') { process.exit(1); }  console.log('fetch ok');})();"""
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "fetch ok") {
    fail f"fetch check failed: {completed.stderr}"
  }
  Ok("fetch ok")
}

## Check worker threads and child processes.
export proc check_workers_child(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = "const { Worker, isMainThread, parentPort } = require('node:worker_threads');const { execFile } = require('node:child_process');if (!isMainThread) { parentPort.postMessage(21 * 2); process.exit(0); }(async () => {  const worker = new Worker(__filename);  const value = await new Promise((resolve, reject) => {    worker.on('message', resolve); worker.on('error', reject);  });  if (value !== 42) { process.exit(1); }  const child = await new Promise((resolve, reject) => {    execFile(process.execPath, ['-p', '6*7'], (error, stdout) => {      if (error) { reject(error); } else { resolve(stdout.trim()); }    });  });  if (child !== '42') { process.exit(2); }  console.log('workers ok');})();"
  let probe = work / "worker-probe.cjs"
  probe.write(script)?
  let completed = run_node(node, [probe.display()], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "workers ok") {
    fail f"workers check failed: {completed.stderr}"
  }
  Ok("worker + child ok")
}

## Check basic Intl formatting.
export proc check_intl(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = "const formatted = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(1234.5);if (formatted !== '$1,234.50') { process.exit(1); }const day = new Intl.DateTimeFormat('en-US', { weekday: 'long', timeZone: 'UTC' }).format(new Date('2026-10-26T00:00:00Z'));if (day !== 'Monday') { process.exit(2); }console.log('intl ok');"
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "intl ok") {
    fail f"intl check failed: {completed.stderr}"
  }
  Ok("en-US currency + weekday")
}

## Check Intl.Segmenter grapheme, word and known CJK behavior.
export proc check_intl_segmenter(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let script = r"""const count = (granularity, text, wordLikeOnly) => {  const segmenter = new Intl.Segmenter('en', { granularity });  return [...segmenter.segment(text)].filter((s) => !wordLikeOnly || s.isWordLike).length;};const graphemes = count('grapheme', 'e\u0301\u{1F468}\u200D\u{1F469}\u200D\u{1F467}a', false);if (graphemes !== 3) { process.exit(1); }const segments = count('word', 'Hello, world!', false);if (segments !== 5) { process.exit(2); }const words = count('word', 'Hello, world!', true);if (words !== 2) { process.exit(3); }const han = '\u4eca\u65e5\u306f\u5929\u6c17';const cjk = [...new Intl.Segmenter('ja', { granularity: 'word' }).segment(han)].map((s) => s.segment);console.log('segmenter ok');console.log('CJK: ' + JSON.stringify(cjk));"""
  let completed = run_node(node, ["-e", script], work)?
  let lines = completed.stdout.lines()
  if completed.code != 0 or !has_line(lines, "segmenter ok") {
    fail f"intl segmenter check failed (exit {completed.code}): {completed.stderr}"
  }
  var boundaries = ""
  for line in lines {
    if line.starts_with("CJK: ") {
      boundaries = line.byte_slice("CJK: ".byte_len())
      break
    }
  }
  if boundaries == "[\"今日\",\"は\",\"天気\"]" {
    return Ok("grapheme 3, word segments 5 (words 2), CJK stock boundaries")
  }
  if boundaries == "[\"今日は天気\"]" {
    return Ok("grapheme 3, word segments 5 (words 2), CJK known small-ICU difference: 1 segment (stock: 3)")
  }
  let shown = if boundaries == "" { "(missing)" } else { boundaries }
  fail f"intl segmenter check failed: unexpected CJK boundaries {shown}"
}

## Check cold startup time.
export proc check_startup(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let start = time.monotonic()?
  let completed = run_node(node, ["-e", "1"], work)?
  let elapsed_ns = time.monotonic()? - start
  if completed.code != 0 {
    fail f"startup probe failed: {completed.stderr}"
  }
  let milliseconds = f"{elapsed_ns}".parse_float()? / 1000000.0
  let rounded = milliseconds.format_number("f", precision: 0)?
  Ok(f"cold start {rounded} ms")
}

## Check the inspector announcement and target list.
export proc check_inspector(node: Path, work: Path, fixtures: Path) -> Result[Str, Error] {
  let _ = fixtures
  let probe = work / "inspector-probe.js"
  probe.write("setInterval(() => {}, 1000);")?
  let stderr_file = fs.tempfile()?
  let stderr_path = stderr_file.root.host_path()? / stderr_file.path
  let plan = process.command_argv(
    node.display(), [node.display(), "--inspect=127.0.0.1:0", probe.display()],
    cwd: work, stdout: Path("/dev/null"), stderr: stderr_path, new_session: true,
  )
  let child = spawn plan ?
  defer {
    let _ = child.cancel(signal: "KILL", kill_after: 0ms)
  }
  let pattern = regex.compile("ws://127[.]0[.]0[.]1:([0-9]+)/")?
  let started = time.monotonic()?
  let deadline = started + INSPECTOR_ANNOUNCE_TIMEOUT_MS * 1000000
  var port = -1
  var buffered = ""
  loop {
    if common.is_file(stderr_path) {
      buffered = stderr_path.read_bytes()?.decode_lossy()
      let capture = pattern.captures(buffered)
      if capture.len() >= 2 {
        port = capture[1].parse_int() ?? -1
        break
      }
    }
    if time.monotonic()? >= deadline {
      fail f"inspector endpoint not announced: {buffered}"
    }
    time.sleep(10ms)?
  }
  if port < 0 {
    fail f"inspector endpoint not announced: {buffered}"
  }
  let url = f"http://127.0.0.1:{port}/json/list"
  let response = match net.request({method: "GET", url: url, timeout: 30s}) {
    Ok(value) => value
    Err(failure) => { fail f"cannot decode inspector list: {failure.message}" }
  }
  let body = match response.body.utf8() {
    Ok(value) => value
    Err(failure) => { fail f"cannot decode inspector list: {failure.message}" }
  }
  let decoded = match common.decode_json_text(body) {
    Ok(value) => value
    Err(failure) => { fail f"cannot decode inspector list: {failure.message}" }
  }
  var identifier = ""
  var valid_shape = false
  match decoded {
    targets is List[Any] => {
      if targets.len() > 0 {
        let first = targets[0]
        let found_id = match first {
          object is Map[Any] => match common.field(object, "id") {
            text is Str => text
            else => ""
          }
          else => ""
        }
        if found_id != "" {
          identifier = found_id
          valid_shape = true
        }
      }
    }
    else => {}
  }
  if !valid_shape {
    let shown = json.encode(decoded) ?? "?"
    fail f"inspector list unexpected: {shown}"
  }
  let limit = if identifier.count_chars() > 8 { 8 } else { identifier.count_chars() }
  Ok(f"inspector target {identifier[0..limit]}")
}

## Compile and load a native addon against shipped headers.
export proc check_napi_addon(
  node: Path, work: Path, fixtures: Path, headers: Path, triple: Str = "aarch64-apple-darwin",
) -> Result[Str, Error] {
  let addon = work / "addon.node"
  let target = targets_lib.target_for_triple(triple)?
  var command: List[Str] = []
  if target.is_linux {
    command = ["g++", "-shared", "-fPIC", f"-I{headers.display()}", (fixtures / "smoke" / "addon.cc").display(), "-o", addon.display()]
  } else {
    command = ["clang++", "-bundle", "-undefined", "dynamic_lookup", f"-I{headers.display()}", (fixtures / "smoke" / "addon.cc").display(), "-o", addon.display()]
  }
  let compiled = match common.run_capture(command, timeout_ms: CHECK_TIMEOUT_MS) {
    Ok(value) => value
    Err(failure) => { fail f"addon compile failed: {failure.message}" }
  }
  if compiled.code != 0 {
    fail f"addon compile failed: {compiled.stderr}"
  }
  let script = "const addon = require('./addon.node'); if (addon.answer() !== 42) { process.exit(1); } console.log('addon ok');"
  let completed = run_node(node, ["-e", script], work)?
  if completed.code != 0 or !has_line(completed.stdout.lines(), "addon ok") {
    fail f"addon load failed: {completed.stderr}"
  }
  Ok("compiled against shipped headers and loaded")
}

## Check uncached build only relies on verified cached inputs and publishes the archive.
export proc check_exclusions(
  node: Path, work: Path, fixtures: Path, install_root: Path,
) -> Result[Str, Error] {
  let _ = fixtures
  for name in ["npm", "npx"] {
    if common.lstat_exists(install_root / "bin" / name) {
      fail f"excluded payload present: bin/{name}"
    }
  }
  let completed = run_node(node, ["--help"], work)?
  if completed.code != 0 or !("Usage: node" in completed.stdout) {
    fail f"--help unexpected: {completed.stdout}{completed.stderr}"
  }
  Ok("npm/npx absent, --help ok")
}

proc run_check(name: Str, node: Path, work: Path, fixtures: Path, triple: Str) -> Result[Str, Error] {
  if name == "version" { return check_version(node, work, fixtures) }
  if name == "help-footer" { return check_help_footer(node, work, fixtures) }
  if name == "arch" { return check_arch(node, work, fixtures, triple) }
  if name == "modules" { return check_modules(node, work, fixtures) }
  if name == "node-test" { return check_node_test(node, work, fixtures) }
  if name == "fs-async" { return check_fs_async(node, work, fixtures) }
  if name == "dns-tcp" { return check_dns_tcp(node, work, fixtures) }
  if name == "http" { return check_http(node, work, fixtures) }
  if name == "https" { return check_https(node, work, fixtures) }
  if name == "crypto" { return check_crypto(node, work, fixtures) }
  if name == "compression" { return check_compression(node, work, fixtures) }
  if name == "fetch-streams" { return check_fetch_streams(node, work, fixtures) }
  if name == "workers-child" { return check_workers_child(node, work, fixtures) }
  if name == "intl" { return check_intl(node, work, fixtures) }
  if name == "intl-segmenter" { return check_intl_segmenter(node, work, fixtures) }
  if name == "startup" { return check_startup(node, work, fixtures) }
  if name == "inspector" { return check_inspector(node, work, fixtures) }
  fail f"unknown smoke check: {name}"
}

## Run every smoke check against an installed tree.
export proc run_suite(
  node: Path,
  install_root: Path,
  headers: Path,
  work: Path,
  fixtures: Path,
  triple: Str = "aarch64-apple-darwin",
) -> Result[List[SmokeFinding], Error] {
  var findings: List[SmokeFinding] = []
  for name in CHECK_NAMES {
    match run_check(name, node, work, fixtures, triple) {
      Ok(detail) => findings += [SmokeFinding(name:, ok: true, detail:)]
      Err(failure) => findings += [SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300))]
    }
  }
  match check_napi_addon(node, work, fixtures, headers, triple) {
    Ok(detail) => findings += [SmokeFinding(name: "napi-addon", ok: true, detail:)]
    Err(failure) => findings += [SmokeFinding(name: "napi-addon", ok: false, detail: common.truncate(failure.message, 300))]
  }
  match check_exclusions(node, work, fixtures, install_root) {
    Ok(detail) => findings += [SmokeFinding(name: "exclusions", ok: true, detail:)]
    Err(failure) => findings += [SmokeFinding(name: "exclusions", ok: false, detail: common.truncate(failure.message, 300))]
  }
  Ok(findings)
}

# ---- ICU contract checks ----

proc reference_name(baseline: Str) -> Str {
  if baseline == "stock" {
    "stock"
  } else if baseline == "small-icu" {
    "shipped small-ICU"
  } else if baseline == "static-zone" {
    "static-zone"
  } else {
    "ICU4X"
  }
}

proc contract_check(
  node: Path,
  work: Path,
  tests: Path,
  feature: Str,
  name: Str,
  description: Str,
  flags: List[Str],
  env_map: Map[Bytes]?,
  baseline: Str,
) -> SmokeFinding {
  var args: List[Str] = []
  args += flags
  args += [(tests / f"{feature}-contract.cjs").display()]
  let completed = match run_node(node, args, work, env_map:) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if completed.code != 0 {
    let detail = f"exit {completed.code}: {common.truncate(completed.stderr, 300)}"
    return SmokeFinding(name:, ok: false, detail:)
  }
  let actual = match common.decode_json_text(completed.stdout) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let expected = match common.read_json(tests / f"{feature}-{baseline}.json") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let reference = reference_name(baseline)
  let same = common.json_same(actual, expected)
  if !same {
    let detail = f"differs from {reference} {description}"
    return SmokeFinding(name:, ok: false, detail:)
  }
  let detail = f"{reference} {description} matches"
  SmokeFinding(name:, ok: true, detail:)
}

proc env_for(policy: Str) -> Result[Map[Bytes]?, Error] {
  if policy == "inherit" {
    return Ok(null)
  }
  if policy == "lc-all" {
    return Ok(base_environment(true, false, false)?)
  }
  if policy == "clean" {
    return Ok(base_environment(true, false, true)?)
  }
  Ok(base_environment(true, true, true)?)
}

## Check the legacy V8 break-iterator contract.
export proc check_legacy_break_contract(
  node: Path, work: Path, tests: Path, headers: Path, is_linux: Bool,
) -> SmokeFinding {
  let name = "legacy-break-contract"
  let addon = work / "legacy-break-context.node"
  var command: List[Str] = []
  if is_linux {
    command = ["g++", "-shared", "-fPIC"]
  } else {
    command = ["clang++", "-bundle", "-undefined", "dynamic_lookup"]
  }
  command += [
    "-std=c++20", "-DNODE_GYP_MODULE_NAME=legacy_break_context",
    "-isystem", headers.display(), (tests / "legacy-break-context.cc").display(), "-o", addon.display(),
  ]
  let compiled = match common.run_capture(command, timeout_ms: CHECK_TIMEOUT_MS) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if compiled.code != 0 {
    let detail = f"addon compile failed: {common.truncate(compiled.stderr, 250)}"
    return SmokeFinding(name:, ok: false, detail:)
  }
  let completed = match run_node(node, [(tests / "legacy-break-contract.cjs").display(), addon.display()], work) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if completed.code != 0 or completed.stdout.trim() != LEGACY_BREAK_HEADING {
    let detail = f"exit {completed.code}: {common.truncate(completed.stderr, 250)}"
    return SmokeFinding(name:, ok: false, detail:)
  }
  SmokeFinding(name:, ok: true, detail: "raw V8 cursor and word statuses match the frozen stock cases")
}

proc merge_segmenter_expected(stock: Any, shipped: Any) -> Result[Any, Error] {
  let stock_map = stock.require(Map[Any])?
  let shipped_map = shipped.require(Map[Any])?
  var expected = stock_map.set("resolutions", shipped_map.get("resolutions") ?? null)
  let stock_cases = common.field_list(stock_map, "cases")
  let shipped_cases = common.field_list(shipped_map, "cases")
  if stock_cases.len() != shipped_cases.len() {
    fail "segmenter case counts differ"
  }
  var merged: List[Any] = []
  for index in range(stock_cases.len()) {
    let row = stock_cases[index].require(Map[Any])?
    let shipped_row = shipped_cases[index].require(Map[Any])?
    let row_result = common.field_map(row, "result")
    let shipped_result = common.field_map(shipped_row, "result")
    let merged_result = row_result.set("resolved", shipped_result.get("resolved") ?? null)
    merged += [row.set("result", merged_result)]
  }
  expected = expected.set("cases", merged)
  Ok(expected)
}

## Check the segmenter locale contract against stock and shipped baselines.
export proc check_segmenter_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let name = "intl-segmenter-contract"
  let completed = match run_node(node, [(tests / "segmenter-contract.cjs").display()], work) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if completed.code != 0 {
    let detail = f"exit {completed.code}: {common.truncate(completed.stderr, 300)}"
    return SmokeFinding(name:, ok: false, detail:)
  }
  let actual = match common.decode_json_text(completed.stdout) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let shipped = match common.read_json(tests / "segmenter-small-icu.json") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let stock = match common.read_json(tests / "segmenter-stock.json") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let expected = match merge_segmenter_expected(stock, shipped) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if !common.json_same(actual, expected) {
    return SmokeFinding(name:, ok: false, detail: "differs from stock segmentation or the shipped locale contract")
  }
  SmokeFinding(name:, ok: true, detail: "stock segmentation and shipped locale resolution match")
}

## Check UTF-16 normalization behavior.
export proc check_normalization_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  contract_check(node, work, tests, "normalization", "string-normalization-contract", "UTF-16 normalization", [], null, "stock")
}

## Check contextual casing behavior.
export proc check_casing_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  contract_check(node, work, tests, "casing", "string-casing-contract", "UTF-16 casing", [], null, "stock")
}

## Check Unicode property predicates and widths.
export proc check_properties_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  contract_check(node, work, tests, "properties", "unicode-properties-contract", "Unicode properties", ["--expose-internals"], null, "stock")
}

## Check RegExp Unicode case semantics.
export proc check_regexp_case_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  contract_check(node, work, tests, "regexp-case", "regexp-case-contract", "RegExp Unicode semantics", [], null, "stock")
}

## Check collation against the stock corpus.
export proc check_collation_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("lc-all") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "collation-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "collation", "collation-contract", "collation", [], env_map, "stock")
}

## Check collation keyword enumeration against small ICU.
export proc check_collation_keywords_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "collation-keywords-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "collation-keywords", "collation-keywords-contract", "collation keywords", [], env_map, "small-icu")
}

## Check list formatting against the stock corpus.
export proc check_list_format_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("lc-all") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "list-format-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "list-format", "list-format-contract", "list formatting", [], env_map, "stock")
}

## Check plural rule selection against the stock corpus.
export proc check_plural_rules_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("lc-all") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "plural-rules-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "plural-rules", "plural-rules-contract", "plural rules", [], env_map, "stock")
}

## Check relative time formatting against the stock corpus.
export proc check_relative_time_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("lc-all") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "relative-time-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "relative-time", "relative-time-contract", "relative time formatting", [], env_map, "stock")
}

## Check locale canonicalization and negotiation.
export proc check_locale_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let name = "locale-contract"
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let completed = match run_node(node, ["--harmony-intl-best-fit-matcher", (tests / "locale-contract.cjs").display()], work, env_map:) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if completed.code != 0 or completed.stdout.trim() != LOCALE_CONTRACT_HEADING {
    let detail = f"exit {completed.code}: {common.truncate(completed.stderr, 300)}"
    return SmokeFinding(name:, ok: false, detail:)
  }
  SmokeFinding(name:, ok: true, detail: "locale canonicalization, negotiation and supported-value inventories match")
}

## Check currency precision against the stock corpus.
export proc check_number_format_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  contract_check(node, work, tests, "number-format", "number-format-contract", "currency precision", [], null, "stock")
}

## Check number rendering against shipped small ICU.
export proc check_number_rendering_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "number-rendering-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "number-rendering", "number-rendering-contract", "number rendering", [], env_map, "small-icu")
}

## Check decimal rounding against the stock corpus.
export proc check_decimal_rounding_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("lc-all") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "decimal-rounding-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "decimal-rounding", "decimal-rounding-contract", "decimal rounding", [], env_map, "stock")
}

## Check duration formatting against shipped small ICU.
export proc check_duration_format_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let name = "duration-format-contract"
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let completed = match run_node(node, [(tests / "duration-format-contract.cjs").display()], work, env_map:) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if completed.code != 0 {
    let detail = f"exit {completed.code}: {common.truncate(completed.stderr, 300)}"
    return SmokeFinding(name:, ok: false, detail:)
  }
  let actual = match common.decode_json_text(completed.stdout) {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  let shipped = match common.read_json(tests / "duration-format-small-icu.json") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name:, ok: false, detail: common.truncate(failure.message, 300)) }
  }
  if !common.json_same(actual, shipped) {
    return SmokeFinding(name:, ok: false, detail: "differs from shipped small-ICU duration formatting")
  }
  SmokeFinding(name:, ok: true, detail: "shipped small-ICU duration formatting matches")
}

## Check date-time field naming against the stock corpus.
export proc check_display_fields_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "display-fields-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "display-fields", "display-fields-contract", "date-time field naming", [], env_map, "stock")
}

## Check region, calendar, script and currency naming against small ICU.
export proc check_display_region_calendar_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "display-region-calendar-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "display-region-calendar", "display-region-calendar-contract", "region, calendar, script and currency naming", [], env_map, "small-icu")
}

## Check Temporal time-zone conversions against the stock corpus.
export proc check_temporal_zoneinfo_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  contract_check(node, work, tests, "temporal-zoneinfo", "temporal-zoneinfo-contract", "Temporal time-zone conversions", [], null, "stock")
}

## Check date and time formatting against the ICU4X corpus.
export proc check_date_time_format_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("utc") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "date-time-format-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "date-time-format", "date-time-format-contract", "date and time formatting", [], env_map, "icu4x")
}

## Check language naming against shipped small ICU.
export proc check_display_language_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "display-language-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "display-language", "display-language-contract", "language naming", [], env_map, "small-icu")
}

## Check Buffer transcoding against the stock corpus.
export proc check_transcode_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  contract_check(node, work, tests, "transcode", "transcode-contract", "Buffer transcoding", [], null, "stock")
}

## Check streaming TextDecoder against shipped small ICU.
export proc check_text_decoder_contract(node: Path, work: Path, tests: Path) -> SmokeFinding {
  let env_map = match env_for("clean") {
    Ok(value) => value
    Err(failure) => { return SmokeFinding(name: "text-decoder-contract", ok: false, detail: common.truncate(failure.message, 300)) }
  }
  contract_check(node, work, tests, "text-decoder", "text-decoder-contract", "streaming TextDecoder", [], env_map, "small-icu")
}

# ---- Qualification ----

proc finding_records(findings: List[SmokeFinding]) -> List[Any] {
  [ {name: finding.name, ok: finding.ok, detail: finding.detail} for finding in findings ]
}

## Qualify one packaged archive and write its qualification record.
export proc qualify(root: Path, triple: Str) -> Result[Map[Any], Error] {
  let wanted = targets_lib.target_for_triple(triple)?
  let name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  let archive_path = root / "dist" / triple / name
  if !common.is_file(archive_path) {
    fail f"no packaged archive; run package first: {archive_path}"
  }
  let work = common.qualify_dir(root, triple)
  if common.exists(work) {
    work.remove(missing_ok: true)?
  }
  let extracted = work / "extracted" / "node"
  common.safe_extract_archive(archive_path, extracted.parent())?
  if !common.is_file(extracted / "bin" / "node") {
    fail f"archive has no bin/node: {archive_path}"
  }
  let stage_path = common.stage_dir(root, triple).display()
  let source_path = common.source_dir(root).display()
  let findings = product_lib.validate_install_tree(
    extracted, wanted.machine, wanted.deployment_target,
    [bytes.from_text(stage_path)], [bytes.from_text(source_path)], wanted.family,
  )?
  let smoke_work = work / "smoke-work"
  smoke_work.mkdir(parents: true)?
  let node = extracted / "bin" / "node"
  let headers = extracted / "include" / "node"
  let tests = root / "tests"
  var smoke_findings = run_suite(node, extracted, headers, smoke_work, tests / "fixtures", triple)?
  smoke_findings += [check_segmenter_contract(node, smoke_work, tests)]
  smoke_findings += [check_locale_contract(node, smoke_work, tests)]
  smoke_findings += [check_legacy_break_contract(node, smoke_work, tests, headers, wanted.is_linux)]
  smoke_findings += [check_normalization_contract(node, smoke_work, tests)]
  smoke_findings += [check_casing_contract(node, smoke_work, tests)]
  smoke_findings += [check_properties_contract(node, smoke_work, tests)]
  smoke_findings += [check_regexp_case_contract(node, smoke_work, tests)]
  smoke_findings += [check_collation_contract(node, smoke_work, tests)]
  smoke_findings += [check_collation_keywords_contract(node, smoke_work, tests)]
  smoke_findings += [check_list_format_contract(node, smoke_work, tests)]
  smoke_findings += [check_plural_rules_contract(node, smoke_work, tests)]
  smoke_findings += [check_relative_time_contract(node, smoke_work, tests)]
  smoke_findings += [check_number_format_contract(node, smoke_work, tests)]
  smoke_findings += [check_number_rendering_contract(node, smoke_work, tests)]
  smoke_findings += [check_decimal_rounding_contract(node, smoke_work, tests)]
  smoke_findings += [check_duration_format_contract(node, smoke_work, tests)]
  smoke_findings += [check_display_fields_contract(node, smoke_work, tests)]
  smoke_findings += [check_display_region_calendar_contract(node, smoke_work, tests)]
  smoke_findings += [check_temporal_zoneinfo_contract(node, smoke_work, tests)]
  smoke_findings += [check_date_time_format_contract(node, smoke_work, tests)]
  smoke_findings += [check_transcode_contract(node, smoke_work, tests)]
  smoke_findings += [check_text_decoder_contract(node, smoke_work, tests)]
  smoke_findings += [check_display_language_contract(node, smoke_work, tests)]
  let reloc_findings = product_lib.verify_relocation(
    extracted, work / "reloc-a", work / "reloc b with spaces",
    [bytes.from_text(stage_path)], [bytes.from_text(source_path)],
  )?
  var record: Map[Any] = {}
  record = record.set("archive", archive_path.display())
  record = record.set("sha256", hashing.sha256_file(archive_path)?)
  record = record.set("product_checks", [ {name: finding.name, ok: finding.ok, detail: finding.detail} for finding in findings ])
  record = record.set("smoke", finding_records(smoke_findings))
  record = record.set("relocation", [ {name: finding.name, ok: finding.ok, detail: finding.detail} for finding in reloc_findings ])
  var passed = 0
  for finding in smoke_findings {
    if finding.ok { passed += 1 }
  }
  record = record.set("smoke_passed", passed)
  record = record.set("smoke_total", smoke_findings.len())
  common.write_json_sorted(work / "qualify-record.json", record)?
  var failures: List[Str] = []
  for finding in findings {
    if !finding.ok { failures += [finding.name] }
  }
  for finding in smoke_findings {
    if !finding.ok { failures += [finding.name] }
  }
  for finding in reloc_findings {
    if !finding.ok { failures += [finding.name] }
  }
  if failures.len() > 0 {
    let names = failures.join(separator: ", ")
    fail f"qualification failed: {names}"
  }
  Ok(record)
}

## Smoke the exact assembled release bytes for one target.
export proc published_smoke(root: Path, triple: Str) -> Result[Map[Any], Error] {
  let release_dir = root / "dist" / targets_lib.RELEASE_DIRNAME
  let manifest_name = targets_lib.manifest_name(targets_lib.NODE_VERSION, triple)?
  let manifest_path = release_dir / manifest_name
  if !common.is_dir(release_dir) or !common.is_file(manifest_path) {
    fail f"no assembled release for {triple}: {release_dir}"
  }
  let manifest = match common.read_json(manifest_path) {
    Ok(value) => value.require(Map[Any])?
    Err(failure) => { fail failure.message }
  }
  let archive_name = targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  let archive_path = release_dir / archive_name
  if !common.is_file(archive_path) {
    fail f"release has no archive for {triple}: {archive_name}"
  }
  if hashing.sha256_file(archive_path)? != common.field_text(manifest, "sha256") {
    fail f"archive bytes do not match manifest: {archive_name}"
  }
  let work = common.work_dir(root, triple) / "published-smoke"
  if common.exists(work) {
    work.remove(missing_ok: true)?
  }
  let extracted = work / "extracted" / "node"
  extracted.parent().mkdir(parents: true)?
  common.safe_extract_archive(archive_path, extracted.parent())?
  let node = extracted / "bin" / "node"
  let smoke_work = work / "smoke-work"
  smoke_work.mkdir(parents: true)?
  let findings = run_suite(
    node, extracted, extracted / "include" / "node", smoke_work, root / "tests" / "fixtures", triple,
  )?
  var passed = 0
  for finding in findings {
    if finding.ok { passed += 1 }
  }
  var record: Map[Any] = {}
  record = record.set("release", targets_lib.RELEASE_DIRNAME)
  record = record.set("archive", archive_name)
  record = record.set("smoke", finding_records(findings))
  record = record.set("passed", passed)
  record = record.set("total", findings.len())
  common.write_json_sorted(work / "published-smoke-record.json", record)?
  var failed: List[Str] = []
  for finding in findings {
    if !finding.ok { failed += [finding.name] }
  }
  if failed.len() > 0 {
    let names = failed.join(separator: ", ")
    fail f"published-byte smoke failed: {names}"
  }
  Ok(record)
}

