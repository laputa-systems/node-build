##! Synthetic ELF parsing and product hardening gate behavior.

use common
use elf_file
use product_lib
use support

proc finding_map(findings: List[product_lib.ProductFinding]) -> Map[Bool] {
  var result: Map[Bool] = {}
  for finding in findings {
    result = result.set(finding.name, finding.ok)
  }
  result
}

proc detail_for(findings: List[product_lib.ProductFinding], name: Str) -> Str {
  for finding in findings {
    if finding.name == name {
      return finding.detail
    }
  }
  ""
}

proc elf_tree(ctx: TestContext, label: Str, image: Bytes, arch: Str) -> Result[List[product_lib.ProductFinding], Error] {
  let root = support.scratch(ctx, label)?
  let node = root / "bin" / "node"
  node.parent().mkdir(parents: true)?
  node.write(image)?
  product_lib.elf_tree_checks(root, arch)
}

test elf_parser_reads_and_rejects_malformed_images { |ctx|
  let root = support.scratch(ctx, "elf-parser")?
  let image = support.standard_image()?
  let path = root / "node"
  path.write(image)?
  let report = elf_file.inspect(path)?
  assert report.pie, "pie"
  assert report.arch == "x86_64", report.arch
  assert report.kind == "pie-executable", report.kind
  assert report.relro and report.bind_now and report.stack_nx, "hardening report"
  assert report.interpreter == "/lib/ld-musl-x86_64.so.1", report.interpreter ?? ""
  assert report.dependencies == ["libc.musl-x86_64.so.1"], "dependencies"
  assert report.rpaths == [], "rpaths"
  let ranges = elf_file.build_id_ranges(path)?
  assert ranges.len() == 1, f"{ranges.len()}"
  let normalized = elf_file.normalized_bytes(path)?
  assert normalized.len() == image.len(), "normalized length"
  let region = ranges[0]
  assert normalized.slice(region.offset, region.size) == bytes.zero(region.size)?, "build id zeroed"
  assert normalized != image, "normalized changed"
  let garbage = root / "garbage"
  garbage.write("not an elf file at all!!!!!!!!!!!!!!")?
  match elf_file.read_header(garbage) {
    Ok(_) => test.fail("garbage accepted")
    Err(_) => {}
  }
  let mutated = bytes.concat([image.slice(0, 4), bytes.from_ints([1])?, image.slice(5)])
  let thirtytwo = root / "thirtytwo"
  thirtytwo.write(mutated)?
  match elf_file.read_header(thirtytwo) {
    Ok(_) => test.fail("32-bit accepted")
    Err(_) => {}
  }
  assert product_lib.allowed_dependency("libc.musl-x86_64.so.1"), "allowed musl"
  assert product_lib.allowed_dependency("libstdc++.so.6"), "allowed stdc++"
  assert !product_lib.allowed_dependency("/opt/evil/libfoo.so"), "absolute denied"
  assert !product_lib.allowed_dependency("../escape.so"), "relative denied"
}

test elf_gate_accepts_good_and_each_architecture { |ctx|
  let good = elf_tree(ctx, "elf-good", support.standard_image()?, "x86_64")?
  assert (good |> any { |finding| !finding.ok }) == false, "good tree findings"
  let arm_image = support.build_image(
    elf_file.EM_AARCH64, elf_file.ET_DYN, "/lib/ld-musl-aarch64.so.1",
    ["libc.musl-aarch64.so.1"], null, true, true, elf_file.PF_R.bit_or(elf_file.PF_W),
  )?
  let arm_findings = elf_tree(ctx, "elf-arm", arm_image, "aarch64")?
  assert (arm_findings |> any { |finding| !finding.ok }) == false, "aarch64 tree"
  let arm_x64 = support.build_image(
    elf_file.EM_AARCH64, elf_file.ET_DYN, "/lib/ld-musl-aarch64.so.1",
    ["libc.musl-x86_64.so.1"], null, true, true, elf_file.PF_R.bit_or(elf_file.PF_W),
  )?
  let mixed = elf_tree(ctx, "elf-arm-x64", arm_x64, "aarch64")?
  assert finding_map(mixed).get("elf-node-deps")? == false, "arm node x86 libc accepted"
}

test elf_gate_rejects_each_hardening_violation { |ctx|
  let flags = elf_file.PF_R.bit_or(elf_file.PF_W)
  let exec_image = support.build_image(
    elf_file.EM_X86_64, elf_file.ET_EXEC, "/lib/ld-musl-x86_64.so.1",
    ["libc.musl-x86_64.so.1"], null, true, true, flags,
  )?
  let non_pie = elf_tree(ctx, "elf-nonpie", exec_image, "x86_64")?
  assert finding_map(non_pie).get("elf-hardening")? == false, "non-pie"
  assert "not a PIE" in detail_for(non_pie, "elf-hardening"), detail_for(non_pie, "elf-hardening")
  let wrong_arch = elf_tree(ctx, "elf-arch", support.build_image(
    elf_file.EM_AARCH64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    ["libc.musl-x86_64.so.1"], null, true, true, flags,
  )?, "x86_64")?
  assert finding_map(wrong_arch).get("elf-arch")? == false, "wrong arch"
  let bad_interp = elf_tree(ctx, "elf-interp", support.build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-linux-x86-64.so.2",
    ["libc.musl-x86_64.so.1"], null, true, true, flags,
  )?, "x86_64")?
  assert finding_map(bad_interp).get("elf-interp")? == false, "bad interp"
  let bad_dep = elf_tree(ctx, "elf-dep", support.build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    ["/opt/evil/libfoo.so"], null, true, true, flags,
  )?, "x86_64")?
  assert finding_map(bad_dep).get("elf-deps")? == false, "bad dep"
  for dependency in ["libstdc++.so.6", "libgcc_s.so.1", "libatomic.so.1", "libm.so.6"] {
    let node_dep = elf_tree(ctx, "elf-node-dep", support.build_image(
      elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
      [dependency], null, true, true, flags,
    )?, "x86_64")?
    assert finding_map(node_dep).get("elf-node-deps")? == false, dependency
  }
  let no_dep = elf_tree(ctx, "elf-no-dep", support.build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    [], null, true, true, flags,
  )?, "x86_64")?
  assert finding_map(no_dep).get("elf-node-deps")? == true, "empty deps ok"
  let rpath = elf_tree(ctx, "elf-rpath", support.build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    ["libc.musl-x86_64.so.1"], "/build/stage/lib", true, true, flags,
  )?, "x86_64")?
  assert finding_map(rpath).get("elf-rpaths")? == false, "rpath"
  let relro = elf_tree(ctx, "elf-relro", support.build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    ["libc.musl-x86_64.so.1"], null, false, true, flags,
  )?, "x86_64")?
  assert finding_map(relro).get("elf-hardening")? == false, "relro"
  assert "PT_GNU_RELRO" in detail_for(relro, "elf-hardening"), detail_for(relro, "elf-hardening")
  let lazy = elf_tree(ctx, "elf-lazy", support.build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    ["libc.musl-x86_64.so.1"], null, true, false, flags,
  )?, "x86_64")?
  assert "lazy binding" in detail_for(lazy, "elf-hardening"), detail_for(lazy, "elf-hardening")
  let exec_stack = elf_tree(ctx, "elf-stack", support.build_image(
    elf_file.EM_X86_64, elf_file.ET_DYN, "/lib/ld-musl-x86_64.so.1",
    ["libc.musl-x86_64.so.1"], null, true, true, elf_file.PF_R.bit_or(elf_file.PF_W).bit_or(elf_file.PF_X),
  )?, "x86_64")?
  assert "executable stack" in detail_for(exec_stack, "elf-hardening"), detail_for(exec_stack, "elf-hardening")
  let thirtytwo = elf_tree(ctx, "elf-32", bytes.concat([
    support.standard_image()?.slice(0, 4), bytes.from_ints([1])?, support.standard_image()?.slice(5),
  ]), "x86_64")?
  assert finding_map(thirtytwo).get("elf-arch")? == false, "32bit arch"
  assert "bin/node" in detail_for(thirtytwo, "elf-arch"), detail_for(thirtytwo, "elf-arch")
}
