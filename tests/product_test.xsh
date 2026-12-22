##! Mach-O parsing, product gates, relocation and packaging primitives.

use archive
use common
use macho_file
use package_lib
use product_lib
use qualify_lib
use support
use targets_lib

test macho_parser_accepts_valid_and_rejects_malformed_images { |ctx|
  let root = support.scratch(ctx, "macho-parser")?
  let version = [support.build_version_command()?]
  let image = support.make_macho(version)?
  let path = root / "image"
  path.write(image)?
  let info = macho_file.read_header(path)?
  assert macho_file.pie(info) and info.is_64, "pie"
  assert macho_file.arch_name(info.cputype) == "arm64", "arch"
  assert macho_file.kind_name(info.filetype) == "execute", "kind"
  let non_pie = root / "nonpie"
  non_pie.write(support.make_macho(version, flags: 0)?)?
  assert !macho_file.pie(macho_file.read_header(non_pie)?), "non-pie"
  let x86 = root / "x86"
  x86.write(support.make_macho(version, cputype: macho_file.CPU_TYPE_X86_64)?)?
  assert macho_file.inspect(x86)?.arch == "x86_64", "x86 arch"
  let fat = root / "fat"
  fat.write(bytes.concat([bytes.from_ints([202, 254, 186, 190])?, bytes.zero(28)?]))?
  match macho_file.read_header(fat) {
    Ok(_) => test.fail("fat accepted")
    Err(_) => {}
  }
  let garbage = root / "garbage"
  garbage.write("not a mach-o file at all!!!!!!!!")?
  match macho_file.read_header(garbage) {
    Ok(_) => test.fail("garbage accepted")
    Err(_) => {}
  }
  let truncated = root / "truncated"
  truncated.write(bytes.concat([
    bytes.pack_le(4277009103, 4)?, bytes.pack_le(macho_file.CPU_TYPE_ARM64, 4)?,
    bytes.pack_le(3, 4)?, bytes.pack_le(2, 4)?, bytes.pack_le(1, 4)?,
    bytes.pack_le(24, 4)?, bytes.pack_le(2097152, 4)?, bytes.pack_le(0, 4)?,
    bytes.from_ints([50, 0])?,
  ]))?
  match macho_file.load_commands(truncated) {
    Ok(_) => test.fail("truncated commands accepted")
    Err(_) => {}
  }
  let floor = macho_file.build_version(path)?
  if let found = floor {
    assert found.minos == "26.0", found.minos
    assert macho_file.platform_name(found.platform) == "macos", "platform"
  } else {
    test.fail("missing version")
  }
  let none = root / "none"
  none.write(support.make_macho([])?)?
  assert macho_file.build_version(none)? == null, "missing build version"
  let deps_image = support.make_macho([
    support.named_command(macho_file.LC_LOAD_DYLIB, "/usr/lib/libc++.1.dylib")?,
    support.named_command(macho_file.LC_RPATH, "@loader_path/../lib")?,
  ])?
  let deps_path = root / "deps"
  deps_path.write(deps_image)?
  assert macho_file.dependencies(deps_path)? == ["/usr/lib/libc++.1.dylib"], "dependencies"
  assert macho_file.rpaths(deps_path)? == ["@loader_path/../lib"], "rpaths"
  let bad = root / "bad-string"
  bad.write(support.make_macho([bytes.concat([
    bytes.pack_le(macho_file.LC_LOAD_DYLIB, 4)?, bytes.pack_le(12, 4)?, bytes.pack_le(9999, 4)?,
  ])])?)?
  match macho_file.dependencies(bad) {
    Ok(_) => test.fail("bad string offset accepted")
    Err(_) => {}
  }
  let report = macho_file.inspect(path)?
  assert report.arch == "arm64" and report.kind == "execute" and report.pie and report.minos == "26.0", "inspect shape"
  assert product_lib.system_load_path("/usr/lib/libc++.1.dylib"), "system lib"
  assert product_lib.system_load_path("/System/Library/Frameworks/CoreFoundation.framework"), "framework"
  assert !product_lib.system_load_path("/opt/local/lib/libx.dylib"), "opt"
  assert !product_lib.system_load_path("/usr/lib/"), "trailing slash"
}

test macho_paths_resolve_inside_install_and_normalize_system_paths { |ctx|
  let root = support.scratch(ctx, "macho-paths")?
  let outside = root.resolve()?
  let install = outside / "node"
  let image = install / "lib" / "artifact.dylib"
  let node_path = install / "bin" / "node"
  let helper = install / "helpers" / "tool"
  for entry in [image, node_path, helper] {
    entry.parent().mkdir(parents: true)?
    entry.write("")?
  }
  assert product_lib.resolve_image_path("@loader_path", image, install)? == image.parent(), "loader path"
  assert product_lib.resolve_image_path("@loader_path/artifact.dylib", image, install)? == image, "loader child"
  assert product_lib.resolve_image_path("@executable_path", image, install, node_path)? == node_path.parent(), "executable path"
  assert product_lib.resolve_image_path("@executable_path", image, install)? == null, "no executable"
  assert product_lib.resolve_image_path("@executable_path/program", image, install)? == null, "no executable child"
  let dirs = product_lib.rpath_directories("@executable_path", image, install, [node_path, helper])?
  assert dirs.len() == 2, "executable rpaths"
  let resource_dirs = product_lib.rpath_directories("@executable_path/resources", image, install, [node_path, helper])?
  assert resource_dirs.len() == 2, "resource rpaths"
  let loader_dirs = product_lib.rpath_directories("@loader_path/artifact.dylib", image, install, [node_path])?
  assert loader_dirs.len() == 1, "loader rpath count"
  if let found = loader_dirs[0] {
    assert found == image, "loader rpath"
  } else {
    test.fail("loader rpath unresolved")
  }
  let loader_base_dirs = product_lib.rpath_directories("@loader_path", image, install, [node_path])?
  assert loader_base_dirs.len() == 1, "loader dir count"
  if let found = loader_base_dirs[0] {
    assert found == image.parent(), "loader dir"
  } else {
    test.fail("loader dir unresolved")
  }
  assert product_lib.rpath_directories("/usr/lib", image, install, [node_path])?.len() == 0, "other rpath"
  assert product_lib.resolve_image_path(node_path.display(), image, install)? == node_path, "absolute inside"
  assert product_lib.resolve_image_path((outside / "README").display(), image, install)? == null, "absolute outside"
  assert product_lib.resolve_image_path("artifact.dylib", image, install)? == null, "relative ignored"
  assert !product_lib.path_inside_root(Path("bin/node"), install), "relative not inside"
  assert !product_lib.system_load_path("/usr/lib//libSystem.B.dylib"), "double slash"
  assert !product_lib.system_load_path("/opt/fixture/lib/runtime.dylib"), "opt"
  assert !product_lib.system_load_path("/System/Library/"), "trailing slash"
}

test product_gate_accepts_linux_layout_and_refuses_each_violation { |ctx|
  let root = support.scratch(ctx, "product-linux")?
  let install = root / "node"
  let binary = install / "bin" / "node"
  binary.parent().mkdir(parents: true)?
  let _ = fs.copy_tree(support.repo_root()? / "tests" / "fixtures", root / "fixtures", overwrite: true, follow_symlinks: true)?
  let headers = install / "include" / "node"
  headers.mkdir(parents: true)?
  (headers / "node_api.h").write("node API")?
  (headers / "node.h").write("node headers")?
  (install / "LICENSE").write("license fixture")?
  let base = support.standard_image()?
  let source = bytes.from_text("/fixture/source/node")
  let stage = bytes.from_text("/fixture/stage/node")
  binary.write(bytes.concat([base, source]))?
  let findings = product_lib.validate_install_tree(install, "x86_64", "1.2.6", [stage], [source], "linux-musl")?
  assert findings |> all { |finding| finding.ok }, "good linux tree"
  assert product_lib.ProductFinding(name: "layout-LICENSE", ok: true, detail: "present") in findings, "license finding"
  assert product_lib.ProductFinding(name: "header-node_api.h", ok: true, detail: "present") in findings, "header finding"
  assert product_lib.ProductFinding(name: "absent-bin/npm", ok: true, detail: "absent") in findings, "absent finding"
  assert product_lib.ProductFinding(name: "info-source-refs", ok: true, detail: "1 upstream-inert config strings") in findings, "source refs"
  assert product_lib.ProductFinding(name: "no-stage-refs", ok: true, detail: "no stage path leaks") in findings, "stage refs"
  (headers / "node_api.h").remove()?
  (install / "LICENSE").remove()?
  (install / "bin" / "npm").write("unexpected")?
  binary.write(bytes.concat([base, stage]))?
  let bad = product_lib.validate_install_tree(install, "x86_64", "1.2.6", [stage], [source], "linux-musl")?
  let failed = [finding for finding in bad if !finding.ok]
  assert failed.len() == 4, f"{failed.len()}"
  assert failed[0].name == "layout-LICENSE" and failed[0].detail == "missing", failed[0].detail
  assert failed[1].name == "header-node_api.h" and failed[1].detail == "missing", failed[1].detail
  assert failed[2].name == "absent-bin/npm" and failed[2].detail == "must not ship", failed[2].detail
  assert failed[3].name == "no-stage-refs" and "/fixture/stage" in failed[3].detail, failed[3].detail
  let layout = product_lib.validate_layout(install)?
  let absent_failures = [finding for finding in layout if finding.name.starts_with("absent-") and !finding.ok]
  assert absent_failures.len() == 1, f"{absent_failures.len()}"
  match product_lib.gate([product_lib.ProductFinding(name: "x", ok: false, detail: "bad")]) {
    Ok(_) => test.fail("gate accepted failure")
    Err(failure) => assert "product gate failed: x" in failure.message, failure.message
  }
  product_lib.gate([product_lib.ProductFinding(name: "x", ok: true, detail: "good")])?
  let lstat_root = root / "lstat"
  (lstat_root / "bin").mkdir(parents: true)?
  for relative in ["bin/npm", "bin/npx", "lib/node_modules"] {
    let path = lstat_root / relative
    path.parent().mkdir(parents: true)?
    fs.symlink(Path("missing-payload"), path)?
  }
  let lstat_failures = [finding for finding in product_lib.validate_layout(lstat_root)? if finding.name.starts_with("absent-") and !finding.ok]
  assert lstat_failures.len() == 3, f"{lstat_failures.len()}"
  let _ = common.lstat_exists(install)
}

proc write_macho_tree(root: Path, commands: List[Bytes], flags: Int) -> Result[Path, Error] {
  let install = root / "node"
  let binary = install / "bin" / "node"
  binary.parent().mkdir(parents: true)?
  binary.write(support.make_macho(commands, flags: flags)?)?
  Ok(install)
}

test macos_product_checks_classify_arch_platform_minos_and_signature { |ctx|
  let root = support.scratch(ctx, "product-macos")?
  let bin = root / "bin"
  bin.mkdir(parents: true)?
  let codesign = bin / "codesign"
  support.write_text(codesign, "#!/bin/sh\nexit 0\n")?
  codesign.chmod(0o755)?
  let old_path = env.get_or("PATH", "")?
  let path_env = f"{bin.display()}:{old_path}"
  env ({PATH: path_env}) {
  let install = write_macho_tree(root, [support.build_version_command()?, support.named_command(macho_file.LC_LOAD_DYLIB, "/usr/lib/libc++.1.dylib")?], macho_file.MH_PIE)?
  let findings = product_lib.macho_tree_checks(install, "arm64", "26.0")?
  let failed = [finding for finding in findings if !finding.ok and finding.name != "macho-signatures"]
  assert failed.len() == 0, failed[0].name
  let bad_root = support.scratch(ctx, "product-macos-bad")?
  let bad_install = bad_root / "node"
  let bad_binary = bad_install / "bin" / "node"
  bad_binary.parent().mkdir(parents: true)?
  bad_binary.write(support.make_macho([
    support.build_version_command(platform: 2, minos: 25 * 65536)?,
  ], cputype: macho_file.CPU_TYPE_X86_64, flags: 0)?)?
  let bad = product_lib.macho_tree_checks(bad_install, "arm64", "26.0")?
  let names = [finding.name for finding in bad if !finding.ok and finding.name != "macho-signatures"]
  assert names == ["macho-arch", "macho-platform", "macho-minos", "macho-non-pie"], names.join(separator: ",")
  let required_root = support.scratch(ctx, "product-macos-required")?
  let required = required_root / "node"
  let helper = required / "bin" / "helper"
  helper.parent().mkdir(parents: true)?
  helper.write(support.make_macho([support.build_version_command()?])?)?
  let node_bin = required / "bin" / "node"
  node_bin.write(support.make_macho([support.build_version_command()?], filetype: macho_file.MH_DYLIB)?)?
  let wrong_kind = [finding for finding in product_lib.macho_tree_checks(required, "arm64", "26.0")? if !finding.ok and finding.name != "macho-signatures"]
  assert wrong_kind.len() == 1 and wrong_kind[0].name == "macho-required-images", wrong_kind[0].name
  node_bin.write(support.make_macho([support.build_version_command()?])?)?
  let valid = product_lib.macho_tree_checks(required, "arm64", "26.0")?
  let _ = valid
  let search_root = support.scratch(ctx, "product-macos-rpath")?
  let search = search_root / "node"
  let library = search / "lib" / "fixture.dylib"
  library.parent().mkdir(parents: true)?
  library.write(support.make_macho([support.build_version_command()?], filetype: macho_file.MH_DYLIB)?)?
  let search_binary = search / "bin" / "node"
  search_binary.parent().mkdir(parents: true)?
  search_binary.write(support.make_macho([
    support.build_version_command()?,
    support.named_command(macho_file.LC_RPATH, "@loader_path/../lib")?,
    support.named_command(macho_file.LC_LOAD_DYLIB, "@rpath/fixture.dylib")?,
  ])?)?
  let resolved = [finding for finding in product_lib.macho_tree_checks(search, "arm64", "26.0")? if !finding.ok and finding.name != "macho-signatures"]
  assert resolved.len() == 0, resolved[0].name
  library.remove()?
  let unresolved = [finding for finding in product_lib.macho_tree_checks(search, "arm64", "26.0")? if !finding.ok and finding.name == "macho-unresolved-deps"]
  assert unresolved.len() == 1, "unresolved dep"
  }?
}

test relocation_runs_and_reports_failures { |ctx|
  let root = support.scratch(ctx, "relocate")?
  let stage = root / "original"
  let binary = stage / "bin" / "node"
  binary.parent().mkdir(parents: true)?
  let script = "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 8\n# /fixture/source/checkout\nprintf \"v26.14.0\\n\"\n"
  support.write_text(binary, script)?
  binary.chmod(0o755)?
  (stage / "default.conf").write("fixture settings")?
  fs.symlink(Path("default.conf"), stage / "settings.conf")?
  let first = root / "relocated"
  let second = root / "relocated with spaces"
  let findings = product_lib.verify_relocation(
    stage, first, second, [bytes.from_text("/fixture/stage")], [bytes.from_text("/fixture/source/checkout")],
  )?
  assert findings.len() == 4, f"{findings.len()}"
  assert findings[0].name == "no-stage-refs" and findings[0].ok and findings[0].detail == "no stage path leaks", findings[0].detail
  assert findings[1].name == "info-source-refs" and findings[1].detail == "1 upstream-inert config strings", findings[1].detail
  assert findings[2].name == "relocate-plain" and findings[2].detail == "v26.14.0", findings[2].detail
  assert findings[3].name == "relocate-with spaces" and findings[3].detail == "v26.14.0", findings[3].detail
  assert !common.is_symlink(second / "settings.conf"), "symlink dereferenced"
  assert (second / "settings.conf").read_text()? == "fixture settings", "symlink content"
  let bad_root = support.scratch(ctx, "relocate-bad")?
  let bad_stage = bad_root / "original"
  let bad_binary = bad_stage / "bin" / "node"
  bad_binary.parent().mkdir(parents: true)?
  support.write_text(bad_binary, "#!/bin/sh\n# /fixture/stage\nprintf \"fixture failure\\n\" >&2\nexit 7\n")?
  bad_binary.chmod(0o755)?
  let existing = bad_root / "existing"
  existing.mkdir(parents: true)?
  (existing / "keep").write("previous run")?
  let fresh = bad_root / "fresh with spaces"
  let bad = product_lib.verify_relocation(
    bad_stage, existing, fresh, [bytes.from_text("/fixture/stage")], [],
  )?
  assert !bad[0].ok and "stage prefixes: [b'/fixture/stage']" == bad[0].detail, bad[0].detail
  assert bad[1].ok and bad[1].detail == "none", bad[1].detail
  assert !bad[2].ok and "refusing to overwrite existing directory" in bad[2].detail, bad[2].detail
  assert !bad[3].ok and "--version failed: fixture failure" in bad[3].detail, bad[3].detail
  assert (existing / "keep").read_text()? == "previous run", "existing untouched"
  assert common.count_text((bad_stage / "bin" / "node").read_bytes()?.decode_lossy(), "/fixture/stage") == 1, "blob scan"
  match product_lib.copy_tree(bad_stage, existing) {
    Ok(_) => test.fail("existing copy destination accepted")
    Err(failure) => assert "refusing to overwrite existing directory" in failure.message, failure.message
  }
  let version = product_lib.run_version(binary)?
  assert version == "v26.14.0", version
  let _ = support.repo_root()?
}

test packaging_prunes_and_archives_deterministically { |ctx|
  let root = support.scratch(ctx, "package")?
  let install = root / "installed"
  (install / "bin").mkdir(parents: true)?
  (install / "bin" / "node").write("binary")?
  (install / "bin" / "node").chmod(0o755)?
  (install / "LICENSE").write("license")?
  for relative in ["share/doc/readme", "lib/node_modules/npm/index.js", "bin/npm", "bin/npx", "lib/temp.pyc"] {
    let path = install / relative
    path.parent().mkdir(parents: true)?
    path.write("unshipped")?
  }
  let removed = package_lib.prune_to_contract(install)?
  assert removed == ["share", "lib/node_modules", "bin/npm", "bin/npx", "lib/temp.pyc"], removed.join(separator: ",")
  let first_archive = root / "first.tar.xz"
  let second_archive = root / "second.tar.xz"
  let _ = package_lib.create_archive(install, first_archive)?
  (install / "LICENSE").write("license")?
  let _ = package_lib.create_archive(install, second_archive)?
  let first_bytes = first_archive.read_bytes()?
  let second_bytes = second_archive.read_bytes()?
  assert first_bytes == second_bytes, "deterministic archive"
  let listed = archive.list(first_archive, .Tar, compression: .Xz)? |> collect()
  let names = [entry.path.display() for entry in listed]
  assert names == ["node/", "node/LICENSE", "node/bin/", "node/bin/node", "node/lib/"], names.join(separator: ",")
  match package_lib.create_archive(install, first_archive) {
    Ok(_) => test.fail("existing archive overwritten")
    Err(failure) => assert "refusing to overwrite existing archive" in failure.message, failure.message
  }
  assert (install / "bin" / "node").is_file()?, "kept binary"
}

test qualification_contract_checks_accept_expected_and_reject_changed { |ctx|
  let repo = support.repo_root()?
  let tests = repo / "tests"
  let scratch = support.scratch(ctx, "contracts")?
  let binary = scratch / "node"
  let actual = scratch / "actual.json"
  let script = "#!/bin/sh\ncat \"" + actual.display() + "\"\n"
  support.write_text(binary, script)?
  binary.chmod(0o755)?
  let work = scratch / "work"
  work.mkdir(parents: true)?
  let baselines = [
    {feature: "properties", feature_file: "properties-stock.json", kind: "properties"},
    {feature: "collation", feature_file: "collation-stock.json", kind: "collation"},
    {feature: "list-format", feature_file: "list-format-stock.json", kind: "list_format"},
    {feature: "plural-rules", feature_file: "plural-rules-stock.json", kind: "plural_rules"},
    {feature: "relative-time", feature_file: "relative-time-stock.json", kind: "relative_time"},
    {feature: "number-format", feature_file: "number-format-stock.json", kind: "number_format"},
    {feature: "normalization", feature_file: "normalization-stock.json", kind: "normalization"},
    {feature: "casing", feature_file: "casing-stock.json", kind: "casing"},
    {feature: "display-fields", feature_file: "display-fields-stock.json", kind: "display_fields"},
    {feature: "display-region-calendar", feature_file: "display-region-calendar-small-icu.json", kind: "display_region_calendar"},
    {feature: "number-rendering", feature_file: "number-rendering-small-icu.json", kind: "number_rendering"},
    {feature: "duration-format", feature_file: "duration-format-small-icu.json", kind: "duration_format"},
    {feature: "display-language", feature_file: "display-language-small-icu.json", kind: "display_language"},
    {feature: "text-decoder", feature_file: "text-decoder-small-icu.json", kind: "text_decoder"},
    {feature: "date-time-format", feature_file: "date-time-format-icu4x.json", kind: "date_time_format"},
    {feature: "transcode", feature_file: "transcode-stock.json", kind: "transcode"},
    {feature: "regexp-case", feature_file: "regexp-case-stock.json", kind: "regexp_case"},
    {feature: "temporal-zoneinfo", feature_file: "temporal-zoneinfo-stock.json", kind: "temporal_zoneinfo"},
  ]
  for item in baselines {
    let content = (tests / item.feature_file).read_text()?
    actual.write(content)?
    let finding = match item.kind {
      "properties" => qualify_lib.check_properties_contract(binary, work, tests)
      "collation" => qualify_lib.check_collation_contract(binary, work, tests)
      "list_format" => qualify_lib.check_list_format_contract(binary, work, tests)
      "plural_rules" => qualify_lib.check_plural_rules_contract(binary, work, tests)
      "relative_time" => qualify_lib.check_relative_time_contract(binary, work, tests)
      "number_format" => qualify_lib.check_number_format_contract(binary, work, tests)
      "normalization" => qualify_lib.check_normalization_contract(binary, work, tests)
      "casing" => qualify_lib.check_casing_contract(binary, work, tests)
      "display_fields" => qualify_lib.check_display_fields_contract(binary, work, tests)
      "display_region_calendar" => qualify_lib.check_display_region_calendar_contract(binary, work, tests)
      "number_rendering" => qualify_lib.check_number_rendering_contract(binary, work, tests)
      "duration_format" => qualify_lib.check_duration_format_contract(binary, work, tests)
      "display_language" => qualify_lib.check_display_language_contract(binary, work, tests)
      "text_decoder" => qualify_lib.check_text_decoder_contract(binary, work, tests)
      "date_time_format" => qualify_lib.check_date_time_format_contract(binary, work, tests)
      "transcode" => qualify_lib.check_transcode_contract(binary, work, tests)
      "regexp_case" => qualify_lib.check_regexp_case_contract(binary, work, tests)
      "temporal_zoneinfo" => qualify_lib.check_temporal_zoneinfo_contract(binary, work, tests)
      else => { qualify_lib.SmokeFinding(name: "unknown", ok: false, detail: "unknown kind") }
    }
    assert finding.ok, f"{item.feature}: {finding.detail}"
    if item.feature != "duration-format" {
      actual.write("{}")?
      let changed = match item.kind {
        "properties" => qualify_lib.check_properties_contract(binary, work, tests)
        "collation" => qualify_lib.check_collation_contract(binary, work, tests)
        "list_format" => qualify_lib.check_list_format_contract(binary, work, tests)
        "plural_rules" => qualify_lib.check_plural_rules_contract(binary, work, tests)
        "relative_time" => qualify_lib.check_relative_time_contract(binary, work, tests)
        "number_format" => qualify_lib.check_number_format_contract(binary, work, tests)
        "normalization" => qualify_lib.check_normalization_contract(binary, work, tests)
        "casing" => qualify_lib.check_casing_contract(binary, work, tests)
        "display_fields" => qualify_lib.check_display_fields_contract(binary, work, tests)
        "display_region_calendar" => qualify_lib.check_display_region_calendar_contract(binary, work, tests)
        "number_rendering" => qualify_lib.check_number_rendering_contract(binary, work, tests)
        "display_language" => qualify_lib.check_display_language_contract(binary, work, tests)
        "text_decoder" => qualify_lib.check_text_decoder_contract(binary, work, tests)
        "date_time_format" => qualify_lib.check_date_time_format_contract(binary, work, tests)
        "transcode" => qualify_lib.check_transcode_contract(binary, work, tests)
        "regexp_case" => qualify_lib.check_regexp_case_contract(binary, work, tests)
        "temporal_zoneinfo" => qualify_lib.check_temporal_zoneinfo_contract(binary, work, tests)
        else => { qualify_lib.SmokeFinding(name: "unknown", ok: false, detail: "unknown kind") }
      }
      assert !changed.ok, f"{item.feature} accepted changed output"
    }
  }
  let small = (tests / "segmenter-small-icu.json").read_text()?
  let stock = (tests / "segmenter-stock.json").read_text()?
  let small_map = support.map_json(small)?
  let stock_map = support.map_json(stock)?
  let stock_cases = common.field_list(stock_map, "cases")
  let small_cases = common.field_list(small_map, "cases")
  var merged_cases: List[Any] = []
  for index in range(stock_cases.len()) {
    let row = stock_cases[index].require(Map[Any])?
    let small_row = small_cases[index].require(Map[Any])?
    let result_map = common.field_map(row, "result")
    let small_result = common.field_map(small_row, "result")
    merged_cases += [row.set("result", result_map.set("resolved", small_result.get("resolved") ?? null))]
  }
  let expected_segmenter = stock_map.set("resolutions", small_map.get("resolutions") ?? null).set("cases", merged_cases)
  let expected_text = json.encode(expected_segmenter)? + "\n"
  actual.write(expected_text)?
  assert qualify_lib.check_segmenter_contract(binary, work, tests).ok, "segmenter expected"
  actual.write(small)?
  assert !qualify_lib.check_segmenter_contract(binary, work, tests).ok, "segmenter small alone"
  actual.write(stock)?
  assert !qualify_lib.check_segmenter_contract(binary, work, tests).ok, "segmenter stock alone"
  for baseline in ["static-zone", "small-icu", "stock"] {
    actual.write((tests / f"date-time-format-{baseline}.json").read_text()?)?
    assert !qualify_lib.check_date_time_format_contract(binary, work, tests).ok, baseline
  }
  let heading = "Locale canonicalization and negotiation contract passed\n"
  actual.write(heading)?
  support.write_text(binary, "#!/bin/sh\ncat \"" + actual.display() + "\"\n")?
  assert qualify_lib.check_locale_contract(binary, work, tests).ok, "locale contract"
  actual.write("wrong\n")?
  assert !qualify_lib.check_locale_contract(binary, work, tests).ok, "locale contract changed"
}

test qualification_missing_archive_and_binary_leave_no_receipt { |ctx|
  let root = support.scratch(ctx, "qualify-missing")?
  let triple = "aarch64-apple-darwin"
  match qualify_lib.qualify(root, triple) {
    Ok(_) => test.fail("missing archive qualified")
    Err(failure) => assert "no packaged archive" in failure.message, failure.message
  }
  let archive_path = root / "dist" / triple / targets_lib.archive_name(targets_lib.NODE_VERSION, triple)?
  archive_path.parent().mkdir(parents: true)?
  let tree = root / "fixture" / "node"
  (tree / "bin").mkdir(parents: true)?
  (tree / "bin" / "note").write("not node")?
  archive.create(archive_path, root / "fixture", [Path("node")], .Tar, compression: .Xz)?
  match qualify_lib.qualify(root, triple) {
    Ok(_) => test.fail("archive without node qualified")
    Err(failure) => assert "archive has no bin/node" in failure.message, failure.message
  }
  assert !common.exists(root / "build" / triple / "qualify" / "qualify-record.json"), "receipt written"
}
