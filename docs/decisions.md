# Decisions

## NODE-6: Linux node is Alpine-only (2026-11-26)

Node-build publishes no `*-linux-gnu` target. The Linux builds need an Alpine host (musl 1.2.6 or newer) and are not a drop-in for glibc hosts. napi-rs addons choose their binding from the host libc, so on a glibc host they load a GNU binding that musl node cannot load. Workloads that need them (vite, vitest, oxlint) must run on Alpine. A glibc host with a distribution musl package can run workloads without addons. See the [README](../README.md#run-it).

`joshuarli/extensions` and `joshuarli/stats` keep their `setup-node` exemptions in Stuff's `fleet/policy/owned-substitutes.toml`. Reassess them only when those jobs run on a musl host.
