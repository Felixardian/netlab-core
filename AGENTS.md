# AGENTS.md

Pure Rust refactor of the sing-box kernel. Client is SBR; this repo is the
kernel only.

## Hard rules

1. **Reference the official source first.** Before implementing any module,
   read the corresponding official sing-box source (SagerNet/sing-box; the
   SBR branch of Felixardian/sing-box for extensions). Structure, option
   definitions, defaults, error handling and behavior boundaries follow
   the official implementation. Reports must cite the official file paths
   referenced per module. Any deviation from official behavior must be
   stated explicitly with a reason — never invent semantics from memory.
2. **No Concord/mihomo code or model.** No Clash config/Profile anywhere.
3. **Coverage accounting:** official 49 type names (`constant/proxy.go`);
   SBR extensions (cns, loadbalance, pass) counted separately
   (ebpf inbound removed 2026-12-20; explicit parse error).
4. **Unimplemented means explicit error**, listing all problems at once.
   Never silently accept, skip, or fake support.
5. Each increment: compiles, tests, runs end-to-end where applicable;
   behavior tests through sing-box JSON config.
6. License GPL-3.0. Repo stays private until the user says otherwise.
