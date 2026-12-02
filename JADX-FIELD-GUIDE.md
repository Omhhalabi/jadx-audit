# JADX field guide

For driving jadx by hand. Everything here was verified against **jadx 1.5.7**
(released 2026-11-18) on this machine, not recalled from memory — the flag
tables are cut from `jadx --help` of the installed build, and the behavioural
notes are from `jadx-cli/src/main/java/jadx/cli/JadxCLIArgs.java` and
`jadx-core/.../JadxArgs.java` upstream.

For the automated pass, use [`jadx_audit.py`](jadx_audit.py) — same engine,
writes `report.md/json/html` with a Coverage section. This guide is for when
you need to go deeper than the rule table, or when jadx fights you.

---

## 1. What jadx is, and what it is not

jadx turns **Dalvik bytecode into readable Java**. That is the whole job.

| It does | It does not |
|---|---|
| dex → Java source (type inference, control-flow restructuring) | Run the app, or observe anything at runtime |
| Decode `AndroidManifest.xml` and `res/` to readable XML | Read native code (`.so`) — no disassembler at all |
| Resolve resource IDs back to names | Recover Dart, Hermes/JS, or .NET IL |
| Handle `.aab`/`.xapk`/`.apkm` bundles and bare `.dex`/`.jar` | Produce Kotlin — there is **no Kotlin output mode**, upstream has said basic support is "doable" but not built |
| Give you a GUI with xrefs, usage search and Frida snippets | Repackage or re-sign anything (that is apktool + apksigner) |

The single most important consequence: **if the logic is not in a dex file,
jadx cannot see it.** Section 7 is the list of ways that happens.

---

## 2. Install

Already installed on this machine by `jadx_audit.py`:

```powershell
& "$env:USERPROFILE\.recon\jadx\jadx-1.5.7\bin\jadx.bat" --version
```

To install it yourself anywhere (needs a JRE 11+; this host has Java 17):

```powershell
Invoke-WebRequest -Uri "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip" -OutFile "$env:TEMP\jadx.zip"; Expand-Archive "$env:TEMP\jadx.zip" -DestinationPath "$env:USERPROFILE\jadx" -Force
```

Most Linux distributions package it (`apt install jadx`), and other RE
toolchains bundle their own pinned copy. Different jadx versions disagree on
output, so note which one produced a finding before you quote line numbers.

---

## 3. The flags that actually matter

Accepted inputs (from the 1.5.7 usage line): `.apk .dex .jar .class .smali
.zip .aar .arsc .aab .xapk .apkm .jadx.kts`

### Output control

| Flag | Use |
|---|---|
| `-d <dir>` | output dir; sources land in `<dir>/sources`, decoded resources in `<dir>/resources` |
| `-ds` / `-dr` | split sources and resources to separate dirs |
| `-s` / `--no-src` | **skip decompilation.** Manifest + resources in seconds. The fastest useful run there is |
| `-r` / `--no-res` | skip resources; code only |
| `-j <n>` | threads, default 6 |
| `--output-format json` | machine-readable AST instead of Java text |
| `-e` / `--export-gradle` | emit an importable Gradle project — use when you intend to patch and rebuild |
| `--single-class <fqcn>` | decompile exactly one class to stdout/file. Seconds instead of minutes |

### When output looks wrong

| Flag | Use |
|---|---|
| `--show-bad-code` | emit code jadx *knows* is inconsistent instead of dropping the method. Always on for audit work — a missing method is worse than a wrong one |
| `-m restructure` | force normal Java structure |
| `-m simple` | linear instructions with `goto`s — when restructuring produces nonsense |
| `-m fallback` | raw instructions, no transforms. The last resort that always produces *something* |
| `--no-inline-methods`, `--no-inline-anonymous` | stop jadx folding callees into callers; makes a call path traceable |
| `--add-debug-lines` | comment each line with its bytecode line number — essential when correlating with a Frida trace or a stack frame |
| `--comments-level error\|warn\|info\|debug\|none` | controls the `/* JADX ERROR/WARN */` markers. Keep at `warn` or lower; those markers are your coverage oracle |

### Obfuscation

| Flag | Use |
|---|---|
| `--deobf` | rename unreadable identifiers to generated names |
| `--deobf-min 3` / `--deobf-max 64` | rename names shorter/longer than these |
| `--deobf-cfg-file <f>` / `--deobf-cfg-file-mode overwrite` | where the generated name map (`.jobf`) is written. Default is beside the input |
| `--mappings-path <f>` | import real mappings — Tiny, Tiny v2, Enigma. **If you can get the app's R8/ProGuard `mapping.txt`, this beats everything else in this guide** |
| `--deobf-res-name-source code\|resources` | recover obfuscated resource names from the `R` class |
| `--use-kotlin-methods-for-var-names` | recover variable names from Kotlin intrinsics (on by default) |

### Graphs

| Flag | Use |
|---|---|
| `--call-graph json` | whole-app call graph as JSON. The cheap way to answer "what can reach this method from an exported entry point" without a GUI |
| `--cfg` / `--raw-cfg` | per-method control-flow graph as dot |

`jadx plugins --help` manages input plugins (dex, smali, java, aab, apkm).
`--disable-plugins <ids>` when one of them chokes on a file.

---

## 4. Manual triage order

The order matters: each step narrows what is worth decompiling.

```powershell
jadx -s -d out-fast app.apk
```
**1. Manifest first, no decompilation.** Seconds. Read
`out-fast/resources/AndroidManifest.xml` for `debuggable`, `allowBackup`,
`usesCleartextTraffic`, `networkSecurityConfig`, `minSdkVersion`, every
`exported` component, and every `BROWSABLE` intent-filter. This tells you
where untrusted input enters. Everything after this is about *what happens to
that input*.

**2. Decide whether decompiling is even worth it.** `unzip -l app.apk` (or
`python -c "import zipfile;print(zipfile.ZipFile('app.apk').namelist())"`).
If you see `assets/flutter_assets/`, `index.android.bundle`, `assemblies/` or
`assets/www/`, read section 7 before you wait on a full decompile.

```powershell
jadx -d out --deobf --show-bad-code --comments-level warn app.apk
```
**3. Full decompile.** Minutes. `--no-imports` additionally makes every type
fully qualified, which is uglier to read but far easier to grep — a rule
anchored on `new SecretKeySpec` misses `new javax.crypto.spec.SecretKeySpec`,
which is exactly the bug `jadx_audit.py`'s selftest caught.

**4. Grep the sources, not the APK.** Decompiled Java has resolved constants
and resource names that the raw dex does not.

```powershell
Select-String -Path out\sources\**\*.java -Pattern "AIza|PRIVATE KEY|eyJ|AKIA|xox[baprs]-" -List
```

Grep camelCase **and** snake_case **and** the bare key name on every sweep —
`client_secret`-only grepping has already missed a live `clientSecret`.

**5. Pivot from the manifest into the code.** For each exported component,
find its class in `out/sources` and read what it does with the incoming
`Intent` before any authorization check. That join — exported surface × what
the handler trusts — is where the real findings are, and no grep produces it.

**6. Resources are evidence too.** `out/resources/res/values/strings.xml`,
`res/xml/*.xml` and `assets/` hold endpoints, Firebase config, API keys and
leftover debug flags that never appear in code.

---

## 5. When jadx fails on a class

Escalate in this order, cheapest first:

```powershell
jadx --single-class com.example.Stubborn --show-bad-code -m fallback app.apk
```

1. `--show-bad-code` — gets you the inconsistent body instead of nothing.
2. `-m simple` — linear form; readable enough to follow data flow.
3. `-m fallback` — raw instructions. Always works, reads like smali.
4. `apktool d` for real smali, when you need to patch and rebuild.
5. Accept it and say so. **A class jadx failed on is untested, not clean.**
   Grep the output tree for `JADX ERROR` to get the full list —
   `jadx_audit.py` does this and puts the count in its Coverage section.

---

## 6. jadx-gui, for the parts a CLI cannot do

Worth opening even in a CLI-first workflow:

- **Usage search / xrefs** (`x` on a symbol) — the fastest way to answer "who
  calls this". A tree-structured usage search landed in 1.5.2.
- **Global text search** across code, resources and strings at once.
- **Rename and persist** — rename a class/field in the GUI, save the project,
  and `--mappings-path` feeds those names back into CLI runs.
- **Copy as Frida snippet** — right-click a method, get a working hook
  skeleton. There is a dialog for selecting which methods to generate.
- **Hex viewer** (1.5.2+) for raw assets.
- **Deobfuscation toggle** without re-running the whole decompile.

---

## 7. The framework walls — where jadx stops being the right tool

This is the section that matters most, because a clean jadx result on any of
these apps means nothing.

| Signal in the APK | What it means | Use instead |
|---|---|---|
| `assets/flutter_assets/` + `libflutter.so` + `libapp.so` | **Flutter.** Business logic is compiled Dart AOT inside `libapp.so`. jadx shows only the embedding and plugin shims | **Blutter** (recovers Dart class/function names from the snapshot), `reflutter` for traffic, Frida on `libapp.so` |
| `assets/index.android.bundle` | **React Native.** Logic is JavaScript in the bundle | Read the bundle directly; it is often unminified |
| …plus `libhermes.so` | Bundle is **Hermes bytecode**, not JS | `hermes-dec`, `hbctool` |
| `assemblies/*.dll`, `libmonodroid.so` | **.NET MAUI / Xamarin** | ILSpy, dnSpy, `ilspycmd` |
| `assets/www/index.html` | **Cordova / Ionic** — a WebView app | Read the HTML/JS; check `config.xml` allow-lists |
| `libunity.so`, `assets/bin/Data/` | **Unity** (IL2CPP or Mono) | Il2CppDumper, dnSpy |
| `libjiagu`, `libshell`, `libSecShell`, `libDexHelper`, `aliprotect` | **Packed.** The real dex is decrypted at runtime | Dump from memory: Frida `dexdump`, FRIDA-DEXDump, or an unpacker for that specific packer |
| `DexClassLoader` / `InMemoryDexClassLoader` in code | Code arrives **after install**. It is not in the APK at all | Intercept the download, or dump the loaded dex at runtime |

**Worked example, a real Flutter client.** Its single `classes.dex`, 401
`flutter_assets` entries and `libapp.so` mean the jadx-visible surface is the
Flutter host plus plugins. The manifest, the exported surface and the native
inventory are still real findings — the Dart layer simply is not covered, and
any report that does not say so is lying by omission.

---

## 8. Division of labour

| Tool | Reach for it when |
|---|---|
| **jadx** | You want to *read the logic*. Best Java output of anything free |
| **apktool** | You need **smali you can edit and rebuild**, or byte-faithful resources. jadx output does not recompile |
| **aapt2 / apksigner / keytool** | Manifest badging, signature and certificate facts |
| **Ghidra / radare2 / Blutter** | Native work: `libapp.so`, Dart AOT identification, cross-version diffing. jadx has no disassembler at all |
| **Frida / objection** | Anything jadx cannot see because it only exists at runtime: decrypted strings, pinning, root checks, loaded dex |
| **`jadx_audit.py`** | The repeatable triage pass with an honest coverage statement |

---

## 9. Gotchas that cost time

- **`--deobf` renames things.** Generated names are *not* runtime names. A
  class name from a deobfuscated run will not match a Frida hook or a stack
  trace. The `.jobf` map beside the input is the translation; keep it.
- **`--no-imports` changes every type to its fully-qualified form.** Great for
  grepping, and a silent false-negative generator for any regex written
  against the short form. Pick one and write your patterns for it.
- **Several jadx versions on one machine** (a pinned release, a distro package,
  a copy bundled inside another tool) produce different line numbers and
  sometimes different code. Record which one produced the evidence you quote.
- **Absence of a string proves nothing.** jadx only recovers *literals*.
  Anything concatenated, decrypted on use, built from a resource id, or fetched
  over the network is invisible. Before reporting "no hardcoded secrets",
  confirm your detector can see a planted one — that is what
  `jadx_audit.py --selftest` is for.
- **Zero `.java` files out is a tool failure, not a clean app.** Check the
  exit code and the file count before reading any grep result as a negative.
- **Decompiled code is not the running code.** jadx reconstructs; it guesses
  at types and control flow. Before a finding goes in a ticket, confirm the
  behaviour against the real app, not against the decompilation.
