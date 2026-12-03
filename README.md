# jadx-audit

One APK in, a full static triage report out, with [jadx](https://github.com/skylot/jadx) as the only engine.

A single-file Python script. No pip install, no config, no dependencies beyond
a JRE. It runs jadx, mines what jadx produces, and writes a Markdown, JSON and
HTML report — with a **Coverage section printed above the findings** that names
every class of issue the run could not have found.

```
python3 jadx_audit.py app.apk
```

## Why the Coverage section is first

Most scanners have a slot for findings and no slot for *untested*. "No findings"
then means both "we checked and it is clean" and "we never managed to look", and
you cannot tell which.

So every report opens with what the run was structurally unable to see: classes
jadx failed on, native libraries nobody disassembled, a Dart or Hermes layer
that holds the actual business logic, string-encryption, the entropy floor below
which a key is not reported. On a Flutter or React Native app that section *is*
the finding.

## Install

Needs Python 3.9+ and a JRE 11+ (jadx's own requirement). jadx itself is
downloaded on first run — the current release, into `~/.recon/jadx`, no sudo.
Override that location with `JADX_AUDIT_HOME`, or point at an existing install
with `--jadx /path/to/jadx`.

Developed and tested on CPython 3.13. The 3.9 floor reflects the syntax used,
not a run on 3.9 — if it breaks on an older interpreter, please open an issue.

```bash
git clone https://github.com/Omhhalabi/jadx-audit
cd jadx-audit
python3 jadx_audit.py --selftest     # offline, no APK, no network
```

## Usage

```bash
python3 jadx_audit.py app.apk                      # full triage
python3 jadx_audit.py app.apk -o out/myapp         # choose the output directory
python3 jadx_audit.py app.apk --validate           # also test found credentials LIVE/DEAD
python3 jadx_audit.py app.apk --resume             # reuse a previous decompile
python3 jadx_audit.py app.apk --first-party com.acme
python3 jadx_audit.py --selftest
```

Takes anything jadx accepts: `.apk .dex .jar .class .smali .zip .aar .arsc
.aab .xapk .apkm`.

There is no `--level`. Every run does a full decompile with `--deobf` and
`--show-bad-code`. For a manifest-only peek, `jadx -s -d out app.apk` by hand is
seconds.

## What it reports

**Manifest and exported surface** — exported activities/services/receivers/
providers, permissions, intent filters, browsable deep-link schemes,
`debuggable`, `allowBackup`, `usesCleartextTraffic`, network security config
(cleartext permitted, user trust anchors, missing pin-set), min/target SDK.

**Secrets and endpoints** — provider-specific formats (Google API keys, AWS,
Slack, GitHub, Stripe, SendGrid, Mapbox, Twilio, JWTs, PEM blocks, credentials
in URLs) plus an entropy-gated generic rule, and a full URL/host/API-path
inventory. Keys match in camelCase *and* snake_case: a snake_case-only sweep
once missed a live `clientSecret`.

**Crypto, storage, WebView** — ECB and implicit-ECB ciphers, literal keys and
IVs, weak hashes, broken ciphers, seeded randomness, empty `checkServerTrusted`,
all-accepting hostname verifiers, `onReceivedSslError` → `proceed()`,
world-readable file modes, SharePreferences writes of secret-named values,
credentials interpolated into logcat, concatenated SQL, `addJavascriptInterface`,
file access from `file://` URLs, remote WebView debugging.

**Framework and honesty** — Flutter / React Native / MAUI / Cordova / Unity
detection with what to use instead, packer and RASP native components, native
`.so` inventory, an obfuscation estimate, and the list of classes where jadx
itself emitted a `JADX ERROR`.

Kotlin is **measured, not assumed**: the stdlib arrives with any transitive
dependency, so the report counts how many decompiled classes carry
`@kotlin.Metadata` and says `kotlin`, `stdlib-only` or `unknown` rather than
asserting the app's language from a zip entry.

**Recovered Kotlin names** — `@kotlin.Metadata` records the names the Kotlin
compiler saw, and R8 renames the JVM identifiers without always rewriting it.
So an obfuscated class `a.java` can give up `PaymentProcessor`, `chargeCard`,
`apiSecret`. Better than `--deobf`, which only invents names. The full map goes
to `kotlin-names.json`; the report tabulates the obfuscated classes, where the
recovery is worth something. Only the `d2` name list is read — decoding `d1`
needs the kotlin-metadata protobuf, so names are not attributed to individual
functions, and R8 can rewrite `d2` too, which makes a name here evidence rather
than proof.

## First-party vs vendor

Findings are split into two sections. This matters more than it sounds: a
production Flutter app in testing decompiled to **3,899 classes of which 2 were
first-party**. Without the split, two real findings arrive buried under nine
hits from bundled Google and AndroidX libraries, and SHA-1 used for certificate
fingerprinting reads like a crypto defect.

The split is by package prefix, defaulting to the manifest package plus its
two-label vendor prefix (`com.acme.myapp` also matches `com.acme.*`). Override
with `--first-party`.

It is a triage aid, not ground truth, and the report says so: R8/ProGuard
minification moves classes into jadx's unnamed `p000` package, so minified
first-party code lands in the vendor section.

## `--validate` sends traffic

Off by default. A default run opens no socket and every credential is reported
as an `UNVERIFIED` candidate.

With `--validate`, found credentials are tested against their own issuer and
classified from the *response body*, not the status code — Google returns
HTTP 200 for a rejected key, and distinguishes "API key not valid" (dead) from
"not activated on your API project" (**the key is valid**, that one API is off).
Verdicts: `DEAD`, `LIVE-UNRESTRICTED`, `LIVE-BUT-RESTRICTED`,
`LIVE-KEY-PROBE-API-DISABLED`, `INCONCLUSIVE`.

Outbound requests can only ever reach the hosts in `VALIDATION_HOSTS` at the top
of the script. That allowlist is the safety brake — read it before using the
flag, because editing it removes the brake. Only Google, Slack, GitHub, Stripe
and Mapbox have oracles; everything else stays `UNVERIFIED`, and the report says
which providers had no oracle rather than implying they were cleared.

**This sends credentials belonging to the app you are testing to third-party
APIs.** Use it only where you are authorised to.

## `--selftest`

Offline, no APK, no network. It is a positive *and* a negative control:

- every rule must fire against a fixture of planted positives
- **no rule may fire against a benign fixture** — which carries every real false
  positive found in testing, so each one is a permanent regression control
- every manifest detector must fire
- the credential-body classifier is checked against recorded response bodies
- the first-party classifier must reject partial prefix matches
  (`com.selftester` is not `com.selftest`)
- stored verdicts must survive a re-run without reverting to `UNVERIFIED`
- the validation allowlist must refuse a foreign host

A planted secret proves a detector can *see*. It does not prove it can *tell* —
hence the benign fixture. Both halves are the point.

## Output

```
outdir/
  report.md  report.json  report.html
  raw/<stage>.json          one per stage, re-used by --resume
  jadx/                     the decompiled tree, kept for grepping
  jadx-stdout.log  jadx-stderr.log
  state.json
```

Reports list every evidence item. Long lines are truncated; items are never
dropped.

## Known blind spots

jadx turns Dalvik bytecode into Java. If the logic is not in a dex file, this
tool cannot see it, and the report says so rather than returning quietly clean:

| Signal | Reality | Use instead |
|---|---|---|
| `flutter_assets/`, `libapp.so` | logic is Dart AOT | Blutter, reflutter |
| `index.android.bundle` | logic is JavaScript | read the bundle |
| …plus `libhermes.so` | Hermes bytecode | hermes-dec, hbctool |
| `assemblies/*.dll` | .NET MAUI / Xamarin | ILSpy, dnSpy |
| `assets/www/` | Cordova WebView app | read the HTML/JS |
| `libjiagu`, `libshell`, … | packed, dex decrypted at runtime | dump from memory with Frida |
| `DexClassLoader` | code arrives after install | intercept or dump at runtime |

Also invisible: anything in native code (no disassembler here — `.so` files are
inventoried, not read), strings built at runtime or decrypted on use, and
low-entropy secrets below the documented thresholds.

See [JADX-FIELD-GUIDE.md](JADX-FIELD-GUIDE.md) for driving jadx by hand: the
flags that matter, a manual triage order, what to do when decompilation fails,
and where jadx stops being the right tool.

## Licence

MIT. See [LICENSE](LICENSE).

jadx itself is Apache-2.0 and is downloaded at runtime, not vendored here.
