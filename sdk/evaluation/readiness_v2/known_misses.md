# Known misses (detection, 0.3.0 default profile)

Disguises the default `SecretScanner()` and `PIIScanner()` do not catch. Each row is a
case in `corpus.py` (`known_miss_cases()`, `pii_known_miss_cases()`); `run.py` fails if a
listed case starts being caught (update this page) or if this list and the corpus differ.
They count as missed in `disguises_caught_default`.

What is caught instead is in `corpus.evasion_cases()` and `pii_evasion_cases()`: JSON,
Python, ES6 and hex escapes, percent and numeric HTML references, zero-width, soft
hyphen, bidi, variation-selector, combining-mark, control and terminal-colour splits,
fullwidth and tag characters, and base64 (single-line, wrapped, URL-safe, nested once,
UTF-16LE, PEM keys in Kubernetes secrets). Since the detection boost also: a Cyrillic or
Greek homoglyph in a word that mixes scripts and whose skeleton starts like a token
(UTS #39 confusables, for those two scripts), adjacent string literals joined in code
(`"ghp_" + "..."`, implicit `"a" "b"`), hex and base32 runs that decode to text, a second
percent-decoding level (`%255F`), named HTML references for ASCII punctuation
(`&lowbar;`, `&commat;`), decimal digits of every script (Arabic-Indic), and the longest
vendor prefixes with a word glued in front (`EXAMPLEsk-proj-...`).

## Secrets

| Case | Disguise | Why it is missed | What would catch it |
| --- | --- | --- | --- |
| `whitespace_split_github` | A space inside the token | A space ends every token pattern | Not planned: too many false positives |
| `line_split_github` | A line break inside the token | As above | Not planned |
| `reversed_github` | The token reversed | No reverse view | Not planned |
| `rot13_github` | ROT13 of a line holding the token | No ROT13 view | Not planned |
| `gzip_base64_github` | base64 of gzip | Decompression is out of the work budget | Not planned in the hot path |
| `double_json_escape_github` | `\\u005f` (an escaped backslash, then `u005f`) | Backslash parity: this is the literal text `\u005f`, not an escape (a review fix) | Decoding a second level, which would reintroduce the parity bug |
| `long_binary_prefix_base64_github` | 100 binary bytes, then a line with the token, in one base64 run | Long runs are sniffed: if their first 48 bytes show no printable stretch of 16 characters, the run is taken for an image or digest and skipped. A short binary prefix is read through | Decoding every long run in full, which costs time on every image |
| `base64_after_budget_decoys_github` | An encoded token after 300 encoded decoys | The base64 pass stops at 256 text runs | Reported as `coverage_partial_encoded` (agent-default warns), not silent; raising the budget trades latency |

## PII

| Case | Disguise | Why it is missed | What would catch it |
| --- | --- | --- | --- |
| `email_spelled_out` | `name at domain dot io` | Shapes are syntactic | Not planned: too many false positives |

## Not disguises, but limits worth knowing

- The detection boost's views are bounded and narrow on purpose. Confusables are folded
  only for Cyrillic and Greek letters, inside a word that also holds ASCII letters or
  digits and whose skeleton then starts like a token; a token written wholly in another
  script, or a homoglyph from another script, is missed. String literals are joined only
  when adjacent (up to 64 spaces or tabs and one `+` on each side of at most one line
  break between them; 32 literals of 512 characters at most, without a backslash), not
  through variables, calls, `%`/`format` or template literals. A
  hex run is decoded only when its first 16 bytes read as ASCII text, and only whole runs
  of 40 or more hex digits; base32 only in the standard alphabet with its padding. Percent
  encoding is decoded two levels deep, no more. A glued word is read in front of
  `sk-proj-`, `sk-svcacct-`, `sk-admin-`, `sk-ant-...`, `github_pat_` and `pypi-` tokens
  whose body mixes cases and digits, and in front of connection URIs whose password looks
  generated; a glued word before any other prefix, or a URI with a chosen password glued to
  a word (`wordpostgres://u:pass@h`), is missed.
- The default pack reads the once opt-in families only where the value looks generated:
  Stripe live keys (`sk_live_`, `rk_live_`; test keys stay opt-in), connection URIs whose
  percent-decoded password has 12 or more characters, letters and digits and 3.3 bits of
  entropy per character, the AWS and Datadog keyword assignments, environment-style names
  (`DB_PASSWORD`, `API_TOKEN`) with a value of 16 or more characters in both cases and
  digits with 3.5 bits per character, and Authorization bearer tokens of 32 or more such
  characters with 4 bits per character. A chosen password (`hunter2`, `sup3rs3cretpw`), a
  lower-case name in code (`secret_key = ...`) and a hex-only value are left to the opt-in
  detectors.
- An environment-style value is read up to 256 characters, like the other assignments: a
  longer one (`AWS_SESSION_TOKEN=` and a 600-character token) is missed, and so is the
  `SessionToken` field of AWS CLI and SDK JSON (its `SecretAccessKey` is caught, and a
  session token cannot sign a request without it). A whole value of
  words and digits (`YourApiTokenHere123`, `MyServiceAccountToken2`,
  `Release-2024-11-Build-Alpha9`) is read as an `.env.example` placeholder and skipped; so
  is about 0.2% of random 16-character values, and under 0.1% of longer ones, that split
  into such words by chance.
- Aadhaar, PAN and Indian mobile numbers are read by default only with their word within
  32 characters before or 16 after (`Aadhaar`, `UID`, `PAN`; for a mobile, a word that
  names a phone: `mobile`, `mob`, `phone`, `cell`, `WhatsApp`, `SMS`, `contact number`,
  `call me`, `my number`, `+91`, `0091`); the bare shapes stay opt-in (`formats=[...]`). A
  mobile number next to only `number`, `call`, `contact` or `tel` (`Order number
  9876543210`, `Tel: 98765 43210`), or after `cell` and a spreadsheet reference (`cell A1`),
  is not read: such words name order, build and tracking numbers in agent output far more
  often. A mobile written with the trunk `0` (`Mobile: 098765 43210`) is missed.

- The opt-in Stripe detector (frozen 0.2.1 contract) never accepts a shorter match, so a
  key glued to `-` or `_` and more characters (`sk_live_...-EXAMPLE`) is a malformed
  candidate and not reported. A glued letter or digit suffix is reported.
- The default Stripe live-key detector misses a key glued to `_` and more characters
  (`sk_live_..._EXAMPLE`, `sk_live_..._xxxxxxxx`): `_` counts as part of the word, so the key
  has no end there. Glued to `-` (`sk_live_...-EXAMPLE`), the key is reported and only the
  suffix stays.
- Opt-in credential assignments skip values that read as code (`(`, `[`, `{`, `<`, `${`,
  paths, URLs) or as a whole-value placeholder (`${VAR}`, `<your-key>`, `changeme`). A real
  value written with such decoration around it (`password=<value>()`) is skipped too.
- Opt-in credential assignments report a passphrase such as
  `correct-horse-battery-staple`, but skip a real one in these shapes:
  - a word in it is placeholder or credential vocabulary (`purple-key-monkey-river`,
    `local-river-stone-lamp`): such phrases are almost always test values;
  - two or three plain words, lower case or capitalised (`purple-monkey-dishwasher`); four
    or more words, or a word in mixed case (`AbcDef-GhiJkl-MnoPqr`), are reported;
  - words joined by `.` (`correct.horse.battery.staple`, read as a dotted path), upper-case
    words joined by `_` (`CORRECT_HORSE_BATTERY_STAPLE`, a constant name) and camelCase
    (`correctHorseBatteryStaple`, a variable name);
  - lower-case words joined by `_` and not quoted (`DB_PASSWORD=correct_horse_battery_staple`,
    a variable in code); quoted, they are reported;
  - not quoted and followed by more words on the line (`password: correct-horse-battery-staple
    for now`), read as prose.
- A placeholder word at either end of a value is set aside and the rest must read as a
  secret on its own, so a short real value behind one is skipped when what is left has
  under 8 characters or low entropy (`the` or `test` followed by 8 characters with a
  repeat).

- A secret split across two scans (two chunks, two tool calls) is seen by neither unless
  the engine overlaps chunks by `guardtrellis.detectors.MAX_MATCH_CHARS`.
- The connection-string and Stripe detectors refuse input over 100,000 characters
  (`MAX_CHUNK_CHARS`); an engine must chunk larger text.
- A private-key header that directly closes a string literal, or trails off with `...`,
  with no key material in the next 256 characters, is treated as a marker in code, not a
  key. A key whose header is split from its body that way and whose body starts more than
  256 characters later is missed.
