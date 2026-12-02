# Known misses (detection, 0.3.0 default profile)

Disguises the default `SecretScanner()` and `PIIScanner()` do not catch. Each row is a
case in `corpus.py` (`known_miss_cases()`, `pii_known_miss_cases()`); `run.py` fails if a
listed case starts being caught (update this page) or if this list and the corpus differ.
They count as missed in `disguises_caught_default`.

What is caught instead is in `corpus.evasion_cases()` and `pii_evasion_cases()`: JSON,
Python, ES6 and hex escapes, percent and numeric HTML references, zero-width, soft
hyphen, bidi, variation-selector, combining-mark, control and terminal-colour splits,
fullwidth and tag characters, and base64 (single-line, wrapped, URL-safe, nested once,
UTF-16LE, PEM keys in Kubernetes secrets).

## Secrets

| Case | Disguise | Why it is missed | What would catch it |
| --- | --- | --- | --- |
| `homoglyph_github` | A Cyrillic letter in place of a Latin one (`gh`, Cyrillic er U+0440, `_`) | NFKC does not fold confusables | A confusables skeleton (UTS #39) for prefixes only |
| `string_concatenation_github` | `"ghp_" + "rest"` in code | Detection is lexical; it does not evaluate code | Joining adjacent string literals in a code view |
| `whitespace_split_github` | A space inside the token | A space ends every token pattern | Not planned: too many false positives |
| `line_split_github` | A line break inside the token | As above | Not planned |
| `reversed_github` | The token reversed | No reverse view | Not planned |
| `hex_encoded_github` | `bytes.hex()` of a line holding the token | Hex runs are treated as hashes and skipped | A hex pass that decodes only to printable text, like the base64 pass |
| `rot13_github` | ROT13 of a line holding the token | No ROT13 view | Not planned |
| `gzip_base64_github` | base64 of gzip | Decompression is out of the work budget | Not planned in the hot path |
| `base32_github` | base32 of a line holding the token | Only base64 alphabets are decoded | A base32 pass, if real traffic shows it |
| `double_json_escape_github` | `\\u005f` (an escaped backslash, then `u005f`) | Backslash parity: this is the literal text `\u005f`, not an escape (a review fix) | Decoding a second level, which would reintroduce the parity bug |
| `double_percent_encoded_github` | `%255F` | One level of percent decoding | A second level, bounded |
| `named_html_entity_github` | `&lowbar;` | Only numeric character references are decoded | A small table of named entities for ASCII punctuation |
| `glued_prefix_openai` | A word glued in front of a token (`EXAMPLEsk-proj-...`) | A token must start after a non-identifier character, so slugs such as `task-proj-...` are not read as keys (GitHub has worked this way since 0.1) | A boundary exception for the longest vendor prefixes, if real traffic shows it |
| `long_binary_prefix_base64_github` | 100 binary bytes, then a line with the token, in one base64 run | Long runs are sniffed: if their first 48 bytes show no printable stretch of 16 characters, the run is taken for an image or digest and skipped. A short binary prefix is read through | Decoding every long run in full, which costs time on every image |
| `base64_after_budget_decoys_github` | An encoded token after 300 encoded decoys | The base64 pass stops at 256 text runs | Reported as `coverage_partial_encoded` (agent-default warns), not silent; raising the budget trades latency |

## PII

| Case | Disguise | Why it is missed | What would catch it |
| --- | --- | --- | --- |
| `email_spelled_out` | `name at domain dot io` | Shapes are syntactic | Not planned: too many false positives |
| `phone_arabic_indic_digits` | Arabic-Indic digits | NFKC keeps them; patterns are ASCII digits | Folding decimal digits (`unicodedata.decimal`) in the view |
| `email_named_entity` | `&commat;` | Only numeric character references are decoded | The named-entity table above |

## Not disguises, but limits worth knowing

- The opt-in Stripe detector (frozen 0.2.1 contract) never accepts a shorter match, so a
  key glued to `-` or `_` and more characters (`sk_live_...-EXAMPLE`) is a malformed
  candidate and not reported. A glued letter or digit suffix is reported.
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
