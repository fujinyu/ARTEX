# Built-in web-technology fingerprint data

The two files in this directory are third-party **data**, not code, and not
written by either ARTEX or Lscan. They were copied byte-for-byte out of Lscan's
`pkg/webtech/data` (MIT) and are embedded into the binary by
`../embedded.go` via `go:embed`. The parser, merge logic, Aho-Corasick prefilter
and matcher live one level up in `fingerprint/webtech`.

| File | Upstream source | Rules | Match conditions | Notes |
|---|---|---|---|---|
| `afrog-rules.yaml` | `afrog/pkg/webscan/fingerprints/rules.yaml` | 10,529 | ~13,421 | Curated by the afrog project; carries CPE, confidence, per-rule category |
| `wappalyzer.json` | `afrog/pkg/webscan/fingerprints/wappalyzer.json` | 5,965 | 7,895 | afrog's conversion of the wappalyzer project's `technologies.json`; broad coverage, skews to `scriptSrc` |

Merged (same-id rules keep the earlier metadata and union the later rule's match
entries): **16,425 rules**. `TestBuiltinLoads` asserts a floor of 15,000.
Parsing plus syntax-checking every pattern takes ~0.2-0.3 s once, on first
`Builtin()` call; regex compilation itself is lazy and capped (see
`../regexcache.go`).

## Refresh

```bash
# 1) overwrite the data files, keeping the file names
cp ../afrog/pkg/webscan/fingerprints/rules.yaml     fingerprint/webtech/data/afrog-rules.yaml
cp ../afrog/pkg/webscan/fingerprints/wappalyzer.json fingerprint/webtech/data/wappalyzer.json

# 2) rule-count floor, real-world matches, prefilter equivalence
go test ./fingerprint/webtech/ -run 'Builtin|Prefilter|Merge' -v
```

`TestBuiltinLoads` exists because a truncated or deleted data file still builds:
the binary links, everything runs, and the recognition capability is silently
gone. Treat a failure there as a data-integrity problem, not a flaky test.

## Integrity

ARTEX pins SHA-256 for third-party assets rather than trusting a checksum file
that ships with them. The digests of both files as imported are:

```
b1e9f375d0b6dfa05a6b0c0fecf3e922881ab06a1159dad4758dad622d90a1f7  afrog-rules.yaml
6a3a3dec9cf5d033cb4d3c9a243790195147265652cd70ef37b62cf372cee3af  wappalyzer.json
```

Recompute with `sha256sum fingerprint/webtech/data/*` after a refresh and update
the table above in the same commit. No automated check compares these digests
yet, so the table is the review point for a data change.

## Field semantics understood by the matcher

- `source`: `header` (optionally a specific `header` name, otherwise the whole
  header block), `body` / `html` / `text`, `title`, `favicon` (signed decimal
  mmh3, Shodan convention), `cookies` / `meta` (by `key`: presence, or value
  match), `url`, `scriptSrc`, `scripts`, `css`.
- Patterns are Go RE2: named groups `(?<version>...)` are supported,
  lookahead/lookbehind is not. Invalid patterns are dropped at load time, so an
  upstream PCRE-only rule simply never matches.
- Version templates accept both `${version}` / `${name}` (afrog style) and
  `$1`..`$9` (wappalyzer style). A template that cannot be fully expanded yields
  an empty version rather than a literal `$1`.
- Keys the struct does not declare (`search_tags` and similar) are ignored.
- `scriptSrc` / `scripts` / `css` require the caller to populate those fields from
  same-origin asset fetches. Left empty, those rules cannot fire and do not
  produce false positives.

## Licence

`afrog-rules.yaml` comes from afrog, MIT. `wappalyzer.json` is derived from the
wappalyzer project's `technologies.json` and is GPL-3.0. The data therefore
travels under its own upstream terms: keep this file and the embedded origin
comments with any redistribution. The Go code in this package is MIT-derived
from Lscan and is distributed under ARTEX's AGPL-3.0.
