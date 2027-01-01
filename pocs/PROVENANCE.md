# `pocs/` provenance and classification record

This directory is a vendored corpus of declarative vulnerability-verification
templates consumed by the `poc` package. It is third-party data, not project
source. Nothing in it is executed as code and nothing in it is trusted as a
claim.

## Lineage

- Copied verbatim from the sibling project **Lscan** (`Lscan/pocs`), which
  itself maintains a local derivative of **`zan8in/afrog-pocs`** (MIT,
  Copyright (c) 2022 zan8in) plus locally authored templates.
- **The upstream commit is not recorded.** No clone was available when the copy
  was made, so no revision identifier was captured. This is a known gap rather
  than an oversight, and it is why the trust anchor below is in-repo.
- Files copied: the directories `CVE`, `CNVD`, `vulnerability`, `fingerprinting`,
  `default-pwd`, `unauthorized`, `disclosure`, `unverified`, and the root files
  `template.yaml` and `tcp-demo.yaml`. Upstream's `IMPORT.md` and `README.md`
  were deliberately left behind; the facts worth keeping are here instead.
- Templates are **not** edited to fit the ARTEX model, and their text is not
  localised. A translated template is a template nobody can diff against upstream.

## Licence

The templates are MIT-licensed material vendored into an AGPL-3.0 repository.
That direction is compatible; the condition is that the original copyright
notice survives, which is why it is reproduced here and why no `author` field
inside a template is removed. The standard MIT permission notice, verbatim:

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Copyright (c) 2022 zan8in — for `zan8in/afrog-pocs`, the upstream corpus.
Copyright (c) 2026 Lscan contributors — for the locally authored templates and
reorganisation copied through Lscan.

## Trust anchor

`SHA256SUMS` holds one `sha256  <corpus-relative-path>` line per template,
generated in this repository. That is the check that matters: a checksum file
shipped by the same source as the content can vouch for itself, so upstream
digests are not used. Any change to a template must arrive with `SHA256SUMS`
regenerated in the same commit, which makes it a reviewable diff instead of a
silent supply-chain mutation.

## Inventory (measured, not asserted)

| | |
| --- | --- |
| Templates | 1698 (1697 `.yaml`, 1 `.yml`) |
| Total size | 8.4 MB |
| Symlinks | none |
| By directory | `vulnerability` 888, `CVE` 446, `fingerprinting` 131, `default-pwd` 91, `CNVD` 51, `unauthorized` 41, `disclosure` 37, `unverified` 11, root 2 |
| Rejected by the loader | 0 files skip: none needs a JavaScript rule or a gopoc script |

Upstream's own import note reports 1706 files scanned with 30 unusable (21 gopoc,
9 javascript). Those 30 are absent from this corpus, which is why the loader's
skip list is empty here.

## Classification

`CLASSES.json` records the risk class of every template, derived from the
template's **structure** by `poc/classify.go`. It is generated, not authored:

```bash
ARTEX_POC_MANIFEST_UPDATE=1 go test ./poc -run 'TestManifestIsCurrent|TestCorpusDigestsAreCurrent'
```

`go test ./poc` fails if the committed files disagree with the classifier, so a
rule change cannot land without its blast radius appearing in the diff.

| Class | Count | Runtime gate |
| --- | --- | --- |
| `probe` | 1376 | runs by default |
| `write` | 164 | `-allow-exploit` |
| `brute` | 75 | no flag; always skipped with reason `brute-unimplemented` |
| `oob` | 83 | `-oob <callback-url>` on the recorded HTTP leg; without one of the two, skipped with `oob-required`, and a DNS-channel template is always skipped with `oob-dns-unsupported` |

Structural facts recorded alongside each class: `has-brute` 75,
`has-write-method` 730, `has-upload-form` 209, `has-multipart-upload` 121,
`needs-oob` 89. Precedence is `brute > write > oob > probe`, which is why 89
OOB-dependent templates yield only 83 `oob` entries: 2 are write-shaped and 4 are
credential sweeps. The runner therefore reads `needs-oob` independently of the
class rather than letting precedence hide a payload whose proof arrives out of
band instead of in the response.

### The accepted cost of the narrow `write` rule

`write` requires **both** a non-`GET` method **and** an upload-shaped marker. A
`POST` that achieves state change without an upload marker — command injection,
SSTI, deserialisation — is classed `probe` and **does go out by default**. 730
templates carry a non-`GET` method but only 164 are classed `write`.

This is a deliberate trade-off, not an oversight. Treating every non-`GET` method
as a write would move roughly 570 further templates behind `-allow-exploit` and
turn the class into "the author called it exploitable", which is a claim rather
than a structural property. The trade-off is pinned by
`poc/classify_seed_test.go` so that widening or narrowing the rule is a decision
someone has to make twice: once in `classify.go` and once in the test that
states the cost.

One marker is decisive on its own: a request that declares a `multipart/form-data`
Content-Type **and** carries a `filename=` file part is an upload whatever method
transports it, so `method: GET` cannot veto the class. Two corpus templates gain
the `write` class this way. The signal is anchored at the start of the header
value on purpose: one corpus template sends a Struts2 OGNL payload whose
Content-Type merely ends in the literal `multipart/form-data`, and another
mentions an upload form in its prose while issuing only `GET`s. Both stay
`probe`.

## What the templates claim, and what that is worth

`info.name`, `info.severity`, `info.reference`, tags and author fields describe
what a third-party author says a template finds. They are data. `Classify` never
reads them, and a template labelled `information disclosure` that uploads a file
is still classed `write`. Conversely, a template named "Remote Code Execution"
that only reads a banner is still a `probe`.

Because the corpus is third-party text, it also carries authoring artefacts that
are never sent: example hosts in comments, reference URLs, and Chinese-language
markers inside match expressions. These are covered by `SHA256SUMS` and reach the
model only as template content.
