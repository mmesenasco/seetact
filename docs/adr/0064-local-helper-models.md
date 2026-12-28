# ADR 0064 — Local helper models

- Status: Accepted
- Date: 2026-12-11
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0009](0009-ai-integration.md) ("Teufelsberg ships no models")
- Relates to: [ADR 0010](0010-licensing-and-dependencies.md), [ADR 0023](0023-third-party-data-and-byo-key.md), [ADR 0047](0047-ai-triage.md), [ADR 0061](0061-products-reported-by-sources.md)

## Context
A product declared under a name the vulnerability catalogues do not use (KEV, EUVD, CSAF) never matches an advisory: for a small business this is the main reason it does not see the vulnerabilities that concern it. The inventory form suggests the catalogues' own names: by any part of the name, then by trigrams, with short names in brackets and version numbers handled (level 0 of the local-model analysis, `feeds/names.py`). What remains needs knowledge of the product, not similarity of the words: "Forti Gate" is FortiOS, "Palo Alto firewall" is PAN-OS.

seetact can include a small local model for a task that is simple, brings value, and cannot do harm. ADR 0009 says that seetact ships no models: users bring their own, and they are generative.

The bench (`scripts/names_bench.py`, 49 questions, KEV's 761 names on 11 December) gave:

| Search | Expected name in the first 5 |
|---|---|
| Any part of the name | 18 (37%) |
| Trigrams, short names, versions | 45 (92%) |
| `bge-small-en-v1.5` alone | 47 (96%) |
| Trigrams, then the model filling the free places | 47 (96%) |

One query takes about 7 ms on one core of a PC; the full model takes about 250 MB of memory and 133 MB on disk. The questions were written by the project and cover KEV only; EUVD has tens of thousands of names; devices found by DHCP and ARP (vendor from the MAC address, host name) have no questions yet.

## Decision
1. **What may ship.** Seetact may use *local helper models*: non-generative models (embeddings, classifiers) whose weights are under MIT, BSD or Apache-2.0, in ONNX format (never pickle), pinned by repository revision and SHA-256 in the code. Their output is always chosen from a closed set seetact already holds (for names: the catalogues' names); they never write text, never decide on their own, and nothing in the level, the confidence, correlation, notifications or actions depends on them (as ADR 0047 for AI). They run on the user's hardware and send nothing out. ADR 0009 still holds for generative models: those are brought by the user.
2. **First model: catalogue names.** `BAAI/bge-small-en-v1.5`, MIT (model card), revision `5c38ec7c405ec4b44b94cc5a9bb96e735b38267a`; `onnx/model.onnx` (SHA-256 `828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35`) and `vocab.txt` (SHA-256 `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3`). In the product form it is the third source of suggestions: the exact search first, then trigrams, then the model fills the places left, each marked "suggested by the local model". A person confirms the name; matching stays deterministic.
3. **Off by default, downloaded on first use.** The image does not contain the model. A person turns it on in *Settings*; seetact then downloads the two files from Hugging Face over HTTPS (no key, no redirect to another host, proxy settings respected), checks both hashes, and keeps them in the data directory. A file with another hash is deleted and the feature stays off, with the reason on the page. Offline installations place the two files by hand (`seetact model install --from DIR`), checked the same way.
4. **One runtime, our own tokenizer.** The only new dependency is `onnxruntime` (MIT), in the optional extra `teufelsberg[ml]` and in the published image. It bundles Eigen under MPL-2.0 (file-level copyleft: commercial redistribution allowed, the source of those files is public upstream) and Mbed TLS under Apache-2.0; both are listed in `THIRD-PARTY-NOTICES.md`. The WordPiece tokenizer of the model is written in seetact (about 60 lines), so neither `tokenizers` nor `huggingface-hub` with its dependencies is needed; a test compares it with the reference vocabulary on the catalogue names and the bench questions.
5. **It fails quietly.** Model missing, wrong hash, runtime absent, or an error at load or at query: suggestions come from the exact search and trigrams only, with a note in *Settings*, never an error in the form. Vectors of the catalogue names are computed in batch after each feed poll, stored with the model's identifier, and computed again when the model changes. Inputs are size-limited; inference runs in one worker thread with a bounded queue.
6. **The bench is the yardstick.** The model must stay at least as good as trigrams on the bench, and better on the queries trigrams miss; a CI job runs the bench only when the model, the thresholds or the questions change. The normal test suite uses a deterministic fake model.
7. **Next use, same model.** Proposing a product for a device found by DHCP or ARP ([ADR 0035](0035-inventory-observations.md)) uses the same index, once a set of questions for that case exists and the bench shows a gain.

## Consequences
- seetact can say, truthfully: "seetact includes a small local AI model (MIT-licensed) that recognises your products in vulnerability catalogues. It runs on your hardware, sends nothing out and never decides anything on its own." It is distinct from AI triage, which is generative, optional and connected by the user.
- The image grows by the `onnxruntime` wheel only (tens of MB); the model is downloaded only where someone turns it on, so a Raspberry or a small VM is unaffected until then.
- One outbound connection to Hugging Face at activation. An installation that allows no egress uses the manual install.
- A wrong suggestion costs a person's look, never a missed or invented match: the name still has to be confirmed.
- Every later helper model goes through this ADR: licence, ONNX, pinned hash, closed output, no effect on the level, a bench before it ships.

## Implementation note (2026-12-11)
- `teufelsberg.embed`: our WordPiece tokenizer (identical to the reference on 4,023 KEV texts: names, vulnerability names, descriptions, the bench questions), the files and their checks, the download, and `LocalModel`, which runs the model on one worker thread.
- Hugging Face answers each file with a redirect to its own download hosts (`*.hf.co`). The download follows redirects by hand, only to `huggingface.co`, `*.huggingface.co` and `*.hf.co` over HTTPS, at most five, and sends no credential; the hash check decides in any case.
- The names' vectors are computed in the background the first time a search needs them after the names change (not after each feed poll), and kept in memory with the model's identifier: a restart computes them again, in seconds for KEV. A query that finds them missing or stale is answered without the model.
- Suggestions below a similarity of 0.6 are left out: unrelated words reach about 0.55 against KEV's names.
- `scripts/names_bench.py --kev FILE --model DIR` runs the bench with the model as the product uses it; the workflow `model-bench.yml` runs it when the model, the name search or the bench change, and fails if the model finds less than trigrams.

## Bench for devices (2026-12-12)
Point 7 now has its questions: `tests/data/device_product_queries.yaml`, 53 devices written by the project from public product names (34 that should get a product, 19 that should get none: phones, computers, household devices, printers, products no catalogue holds). Each gives the network card's vendor as the IEEE registry writes it (or none) and a host name. `teufelsberg.feeds.device_names` holds the three methods compared; `scripts/names_bench.py --devices` runs them on KEV's names (762 on 12 Dec 2026):

| Method | Right | Wrong | Silent | Proposed where none should be |
|---|---|---|---|---|
| The card's vendor alone (its only product in the catalogues) | 4/34 | 0 | 30 | 2/19 |
| Host name words by trigrams, within the vendor's names | 14/34 | 0 | 20 | 0/19 |
| Trigrams, then the model | 20/34 | 0 | 14 | 1/19 |

What the first runs showed, and is now in the code:
- Within a vendor with several products the model cannot read a model number ("FGT60F", "NSA-2700", "PA-440"): its scores for right and wrong answers overlap (0.62–0.85 against 0.68–0.82). What separates them is the lead of the first name over the second; the model answers only when it leads by 0.06 or more, and otherwise says nothing.
- Host names that name a kind of device or a person's device (`android-…`, `iPhone-…`, `DESKTOP-…`, `ESP_…`, TV and printer defaults) give nothing, whatever the card's vendor; a vendor's only product is proposed only when the host name has no words, never when its words match nothing (a Yealink phone is not Yealink's device management server).
- A host name is scored against the vendor's product names only, not against the vendor's name too, which made every product of the vendor look close.
- The one wrong proposal left is a Yealink phone whose host name the model puts near Yealink's only catalogued product.

The thresholds were tuned on these same 53 questions, so the figures flatter both methods; the field run (`--devices --database-url URL --oui FILE`, which lists the proposals for the devices a site's sources found without scoring or storing them) is the check on real names. The bench fails when a method has 1 wrong proposal in 10 or more, or when the model finds less than trigrams; the `model-bench.yml` workflow runs it with the product bench.

**In the product (2026-12-12).** The device proposal ships with trigrams only; the model is added once a run on real devices shows what it adds there: the device page and `GET /api/v1/assets/{id}` (`suggested_product`) propose a name for a device without products, by `teufelsberg.feeds.device_names.by_trigrams`; a person adds it through the filled-in product form. `by_model` stays in the code and in the bench.
