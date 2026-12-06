<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Track 1 deck

The Ranvier presentation for Track 1 (Build a Subnet): eight main slides and an appendix of eleven technical slides, 21 pages in all. `deck.html` is the source, and `Ranvier_Track1_Deck_draft_v<N>.pdf` is the latest build.

| Pages | Content |
| --- | --- |
| 1 | Cover |
| 2 to 8 | Problem, proposed solution, architecture, what works today, Bittensor integration plan, application roadmap, demo |
| 9 | Appendix index |
| 10 to 20 | Pipeline status, commit protocol, Move vault, latency, guest cost, Groth16 and verifier, statement and admission, scoring and Testnet, wallet access, DeFi ports, open deployment gates |
| 21 | Ending |

Every figure comes from a document in this repository at commit `cafcb8c` (December 6, 2026) or from the linked GitHub issue. Each slide names its sources, and the links in the PDF point at that commit.

## Build and check

```sh
./build.sh 2                        # writes Ranvier_Track1_Deck_draft_v2.pdf
node tools/audit-deck.cjs deck.html # layout and copy audit; needs Playwright and Google Chrome
pdffonts Ranvier_Track1_Deck_draft_v2.pdf
```

The audit reports text outside a slide, overlap with the footer or source line, clipped boxes, images or fonts that did not load, and copy that breaks the writing rules below. It does not replace looking at every rendered page.

## Design rules

- Black and white only. Grays mark secondary information; the only filled black elements are kickers, the highlighted bar of a chart, status chips that mean "on main", and the card a slide is about.
- Type: Google Sans for text and Google Sans Code for code, both bundled in `assets/fonts/`.
- Emphasis: a gray marker behind the key phrase of a headline (`<em>` inside `.title`). One marker per headline.
- Logos: project logos are shown in grayscale inside a bordered tile. They identify the upstream project a component uses; they do not imply endorsement.
- Pages are 1920 by 1080 pixels. Content stays inside 120-pixel side margins and above the source line.

## Writing rules

The deck follows the rules of the FunNow Korea and WARA decks, in formal American English.

- No middle dot, em dash, or en dash. Kickers use a colon ("A5 Proof cost: Guest execution"); ranges use "to".
- A headline is one full sentence that states the point of the slide.
- No "Not X, but Y" contrasts, no "X is where", "at the heart of", or "by design", and no closing line that repeats the headline.
- Plans take the future tense. Body text uses full sentences.
- Numbers keep the precision of their source. Each number on a slide appears in the cited document; derived figures (the two-point fit on slide 14) say how they were derived.

## Assets

- `assets/fonts/`: static instances of Google Sans and Google Sans Code, cut to Latin text and symbols by `tools/make_fonts.py` from the variable fonts in [google/fonts](https://github.com/google/fonts) (`ofl/googlesans`, `ofl/googlesanscode`). SIL Open Font License 1.1; see `OFL-GoogleSans.txt` and `OFL-GoogleSansCode.txt`.
- `assets/logos/`: avatars of the projects' GitHub organizations (`opentensor`, `aptos-foundation`, `move-language`, `succinctlabs`, `sqlite`, `ethereum`, `aave`) and the X profile image of FlowX (`@FlowX_finance`). These are trademarks of their owners.
