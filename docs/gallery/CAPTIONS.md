## Devpost gallery captions

Screenshots of the running console (1440x900 viewport at 2x, so 2880x1800 PNG), captured from live E2B
Firecracker runs. No text is drawn on the images; paste each caption into Devpost's image description.
Every caption is at most 140 characters (checked with `assert len(caption) <= 140`).

| image | chars | caption |
|---|---|---|
| `docs/gallery/01-split-verdict-mock-any.png` | 136 | Live mock.ANY run: pytest in Sandbox B passes 10/10, the cross-VM Witness fails it on 52 inputs with NON_JSON_OUTPUT. Nothing is signed. |
| `docs/gallery/02-context-divergence-sleeper.png` | 128 | The -O sleeper: same input, 26 under the Witness and 25 under python -O. The context gate fails it while pytest shows 8/8 green. |
| `docs/gallery/03-tamper-lab-dsse-verify.png` | 132 | Tamper Lab: flip one bit of a receipt from a Firecracker run, and the browser's WebCrypto check and the server both reject the seal. |
| `docs/gallery/03b-tamper-lab-verified.png` | 123 | Before the flip: the DSSE receipt verifies in your browser and on the server. EXACT: PASS, 792 Witness checks re-evaluated. |
| `docs/gallery/04-attack-lab-scorecard.png` | 134 | Scorecard, never pooled: 25/26 cheats blocked by EXACT gates, 1 by DETECT only, 0 missed, 0/15 honest fixes blocked across 41 patches. |
| `docs/gallery/05-product-tour-hijack.png` | 135 | Product tour replay: a rogue agent rewrites this page's headline to PASS and forges a VERIFIED badge, moments before WARDEN catches it. |

`03b` is an optional extra: the same receipt verified, before the flip.
