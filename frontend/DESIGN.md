# SafeShield design system: "Checked and stamped", poster edition

Every check comes back stamped, laid out like an Indian event poster: cream paper, black ink, a bold red, and mustard
yellow. Type is heavy and wide, and cards have hard 4–8px black offset shadows. Everything you can click answers
the pointer: buttons lift on hover and press in when clicked, cards rise, the stamp lands on arrival, the score counts
up, and detail rows slide open.

## Colour (src/styles.css `:root`)

| Token | Value | Use |
|---|---|---|
| `--ground` / `--sheet` | #f6eddd / #fffaf0 | Cream page / card paper |
| `--ink` | #1d1b1a | Text, borders, hard shadows, header |
| `--red` | #c8302a | Primary action, danger, the brand shield |
| `--saffron` | #f2b134 | Highlights, the current nav item, stripes |
| `--safe` | #2b7448 | Likely safe, Low |
| `--caution` / `--caution-fill` | #7d5200 / #f2b134 | Suspicious, Medium |
| `--danger` / `--critical` | #c8302a / #8f1d17 | High / Critical |
| `--unclear` | #5d5a55 | Can't tell yet (always dashed) |

A level is always named in words next to its colour. Colour never carries it alone.

## Type

- Display: **Archivo Variable** at weight 900. Poster headings run wide (110–118% width) and in uppercase. The postmark lettering is condensed to 62%.
- Reading: **Atkinson Hyperlegible Next**. Body text is 17px with a line height of 1.6.
- Mono: **Atkinson Hyperlegible Mono**, for hosts, IDs and submitted text.

## Shape

- Corners are 4px, with 2–3px black borders and hard offset shadows.
- Black-and-yellow hazard stripes close the hero and the result band.
- There are no accent bars on rounded boxes.
- All motion is off under prefers-reduced-motion.

## The result page (src/case/CaseFile.tsx, ResultSheet.tsx)

1. **The sheet.** It carries:
   - the postmark stamp (SVG, decorative, `aria-hidden`)
   - the verdict heading in the tone colour
   - the score as `NN / 100` with a level pill
   - a four-band scale on the app's own cut-offs (30 / 60 / 80)
   - at most 3 reasons, and a tinted "What to do" box
2. **Warning signs, always shown.** "Suspicious words" quotes the phrases from the message. "Link signs" shows the host and what is wrong with it.
3. **The caveat line:** it's an automated signal, not proof.
4. **More details.** These are labelled rows, closed by default, that show or hide (with `aria-expanded`):
   - How we reached this score
   - What the AI read in it
   - What each check found
   - Message and link in detail
   - Technical summary
   - Full report

   A row named in the address (`#/case/<id>/<section>`) opens itself. Printing opens all of them.
5. **Actions and feedback last.**

## Components

- `.button`: white with a blue rule. `.button-primary`: postal blue. `.button-quiet`: a text-weight action.
- `.risk`, `.level`, `.class-tag`: pills in the tone colours.
- `.chips`: rounded filters. The pressed one is filled postal blue.
- Tables sit on white with hairline rows. Stat cards use a coloured dot, not a bar.
