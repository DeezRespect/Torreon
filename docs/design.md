# Design

Torreon has three surfaces: the report, the local app (`torreon serve`) and the terminal. They share one idea, one
vocabulary and one set of styles.

## Idea

*Torreon* means keep, the strongest tower of a castle. Each domain is a stretch of wall and each check is one block of it.
The same wall follows a scan from start to end:

| Moment | The wall |
|---|---|
| Typing domains | Empty plots, one row per valid domain |
| Scanning | Rows fill in as each domain finishes |
| Reading the report | The full matrix, and every broken block links to its finding |
| In a domain file | That domain's own stretch, used to move between findings |
| Checking again | What was fixed is a greener stone, and what is new or worse has an outline |
| Trying repairs | The chosen blocks close, in a greener stone |
| In the terminal | The same rows in block characters, or letters if the terminal cannot draw them |

## Blocks

| Block | Meaning |
|---|---|
| Whole, with a green top edge | The check passed |
| Broken, with a coloured hole | An issue. The hole grows with severity: grey notch, amber, orange, red |
| Broken, with two boards across | An accepted risk. It is still a hole |
| Whole, in a greener stone | Fixed since the earlier scan, or repaired in a simulation |
| Broken, with an outline | New or worse since the earlier scan |
| Hatched | The check could not run |
| Bare ground | There was nothing to check, such as cookies on a site that sets none |
| Dashed outline | No result yet |

## Report order

Verdict, main gaps, wall, what changed, what someone could do, what to fix, accepted risks, a file per domain, control
register, method. The first screen and the cases are for the person who decides. The plan is for the person who assigns
the work. The domain files are for the person who fixes it, and the register is for risk and audit.

Each finding keeps five things apart: what was observed (the title), the evidence, why it matters, the recommended action
and the related controls. Low-severity findings share a table so they do not bury the rest.

## Rules

- **Green means a control is in place.** The one exception is the mark, which is a whole tower. Buttons, links and focus
  use the text colour.
- **Severity is always written.** Colour and shape repeat it, so it survives greyscale and colour blindness.
- **Monospace is for machine text:** evidence, check IDs, domains in lists and control references.
- **Square corners, hairlines, no shadows, no cards.** Space and rules separate things.
- **No decorative numbers.** Every figure comes from the scan, and the score shows its own arithmetic.
- **"Not checked" is not "passed".** A domain that does not answer gets no grade, because checks that cannot run take no
  points away.
- **Passing checks are not compliance.** The control register says so.
- **The limits go next to the grade.** The first screen says how many checks it covers and that an A is not proof of a
  secure site. A note at the end of the report is a note nobody reads.
- **Motion only reports work.** The base of a row brightens while that domain is being checked. It stops for people who
  prefer reduced motion.
- **Evidence is untrusted.** Templates always escape it and the terminal prints it as plain text.
- **Every page works without scripts.** The report has none. In the app they add the live preview and smoother progress.

- **Bad news first.** In a comparison, new and worse come before fixed, and "not verified" is never green.
- **A case never says "you are hacked".** It says what someone could do, what allows it, what stops it and what else has to
  be true.

## Languages

Everything a person reads goes through `_()`. The letters on the blocks are the first letter of each severity in the
language of the page, so column widths and letters come from the text and are never fixed. JSON, CSV column names, check
IDs and control references do not change.

## Files

| Path | Holds |
|---|---|
| `ui/view.py` | Everything derived from a report: rows, verdict, plan, register |
| `ui/explain.py` | Column names and the reason behind each check |
| `ui/assets/tokens.css` | Colour, type and spacing |
| `ui/assets/{base,wall,report,app}.css` | Elements, the wall, the report and the app |
| `ui/templates/components/` | One file per report section, shared by the file and the app |
| `ui/templates/app/` | App pages |
