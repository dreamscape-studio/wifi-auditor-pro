# UI/UX design system (v4.6.0)

Nero's permanent UX rule (2026-12-17): the app must always stay easy to
use. It was judged hard, crowded and poor UX, so the redesign is the top
priority and every future feature must obey progressive disclosure.

## Principles

- One clear primary action per screen (Home: the big "Scan now" button).
- A plain-language verdict first ("Things look good overall" / "A few
  things need your attention" / "There is a risk to fix now"), never a
  wall of numbers first.
- At most three top actions, most important first, each tappable and
  leading to the real tool that fixes it.
- Advanced detail behind expandable sections or Pro mode. No new feature
  ships as another crowded card on the first screen.
- Large touch targets (48dp floor, primary action 64dp), clear
  Arabic/English labels, empty/loading/error states, consistent
  navigation.

## Navigation

Bottom navigation: **Home / Devices / Analyze / Tools / More**.

- Home — scan, verdict, top 3 steps, quick links; the full network list
  (search, filters, sort, cards) is collapsed in Simple mode.
- Devices — connection info, authorized device discovery, device
  fingerprinting and the known-device registry in one place.
- Analyze — Simple mode shows posture, findings, wireless intelligence
  and channel visuals only; the full professional card stack is behind
  "Show all advanced analysis tools" or Pro mode.
- Tools — one clear list: coverage survey, password & QR, router
  hardening & reports, advanced network tools.
- More — Simple/Pro mode, language, theme, app settings, professional
  screens hub, scan history, privacy summary.

Legacy internal tab ids are preserved (`UiModel.TAB_*`), so professional
screen anchors, launcher shortcuts and saved state keep working;
Survey/Password/Harden highlight the Tools nav item.

## Simple vs Pro

- Simple (default): verdict + top 3 steps + one redacted-report share
  button on Home; export/snapshot controls and the network list are
  hidden until expanded.
- Pro: everything expanded by default, including JSON/CSV/snapshot/PDF
  export controls.
- The choice is persisted (`pro_mode`) and can be changed on Home or
  More at any time. First run shows a three-step onboarding with
  permission education and the Simple/Pro choice.

## Visual identity

Dark navy background, electric cyan/teal primary, restrained gold for
top-step emphasis and Pro mode; light theme keeps the same roles.
Arabic RTL and English LTR, TalkBack content descriptions on navigation,
mode toggle, verdict (polite live region) and step buttons, system font
scaling respected (sp units), tablet side padding at ≥600dp width.

## Honest status

- Implemented and unit-tested: verdict/top-action logic, navigation
  mapping, progressive-disclosure rules, touch-target floor
  (`UiModel.java`, 14 new core tests, 218 total).
- NOT RUN: real-phone visual check. Screenshots, TalkBack walkthrough
  and font-scaling extremes still need Nero's phone; the next UX stage
  should iterate from that feedback before parity stages resume.
