# Hide! · macOS design brief

Design discussion · 16 December 2026

**Confirmed** — macOS first, English interface and GitHub content, open-source intent, direct distribution, system-wide routing while protection is active. No existing UI or approved brand assets.

**Working assumption** — people want to check the route quickly from the menu bar, then open a detailed inspector when something looks wrong. The following directions are proposals.

## A · Route first

Open with a native sidebar and a prominent connection state. A single line connects This Mac, the selected server and the destination. Label it as the configured route when observations are incomplete. Keep the diagram still unless the route changes. For hybrid mode, separate TCP and UDP paths. A single shared line would misrepresent them.

Use a folded H, graphite surfaces, restrained mint accents, system typography and SF Symbols. Match macOS appearance. Keep the brand accent separate from status meaning. The GitHub README can reuse the same route illustration and a clearly marked preview.

## B · Menu bar first

Keep the everyday surface small. Show state, current profile, selected route and one action. Open a separate window for profiles, rules and diagnostics. Favor this direction if quick switching matters more than a persistent overview.

## Interaction and language

| Situation | Message | Action |
| --- | --- | --- |
| First launch | Add a profile to get started | Import profile |
| Extension approval pending | Allow the network extension in System Settings | Open System Settings |
| Connecting | Checking the route… | Cancel |
| Connected | Connected · Full tunnel | View checks |
| Verified lock after a failure | Traffic blocked · Server unavailable | Retry |
| Missing enforcement evidence | Protection unverified | Run checks |
| Direct traffic allowed after an explicit choice | Disconnected · Direct access allowed | Connect |

Keep disconnect and unlock separate. Explain any return to direct access before it happens. Reuse state text in the menu bar. Inspector should show the last check time, known system exceptions and untested protocols. Hide addresses by default in shared previews.

Use native keyboard navigation, VoiceOver labels, visible focus, text with status icons and reduced motion. Check long server names, larger text, light and dark appearances and an empty profile list. No usability tests have run.

**Open decisions** — primary surface, visual direction and behavior after a deliberate disconnect.

## Visual direction · Industrial

The maintainer requested a bolder, harder-edged look. The [industrial concept](industrial.png) keeps the route-first layout and replaces the [original mint treatment](overview.png) with an italic HIDE! wordmark, condensed status type, orange circuit traces and a black drafting grid. Orange marks the active selection and route. Use explicit labels for connection and failure states. Reserve heavy type for the wordmark and status so longer navigation labels remain readable. The palette and logo are proposals.

## Alternative · Monochrome map

Provide both light and dark appearances. The [comparison](monochrome.png) proposes a horizontal tab bar, inverted selection, condensed headings and a grayscale map. The street plan and path are illustrative. Do not present them as measured geography or a real packet trace. Keep the route readable without the map and use regular type for detailed diagnostic text.

## Current proposal · Minimal route

The [light and dark comparison](minimal.png) revisits the first sidebar layout. Use a single thin line between route icons. Keep Profile, Kill switch and DNS visible. Put detailed checks in Inspector and surface failures directly on Overview. A map could be an optional detail in Servers. The preview uses illustrative data.

## Selected direction · Identity and globe

The maintainer selected the globe overview for the primary screen. Keep the minimal sidebar in both appearances. Put **New identity** next to the active identity on Overview. Let users switch between the compact route and a globe with separate TCP and UDP views. Keep Automatic bridge selection reachable from Overview. See [connection flows and failure states](../docs/connections.md).

![Overview with a globe and New identity control](globe.png)

Illustrative cities and connections only.
