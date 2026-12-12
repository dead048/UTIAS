# UTIAS Architecture & Design

## Product architecture
- Frontend: React + TypeScript + Vite, using local deterministic fixtures for the first demonstrable slice.
- API seam: Express + tRPC. Feature procedures will be added behind protected procedures as persistence is introduced.
- Persistence: Drizzle ORM + managed MySQL, with users already provisioned by the template; IOC/source/alert tables are the next migration.
- External intelligence: server-only adapters behind a normalized provider interface. No provider is called from the browser.
- Security boundary: browser renders escaped values only; all future ingestion/enrichment is validated with Zod and constrained by allow-listed providers.

## Design alternatives considered
- **SOC control-room / dark telemetry** (0.62): dense but calm analyst interface with navy surfaces, electric cyan signal lines, and amber/red risk accents.
- **Paper-trail intelligence journal** (0.21): light canvas with evidence cards and editorial typography.
- **Tactical map room** (0.17): map-led layout with radial relationships and command-center chrome.

## Selected movement: SOC control-room / dark telemetry
### Core principles
1. Signal over decoration: every color and graph mark communicates state.
2. Calm urgency: dark surfaces reduce glare while risk colors stay sparse and meaningful.
3. Evidence-first: show source, confidence, timestamps, and action affordances together.
4. Progressive density: overview first, investigation detail one click away.

### Color philosophy
Deep blue-black surfaces create a dependable operations room. Cyan is the ownable UTIAS signal color for active systems and confirmed telemetry. Amber marks review-needed states; coral red is reserved for critical risk and must never become ambient decoration.

### Layout paradigm
A persistent narrow rail anchors navigation while the main workspace uses an asymmetric command header, KPI strip, and two-column evidence area. Tables are used only where comparison benefits from rows; narrative status and alerts use editorial cards.

### Signature elements
- A cyan signal glyph and vertical activity rail.
- Thin telemetry traces behind KPI cards.
- Severity bars that expose risk without relying on color alone.

### Interaction philosophy
Every action states its consequence: acknowledge changes workflow state; investigate opens context; refresh replays deterministic fixture loading. Hover is supplementary, never the only source of meaning.

### Animation
Use short 160–220ms ease-out transitions for hover/focus and a restrained pulse only for live status. Avoid looping motion in dense tables. Respect reduced-motion preferences.

### Typography system
Use the system sans stack for readable operator copy, with a compact monospace treatment for IOC values, timestamps, and source identifiers. Headings are sentence case with tight tracking; labels are small uppercase only for metadata.

### Brand essence
UTIAS is the analyst's single pane for turning scattered indicators into defensible response decisions. Personality: precise, vigilant, composed.

### Brand voice
- Headlines: direct and operational — “Threat surface, in one view.”
- Microcopy: evidence-led — “High confidence because 3 independent sources agree.”

### Wordmark & logo
A compact U-shaped signal mark made from three vertical bars, with the center bar extending upward like a threat pulse. The wordmark uses UTIAS in a restrained geometric sans.

### Signature brand color
Signal cyan `#56d7e4` against ink navy `#07111f`.
