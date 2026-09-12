# Design system — API Pentest Agent Dashboard

## Palette (dark, technical console)
- bg: #0B0E13, surface: #12161F, border: #232838
- text: #E6E9EF primary / #8890A0 muted
- amber #E8A33D = running/active
- blue #5B8DEF = human-in-the-loop checkpoint
- teal #4FB286 = done/verified
- red #E15554 = reserved for findings/errors

## Layout logic
- Left rail: vertical pipeline stepper (order matters — it's a real sequence)
- Main: stage banner + tabbed telemetry console (Discovery / LLM calls / Tool calls / Agent graph)
- HITL stages get a blocking blue callout panel, not just a status dot

## Typography
- JetBrains Mono for data/logs/labels, Inter for prose
- Sentence case everywhere, no title case

## Rules
- Status color is the ONLY thing that changes across states — geometry stays fixed
- No gradients/shadows — flat surfaces only
- New stages/tabs should follow the existing STAGES/AGENT_TREE array pattern, not be hardcoded inline