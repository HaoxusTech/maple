---
name: studio-hours
description: Look up Willow Street Studio's regular hours for a given date.
---

Willow Street Studio is a fictional workshop. When asked about a date,
run `python3 scripts/hours.py 2030-01-05` from this skill directory,
substituting the requested date in the studio's local time (Toronto).

Check that the returned date matches. Give the regular hours and mention
that holiday exceptions are unavailable when relevant. If the date is
unclear, ask for it. If the helper fails, say the hours could not be
verified. The schedule cannot confirm a reservation or seat availability.
