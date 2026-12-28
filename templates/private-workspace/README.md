# Your private Maple workspace

Maple keeps personal information in this local Git repository. It lives on
the user's private Sandbox home volume.

| File or folder | Purpose |
| --- | --- |
| `README.md` | This guide. Ask Maple in chat which files it uses and what belongs in each one. |
| `USER.md` | Your short profile. Keep standing preferences such as your home city, time zone, language and units here. It starts empty. Maple reads up to 4 KiB before choosing how to answer. |
| `MEMORY.md` | Optional long-term context, such as the background to a standing project or an important decision. Maple reads up to 64 KiB before choosing how to answer. |
| `SKILL_DRAFTS.md` | Private ideas for reusable procedures. A draft has no effect until someone proposes and reviews a shared skill. |
| Record files | Keep actual data in the integration's existing files, such as appointments or Maple-Syrup holdings. Keep the same path when updating them. |

Maple commits meaningful personal changes here and checks the saved result. Keep credentials, runtime logs and temporary
outputs outside Git. Keep personal records out of the shared deployment
workspace and shared skill or governance proposals. Maple uses the configured shared skills repository for reusable skill changes.

The deployment operator owns `SOUL.md`, which defines how Maple communicates.
Maple reads the pinned persona and leaves it read-only. The product README explains what Maple is and is included in the
chat persona. These files live outside your private repository. See the
[repository and access map](https://github.com/HaoxusTech/maple#workspaces)
for details.
