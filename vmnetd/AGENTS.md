# Agent Instructions (vmnetd)

## Keep documentation in sync

When changing behavior, CLI flags, config fields, control-socket commands, or feature support:

- Update `README.md` for user-facing behavior.
- Update `PLAN.md` for project status/scope (mark items done, rolled back, or open).
- Update `config.schema.json` when config shape/defaults/enums change.

Do not document rolled-back or unsupported features as supported.

## Project notes

- `vmnetd` is macOS-specific (`vmnet.framework`) and requires root for real daemon startup.
- Prefer small, testable changes. Run `swift build` and `swift test` in `vmnetd/` after code changes.
- Keep control-socket protocol changes backward compatible when possible (additive JSON fields/commands).
