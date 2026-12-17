# Changelog

All notable changes to `permissions-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`) and the 0.2 roundly crates (toolkit, enums,
  translatable).
- **Breaking:** `HostKey` (the `ulid-keys` feature) and `ScopeKey` (the `ulid-scope-keys` feature)
  are `laravel::str::Ulid` instead of the toolkit's removed `LowerUlid`. Keys still bind, store and
  print lower case, and a key in text still counts only in its lower-case spelling.

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`); migrations take 0.3's `Transaction`.
- ULID keys (`ulid-keys`, `ulid-scope-keys`) are the toolkit's `LowerUlid`: `model_id`, `scope_id`
  and `roles.owner_id` are bound and stored lower case, as PHP's `HasUlids` stores them. A
  `ModelRef` key is read in that spelling only; an upper-case ULID is now `UnsupportedKey` (it was
  the only spelling accepted before).

### Added

- The Rust twin of `permissions-for-laravel` 2.1: the same seven tables, verdicts, fingerprints and
  messages, pinned by the PHP twin's contract fixtures.
- Roles and direct permissions on host models (`HasRoles`, `HasPermissions`), the `with_role` /
  `with_role_in` query conditions, and permissions on roles.
- The cached permission catalog, invalidated after every role or permission write commits.
- Opt-in scoped and time-boxed assignments (`PERMISSIONS_ASSIGNMENTS`), tenant-owned roles and a
  role-owner resolver, `forget_scope`, `prune_expired` and `prune_orphans`.
- Policy helpers: `gate::before` for a policy's synchronous `before` (behind the
  `LoadPermissions` middleware), and the live `gate::check` / `gate::check_in`.
- `EnsurePermission` route middleware, optionally scoped to a route parameter.
- `permissions:cache-reset`, `permissions:prune-orphans` and `permissions:prune-expired`.
- `PermissionsFake`, a recording test double.
- UUID and ULID keys, as PHP's `key_type` and `assignments.scope_key_type`: the `uuid-keys` /
  `ulid-keys` features key holders (`HostKey`), `uuid-scope-keys` / `ulid-scope-keys` key scopes and
  role owners (`ScopeKey`). A setting other than the build's type stops the boot.

### Changed

- `prune_orphans` returns `PrunedOrphans { deleted, skipped }`. Rows of a morph with no registered
  table are kept and reported (also by `permissions:prune-orphans`), never deleted.

### Fixed

- A grant written inside a transaction that rolls back no longer stays in the `gate::before`
  snapshot: a write clears it, and the commit re-takes it.
- A `RoleArg::Role` / `PermissionArg::Permission` is checked against the stored row: an unknown id fails (`RoleDoesNotExist` / `PermissionDoesNotExist`) and the owner check uses the stored `owner_key`, never the caller's.
- An `Assignment` serializes its `scope` as the scope's key only, never the stored morph type (a PHP class name on shared tables).
- `role(name)` with assignments off finds or creates the global role, never a leftover owned row of that name.
- A negative integer holder or scope key is refused (`UnsupportedKey`) on bigint builds.

- Authoritative `sync_roles` / `sync_permissions` lock the holder's row first (a role holder its `roles` row), so two concurrent syncs no longer both keep their set.