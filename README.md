<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/permissions-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=permissions-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/permissions-for-rust-laravel/main/art/hero.png" alt="Permissions for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/permissions-for-rust-laravel"><img src="https://img.shields.io/crates/v/permissions-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/permissions-for-rust-laravel"><img src="https://img.shields.io/docsrs/permissions-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/permissions-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/permissions-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/permissions-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/permissions-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=permissions-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Permissions for Rust Laravel

Roles and permissions for Laravel Rust: roles, direct permissions, a cached catalog and policy
helpers, plus opt-in scoped and time-boxed assignments and tenant-owned roles. It works on top of
`#[policy]`, and it shares its tables and verdicts with the PHP `permissions-for-laravel`.

## Installation

Requires Rust 1.99 and Laravel Rust 0.3.

```bash
cargo add permissions-for-rust-laravel
cargo add translatable-for-rust-laravel   # its provider: descriptions are translatable
cargo add enums-for-rust-laravel   # only for the Helpers derive on your own permission enums
```

`ModelRef`, `RefKey`, `async_trait` and the `Helpers` trait are re-exported at the crate root, so
the toolkit needs no line of its own.

The crate's `sqlite`, `postgres` and `mysql` features are for its standalone builds, tests and
docs.rs only: your app's own `laravel-rust` driver feature (`database-postgres`, `database-mysql` or
`database-sqlite`) completes the build. Users keyed by UUID or ULID (`PERMISSIONS_KEY_TYPE`), or
scopes and role owners keyed by them (`PERMISSIONS_SCOPE_KEY_TYPE`), enable a feature in `Cargo.toml`:

```toml
permissions-for-rust-laravel = { version = "0.1", features = ["uuid-keys"] } # or "ulid-keys"; "uuid-scope-keys" / "ulid-scope-keys" for scopes
```

## Usage

Register the providers and give your user model the trait:

```rust
use permissions_for_rust_laravel::{HasRoles, ModelRef, PermissionsServiceProvider, permissions};

Application::configure().with_providers(|providers| {
    providers.add(PermissionsServiceProvider::new().with_morph::<User>());
    providers.add(translatable_for_rust_laravel::TranslatableServiceProvider);
});

impl HasRoles for User {}

let api = permissions().await?;
api.permission("posts.edit").await?;
api.role("editor").await?.give_permission_to(["posts.edit"]).await?;

user.assign_role(["editor"]).await?;
user.has_role(["editor"]).await?;               // true
user.has_permission_to("posts.edit").await?;    // true, through the role

// With PERMISSIONS_ASSIGNMENTS=true: a role inside one project, for one week.
user.grants().in_model(&project).until(next_week).assign_role(["editor"]).await?;
user.has_permission_in(ModelRef::of(&project), "posts.edit").await?;   // true

// In a policy (behind the `LoadPermissions::<User>` middleware):
fn before(user: &User, ability: &str) -> Option<bool> {
    permissions_for_rust_laravel::gate::before(user, &format!("posts.{ability}"))
}
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/permissions-for-rust-laravel](https://roundly-consulting.com/open-source/docs/permissions-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=permissions-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=permissions-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=permissions-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
