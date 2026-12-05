//! The `permissions:*` console commands, with the PHP twin's names, options and output.

use laravel::console::{Console, command};
use laravel::time::Span;

use crate::permissions;

/// Flush the cached permission catalog.
#[command("permissions:cache-reset")]
pub async fn cache_reset(console: &mut Console) -> laravel::Result<u8> {
    permissions().await?.forget_cache().await?;
    console.info("Permission cache flushed.");
    Ok(0)
}

/// Delete role/permission pivot rows whose holder model no longer exists.
#[command("permissions:prune-orphans")]
pub async fn prune_orphans(console: &mut Console) -> laravel::Result<u8> {
    let pruned = permissions().await?.prune_orphans().await?;
    console.info(format!("Pruned {} orphaned authorization row(s).", pruned.deleted));
    if !pruned.skipped.is_empty() {
        let morphs = pruned
            .skipped
            .iter()
            .map(|morph| format!("{} ({})", morph.morph, morph.rows))
            .collect::<Vec<_>>()
            .join(", ");
        console.warn(format!(
            "Kept {} row(s) of unregistered morph(s): {morphs}. Register their models with `with_morph` to prune them.",
            pruned.skipped_rows()
        ));
    }
    Ok(0)
}

/// Delete scoped/time-boxed assignment rows whose window has ended.
#[command("permissions:prune-expired")]
pub async fn prune_expired(
    /// Keep rows that ended less than this long ago, e.g. "30 days".
    #[arg(long)]
    after: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let mut cutoff = laravel::now();
    if let Some(raw) = after.as_deref().filter(|raw| !raw.trim().is_empty()) {
        let Some(earlier) = raw
            .trim()
            .parse::<Span>()
            .ok()
            .filter(|span| span.signum() > 0)
            .and_then(|span| cutoff.checked_sub(span).ok())
            .filter(|earlier| *earlier < cutoff)
        else {
            console.error(format!(
                "Cannot read --after=\"{raw}\" as a positive duration such as \"30 days\"."
            ));
            return Ok(2);
        };
        cutoff = earlier;
    }
    let deleted = permissions().await?.prune_expired(Some(cutoff.timestamp())).await?;
    console.info(format!("Pruned {deleted} expired assignment row(s)."));
    Ok(0)
}
