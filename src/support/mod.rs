//! Building blocks shared by the actions, the handles and the gate (the PHP `Support` classes).

pub(crate) mod catalog;
pub(crate) mod fingerprint;
pub(crate) mod grants;
pub(crate) mod keys;
pub(crate) mod morphs;
pub(crate) mod pivot;
pub(crate) mod resolvers;
pub(crate) mod rows;
pub(crate) mod scoped_roles;
pub(crate) mod time;

/// Refuses (rather than panics) outside an application: the framework's helpers panic there.
pub(crate) fn inside() -> crate::error::Result<()> {
    if laravel::context::Context::current().is_some() {
        Ok(())
    } else {
        Err(crate::error::PermissionsError::Framework(laravel::Error::msg(
            "The permissions API can only be used inside the application.",
        )))
    }
}
