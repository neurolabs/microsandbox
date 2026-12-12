//! Conversion from the Go SDK's lowercase rlimit wire shape into core types.

use super::FfiError;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Resource limit as sent by the Go SDK.
#[derive(serde::Deserialize)]
pub(crate) struct GoRlimit {
    /// Lowercase resource name, for example `nofile`.
    pub resource: String,
    /// Soft limit.
    pub soft: u64,
    /// Hard limit.
    pub hard: u64,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Convert a Go limit into the core type, keeping the lowercase spelling.
pub(crate) fn to_core(limit: GoRlimit) -> Result<microsandbox::sandbox::exec::Rlimit, FfiError> {
    let resource = microsandbox::sandbox::exec::RlimitResource::try_from(limit.resource.as_str())
        .map_err(FfiError::invalid_argument)?;
    Ok(microsandbox::sandbox::exec::Rlimit {
        resource,
        soft: limit.soft,
        hard: limit.hard,
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox::sandbox::exec::RlimitResource;

    use super::*;

    #[test]
    fn lowercase_resource_decodes_to_core_variant() {
        let limit: GoRlimit = serde_json::from_str(r#"{"resource":"nofile","soft":64,"hard":128}"#)
            .expect("decode GoRlimit");
        let core = to_core(limit).unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(core.resource, RlimitResource::Nofile);
        assert_eq!(core.soft, 64);
        assert_eq!(core.hard, 128);
    }
}
