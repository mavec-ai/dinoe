//! Image cache CLI verbs and cached-image run helpers.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use dinoe_control::{
    ImageProvenance, ImageSource, ImageStore, apply_image_extras_with_devices,
    build_image_with_modes_and_devices, collect_rootfs,
};
use dinoe_core::{FilesystemImage, Limits};
use dinoe_oci::{
    ImageReference, LayoutOptions, OciError, RegistryPolicy, UreqTransport, import_layout_empty,
    import_registry_empty,
};
use serde::Serialize;

use crate::error::CliError;

/// Default guest PATH used for bare command lookup in cached images and, when
/// no explicit `--env PATH=...` is supplied, the guest environment.
pub(crate) const DEFAULT_GUEST_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// A resolved guest command inside a cached image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuestCommand {
    /// Guest path used as `argv[0]`.
    pub(crate) path: String,
    /// Arguments after `argv[0]`.
    pub(crate) args: Vec<String>,
    /// Executable bytes read from the image.
    pub(crate) program: Vec<u8>,
}

/// Import a local rootfs, local OCI layout, or allowlisted registry image into the cache.
#[derive(Debug, Parser)]
pub(crate) struct PullArgs {
    /// Cache reference (canonicalized as an OCI image reference)
    #[arg(value_name = "REFERENCE")]
    pub(crate) reference: String,
    /// Import a local OCI image layout directory (linux/arm64)
    #[arg(long, value_name = "DIR", conflicts_with = "rootfs")]
    pub(crate) oci: Option<PathBuf>,
    /// Select an OCI layout reference name or descriptor digest (requires --oci)
    #[arg(long = "oci-ref", value_name = "REF", requires = "oci")]
    pub(crate) oci_ref: Option<String>,
    /// Build the cached image from a host directory tree
    #[arg(long, value_name = "DIR", conflicts_with = "oci")]
    pub(crate) rootfs: Option<PathBuf>,
    /// Allow outbound access to an exact registry/token/redirect HOST[:PORT] (repeatable)
    #[arg(
        long = "registry-allow",
        value_name = "HOST[:PORT]",
        conflicts_with_all = ["oci", "rootfs"]
    )]
    pub(crate) registry_allow: Vec<String>,
    /// Permit plain HTTP only for explicit loopback registry/token/redirect URLs
    #[arg(
        long = "registry-allow-insecure-loopback-http",
        conflicts_with_all = ["oci", "rootfs"]
    )]
    pub(crate) registry_allow_insecure_loopback_http: bool,
    /// Use plain HTTP for the initial loopback registry endpoint (requires permission)
    #[arg(
        long = "registry-loopback-http-endpoint",
        requires = "registry_allow_insecure_loopback_http",
        conflicts_with_all = ["oci", "rootfs"]
    )]
    pub(crate) registry_loopback_http_endpoint: bool,
    /// Require an @sha256:... digest in the registry reference
    #[arg(
        long = "registry-require-digest",
        conflicts_with_all = ["oci", "rootfs"]
    )]
    pub(crate) registry_require_digest: bool,
    /// Operator-supplied license metadata stored verbatim in the image manifest
    #[arg(long, value_name = "TEXT")]
    pub(crate) license: Option<String>,
    /// Emit the cached image summary as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

/// Manage cached images.
#[derive(Debug, Parser)]
pub(crate) struct ImageArgs {
    /// Image cache action
    #[command(subcommand)]
    pub(crate) command: ImageCommand,
}

/// Image cache subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum ImageCommand {
    /// List cached image references
    Ls(ImageLsArgs),
    /// Remove a cached image reference and unreferenced content
    Rm(ImageRmArgs),
}

/// List cached images.
#[derive(Debug, Parser)]
pub(crate) struct ImageLsArgs {
    /// Emit cached image metadata as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

/// Remove a cached image.
#[derive(Debug, Parser)]
pub(crate) struct ImageRmArgs {
    /// Cache reference to remove
    #[arg(value_name = "REFERENCE")]
    pub(crate) reference: String,
    /// Emit a JSON confirmation
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Serialize)]
struct JsonImageRemoved {
    reference: String,
    removed: bool,
}

pub(crate) fn pull(args: PullArgs, store_root: &Path) -> Result<u8, CliError> {
    let parsed = ImageReference::parse(&args.reference).map_err(|err| {
        let message = match err {
            OciError::Reference(message) => message,
            other => other.to_string(),
        };
        CliError::invalid_input(format!(
            "invalid image reference {:?}: {message}",
            args.reference
        ))
        .with_hint("image references use registry/repository[:tag][@sha256:...]")
    })?;
    let canonical = parsed.canonical();
    let pinned = parsed.digest().is_some();
    let local = args.oci.is_some() || args.rootfs.is_some();
    if local && pinned {
        return Err(CliError::invalid_input(format!(
            "invalid image reference {canonical:?}: digest-pinned cache references require an oci-registry source"
        ))
        .with_hint(
            "pull digest-pinned references from an allowlisted registry; use a tag for local --rootfs/--oci imports",
        ));
    }
    let limits = Limits::default();
    let (image, provenance) = if let Some(rootfs) = &args.rootfs {
        let tree = collect_rootfs(rootfs, &limits)?;
        let image = build_image_with_modes_and_devices(Some(&tree), &[], &[], &[], &[], &limits)?;
        (
            image,
            ImageProvenance {
                source: ImageSource::Rootfs,
                reference: None,
                license: args.license,
            },
        )
    } else if let Some(oci) = &args.oci {
        let options = LayoutOptions {
            reference: args.oci_ref.clone(),
        };
        let mut image = import_layout_empty(oci, &options, &limits)?;
        apply_image_extras_with_devices(&mut image, &[], &[], &[], &[], &limits)?;
        (
            image,
            ImageProvenance {
                source: ImageSource::OciLayout,
                reference: args.oci_ref,
                license: args.license,
            },
        )
    } else {
        let mut policy = RegistryPolicy::new()
            .allow_insecure_loopback_http(args.registry_allow_insecure_loopback_http)
            .loopback_http_endpoint(args.registry_loopback_http_endpoint)
            .require_digest(args.registry_require_digest);
        for host in &args.registry_allow {
            policy = policy.allow_host(host)?;
        }
        let mut transport = UreqTransport::new();
        let mut image = import_registry_empty(&canonical, &policy, &mut transport, &limits)?;
        apply_image_extras_with_devices(&mut image, &[], &[], &[], &[], &limits)?;
        (
            image,
            ImageProvenance {
                source: ImageSource::OciRegistry,
                reference: Some(canonical.clone()),
                license: args.license,
            },
        )
    };
    let info = ImageStore::new(store_root).put(&canonical, image, provenance)?;
    if args.json {
        crate::emit_json_line(&info)?;
    }
    Ok(0)
}

pub(crate) fn image_ls(args: ImageLsArgs, store_root: &Path) -> Result<u8, CliError> {
    let infos = ImageStore::new(store_root).ls()?;
    if args.json {
        crate::emit_json_line(&infos)?;
    } else {
        let mut out = io::stdout().lock();
        let write_err =
            |err: std::io::Error| CliError::new("io", format!("cannot write stdout: {err}"));
        for info in &infos {
            writeln!(out, "{}", info.reference).map_err(write_err)?;
        }
        out.flush().map_err(write_err)?;
    }
    Ok(0)
}

pub(crate) fn image_rm(args: ImageRmArgs, store_root: &Path) -> Result<u8, CliError> {
    let removed = ImageStore::new(store_root)
        .rm(&args.reference)
        .map_err(|err| {
            let cli = CliError::from_control(err);
            if cli.kind == "not_found" {
                cli.with_hint("list cached images with `dinoe image ls`")
            } else {
                cli
            }
        })?;
    if args.json {
        crate::emit_json_line(&JsonImageRemoved {
            reference: removed.reference,
            removed: true,
        })?;
    }
    Ok(0)
}

/// Resolve a guest command path inside a cached image without consulting any
/// host environment variables or host filesystem paths.
pub(crate) fn resolve_guest_command(
    image: &FilesystemImage,
    reference: &str,
    command: &[String],
    env: &[(String, String)],
) -> Result<GuestCommand, CliError> {
    let Some((name, args)) = command.split_first() else {
        let program = image.read_file("/bin/sh").ok_or_else(|| {
            CliError::not_found(format!("image {reference:?} has no /bin/sh"))
                .with_hint("pass a guest command after --")
        })?;
        return Ok(GuestCommand {
            path: "/bin/sh".to_string(),
            args: Vec::new(),
            program,
        });
    };
    if name.is_empty() || name.contains('\0') {
        return Err(CliError::invalid_input(format!(
            "invalid guest command {name:?} for image {reference:?}"
        )));
    }
    if name.contains('/') {
        let program = image.read_file(name).ok_or_else(|| {
            CliError::not_found(format!(
                "guest command {name:?} not found or not a regular file in image {reference:?}"
            ))
            .with_hint("use a guest path that exists in the cached image")
        })?;
        return Ok(GuestCommand {
            path: name.clone(),
            args: args.to_vec(),
            program,
        });
    }
    let path_value = env
        .iter()
        .rev()
        .find(|(key, _)| key == "PATH")
        .map_or(DEFAULT_GUEST_PATH, |(_, value)| value.as_str());
    for dir in path_value.split(':') {
        if dir.is_empty() || !dir.starts_with('/') {
            continue;
        }
        let base = dir.trim_end_matches('/');
        let candidate = if base.is_empty() {
            format!("/{name}")
        } else {
            format!("{base}/{name}")
        };
        if let Some(program) = image.read_file(&candidate) {
            return Ok(GuestCommand {
                path: candidate,
                args: args.to_vec(),
                program,
            });
        }
    }
    Err(CliError::not_found(format!(
        "guest command {name:?} not found in image {reference:?} using PATH={path_value:?}"
    ))
    .with_hint("pass an absolute guest path or set --env PATH=..."))
}
