use crate::{ApprovalRequest, FileKind};
use sha2::{Digest, Sha256};

pub fn compute_argv_digest(user_args: &[String]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(
        u32::try_from(user_args.len())
            .expect("wire argc overflow")
            .to_le_bytes(),
    );
    for arg in user_args {
        let len = u32::try_from(arg.encode_utf16().count() * 2).expect("wire argument overflow");
        hash.update(len.to_le_bytes());
        for unit in arg.encode_utf16() {
            hash.update(unit.to_le_bytes());
        }
    }
    hash.finalize().into()
}

pub fn validate_request_args(request: &ApprovalRequest) -> Result<(), &'static str> {
    if request.args.iter().any(|arg| arg.contains('\0'))
        || (request.action == 6 && !request.args.is_empty())
        || compute_argv_digest(&request.args).as_slice() != request.argv_digest
    {
        return Err("invalid approval arguments");
    }
    if let Some(evidence) = &request.evidence {
        let kind = FileKind::try_from(evidence.kind).map_err(|_| "unknown file kind")?;
        if matches!(request.action, 3 | 4) {
            let (image, args) = execution_arguments(kind, &evidence.final_path, &request.args)?;
            build_command_line(&image, &args)?;
        } else {
            build_command_line(&evidence.final_path, &request.args)?;
        }
    }
    Ok(())
}

/// The broker supplies the canonical path of its locked staging copy.
pub fn execution_arguments(
    kind: FileKind,
    staged_path: &str,
    user_args: &[String],
) -> Result<(String, Vec<String>), &'static str> {
    if !crate::valid_local_path(staged_path) || user_args.iter().any(|a| a.contains('\0')) {
        return Err("invalid path or arguments");
    }
    match kind {
        FileKind::Exe if staged_path.to_ascii_lowercase().ends_with(".exe") => {
            Ok((staged_path.into(), user_args.to_vec()))
        }
        FileKind::Msi
            if user_args.is_empty() && staged_path.to_ascii_lowercase().ends_with(".msi") =>
        {
            Ok((
                r"C:\Windows\System32\msiexec.exe".into(),
                vec!["/i".into(), staged_path.into()],
            ))
        }
        _ => Err("unsupported execution template or MSI user arguments"),
    }
}

/// Quote each argument independently according to Windows backslash/quote rules.
pub fn build_command_line(image: &str, args: &[String]) -> Result<String, &'static str> {
    if !crate::valid_local_path(image) {
        return Err("invalid image path");
    }
    let mut line = format!("\"{image}\"");
    for arg in args {
        if arg.contains('\0') {
            return Err("NUL in argument");
        }
        line.push_str(" \"");
        let mut slashes = 0;
        for c in arg.chars() {
            if c == '\\' {
                slashes += 1;
                continue;
            }
            let n = if c == '"' { slashes * 2 + 1 } else { slashes };
            line.extend(std::iter::repeat_n('\\', n));
            slashes = 0;
            line.push(c);
        }
        line.extend(std::iter::repeat_n('\\', slashes * 2));
        line.push('"');
    }
    if line.encode_utf16().count() >= 32767 {
        return Err("command line too long");
    }
    #[cfg(windows)]
    check_round_trip(&line, image, args)?;
    Ok(line)
}

#[cfg(windows)]
fn check_round_trip(line: &str, image: &str, args: &[String]) -> Result<(), &'static str> {
    use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};
    let wide: Vec<_> = line.encode_utf16().chain([0]).collect();
    let mut count = 0;
    // The input is terminated. The returned allocation holds count terminated strings.
    let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut count) };
    if argv.is_null() {
        return Err("CommandLineToArgvW failed");
    }
    let matches = count as usize == args.len() + 1
        && std::iter::once(image)
            .chain(args.iter().map(String::as_str))
            .enumerate()
            .all(|(i, s)| {
                let ptr = unsafe { *argv.add(i) };
                // Stop at the first mismatch, including an earlier terminator.
                s.encode_utf16()
                    .chain([0])
                    .enumerate()
                    .all(|(j, c)| unsafe { *ptr.add(j) == c })
            });
    unsafe { LocalFree(argv.cast()) };
    if matches {
        Ok(())
    } else {
        Err("argument round trip failed")
    }
}

/// Validate an M2 approval submission after authenticating its transport.
pub fn validate_approval_request(request: &ApprovalRequest) -> Result<(), &'static str> {
    validate_request_args(request)?;
    if !crate::valid_id(&request.request_id)
        || !crate::valid_sid(&request.user_sid)
        || request.session_correlation.is_empty()
        || request.client_nonce.is_empty()
        || request.reason.trim().is_empty()
        || request.reason.chars().count() > 500
        || request.reason.chars().any(char::is_control)
    {
        return Err("invalid request metadata");
    }
    match (request.action, &request.evidence, &request.acl_request) {
        (1 | 3 | 4, Some(e), None)
            if e.full_sha256.len() == 32
                && e.full_sha256 == request.file_sha256
                && crate::valid_local_path(&e.final_path)
                && e.volume_file_id
                    .as_ref()
                    .is_some_and(|id| id.file_id.len() == 16)
                && e.collection_error.is_none()
                && match request.action {
                    3 => crate::valid_elevation_template(&request.template_id),
                    4 => crate::valid_drop_template(&request.template_id),
                    _ => true,
                } =>
        {
            Ok(())
        }
        (6, None, Some(a)) if request.requested_duration_seconds > 0 => crate::validate_acl_rule(a),
        _ => Err("approval action and evidence disagree"),
    }
}
