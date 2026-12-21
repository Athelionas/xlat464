//! Reloading: the daemon starts again in place, with the configuration as
//! it is then and with the bindings it has.
//!
//! On SIGHUP the daemon stops in the orderly way and executes its program
//! file again, which after an upgrade is the new version. The dynamic
//! bindings travel in an anonymous memory file that the new program
//! inherits: clients keep their pool addresses, and with them their
//! connections. Bindings are personal data, so they never touch a file
//! system, and they disappear with the process if the new program does not
//! start.

use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, Ipv6Addr},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::PathBuf,
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};
use log::warn;

use crate::datapath::Kept;

/// Names the inherited file descriptor to the new program.
const VARIABLE: &str = "XLAT464_HANDOVER_FD";
const MAGIC: &[u8; 8] = b"XLAT464K";
/// Changes with the layout of the records.
const VERSION: u32 = 1;
const HEADER_LEN: usize = MAGIC.len() + 8;
const RECORD_LEN: usize = 16 + 4 + 8;
/// More bindings than every pool of the largest configuration could hold
/// are not read.
const MAX_RECORDS: usize = 1 << 22;

fn encode(kept: &[Kept]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_LEN + kept.len() * RECORD_LEN);
    bytes.extend(MAGIC);
    bytes.extend(VERSION.to_le_bytes());
    bytes.extend((kept.len() as u32).to_le_bytes());
    for binding in kept {
        bytes.extend(binding.client.octets());
        bytes.extend(binding.pool.octets());
        bytes.extend(binding.last_seen_ns.to_le_bytes());
    }
    bytes
}

/// Everything read is checked: the descriptor is named by the environment.
fn decode(bytes: &[u8]) -> Result<Vec<Kept>> {
    ensure!(bytes.len() >= HEADER_LEN && &bytes[..MAGIC.len()] == MAGIC, "not a handover of bindings");
    let word = |offset: usize| u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("four bytes"));
    ensure!(word(MAGIC.len()) == VERSION, "bindings of another version of the program");
    let count = word(MAGIC.len() + 4) as usize;
    let records = &bytes[HEADER_LEN..];
    ensure!(count <= MAX_RECORDS && records.len() == count * RECORD_LEN, "inconsistent length");
    Ok(records
        .as_chunks::<RECORD_LEN>()
        .0
        .iter()
        .map(|record| {
            let client: [u8; 16] = record[..16].try_into().expect("sixteen bytes");
            let pool: [u8; 4] = record[16..20].try_into().expect("four bytes");
            let last_seen: [u8; 8] = record[20..].try_into().expect("eight bytes");
            Kept {
                client: Ipv6Addr::from(client),
                pool: Ipv4Addr::from(pool),
                last_seen_ns: u64::from_le_bytes(last_seen),
            }
        })
        .collect())
}

/// The bindings a previous run of the program handed over, if it did.
/// Whatever is wrong with them is reported and costs only the bindings.
pub fn receive() -> Vec<Kept> {
    let Some(value) = env::var_os(VARIABLE) else { return Vec::new() };
    // SAFETY: single-threaded here; the variable is for this process only.
    unsafe { env::remove_var(VARIABLE) };
    match read(&value) {
        Ok(kept) => kept,
        Err(error) => {
            warn!("the bindings of the previous run are lost: {error:#}");
            Vec::new()
        }
    }
}

fn read(value: &OsString) -> Result<Vec<Kept>> {
    let descriptor: i32 = value.to_str().and_then(|text| text.parse().ok()).context("not a file descriptor")?;
    ensure!(descriptor > 2, "not an inherited file descriptor");
    // SAFETY: the previous run left this descriptor open for this purpose,
    // and nothing else in this process knows it; it is closed with the file.
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(descriptor) });
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.take((HEADER_LEN + MAX_RECORDS * RECORD_LEN) as u64 + 1).read_to_end(&mut bytes)?;
    decode(&bytes)
}

/// Replaces this process by the program file it was started from, handing
/// it `kept`. Returns only if that fails.
pub fn restart(kept: &[Kept]) -> Result<()> {
    // Not close-on-exec: the new program inherits it.
    // SAFETY: the name is a valid C string; the descriptor is owned below.
    let descriptor = unsafe { libc::memfd_create(c"xlat464-bindings".as_ptr(), 0) };
    ensure!(descriptor >= 0, "creating the memory file: {}", std::io::Error::last_os_error());
    // SAFETY: just created, and owned by nothing else.
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(descriptor) });
    file.write_all(&encode(kept)).context("writing the bindings")?;

    let mut arguments = env::args_os();
    let program = program_file(arguments.next())?;
    let error = Command::new(&program).args(arguments).env(VARIABLE, file.as_raw_fd().to_string()).exec();
    bail!("executing {}: {error}", program.display())
}

/// The program file to execute: the path the daemon was started by, as
/// systemd gives it, which after an upgrade names the new version. The
/// running image itself would be the replaced file.
fn program_file(started_as: Option<OsString>) -> Result<PathBuf> {
    match started_as.map(PathBuf::from) {
        Some(path) if path.is_absolute() => Ok(path),
        _ => env::current_exe().context("finding the program file"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(client: &str, pool: &str, last_seen_ns: u64) -> Kept {
        Kept { client: client.parse().unwrap(), pool: pool.parse().unwrap(), last_seen_ns }
    }

    #[test]
    fn bindings_survive_the_encoding() {
        let bindings = vec![kept("2001:db8:1::10", "10.64.0.1", 1), kept("2001:db8:1::11", "10.64.0.200", u64::MAX)];
        assert_eq!(decode(&encode(&bindings)).unwrap(), bindings);
        assert_eq!(decode(&encode(&[])).unwrap(), Vec::new());
    }

    #[test]
    fn rejects_what_is_not_a_handover() {
        let valid = encode(&[kept("2001:db8:1::10", "10.64.0.1", 1)]);
        assert!(decode(&[]).is_err());
        assert!(decode(&valid[..valid.len() - 1]).is_err(), "truncated");
        let mut longer = valid.clone();
        longer.push(0);
        assert!(decode(&longer).is_err(), "trailing bytes");
        let mut other_version = valid.clone();
        other_version[MAGIC.len()] ^= 1;
        assert!(decode(&other_version).is_err());
        let mut other_magic = valid.clone();
        other_magic[0] ^= 1;
        assert!(decode(&other_magic).is_err());
        // A count the records do not match.
        let mut count = valid;
        count[MAGIC.len() + 4] = 2;
        assert!(decode(&count).is_err());
    }

    #[test]
    fn executes_the_path_it_was_started_by() {
        assert_eq!(program_file(Some("/usr/bin/xlat464".into())).unwrap(), PathBuf::from("/usr/bin/xlat464"));
        // Found through PATH or relative: the running image.
        assert_eq!(program_file(Some("xlat464".into())).unwrap(), env::current_exe().unwrap());
        assert_eq!(program_file(None).unwrap(), env::current_exe().unwrap());
    }

    /// A memory file as `restart` leaves it to the new program, and the
    /// value of the variable that names it.
    fn memory_file(contents: &[u8]) -> OsString {
        // SAFETY: the name is a valid C string.
        let descriptor = unsafe { libc::memfd_create(c"xlat464-test".as_ptr(), 0) };
        assert!(descriptor > 2);
        // SAFETY: just created, and owned by nothing else.
        let mut file = File::from(unsafe { OwnedFd::from_raw_fd(descriptor) });
        file.write_all(contents).unwrap();
        // Ownership passes to `read`, which closes it.
        std::mem::forget(file);
        descriptor.to_string().into()
    }

    #[test]
    fn reads_the_bindings_from_the_inherited_file() {
        let bindings = vec![kept("2001:db8:1::10", "10.64.0.1", 1), kept("2001:db8:1::11", "10.64.0.200", 2)];
        assert_eq!(read(&memory_file(&encode(&bindings))).unwrap(), bindings);
        assert_eq!(read(&memory_file(&encode(&[]))).unwrap(), Vec::new());
    }

    /// The variable is set by whoever starts the program: nothing it says
    /// is trusted.
    #[test]
    fn reads_nothing_it_was_not_handed() {
        for value in ["", "handover", "-1", "0", "1", "2", "99999999999"] {
            assert!(read(&value.into()).is_err(), "{value:?}");
        }
        assert!(read(&memory_file(b"")).is_err());
        assert!(read(&memory_file(b"not a handover of bindings")).is_err());
        let mut truncated = encode(&[kept("2001:db8:1::10", "10.64.0.1", 1)]);
        truncated.pop();
        assert!(read(&memory_file(&truncated)).is_err());
    }

    #[test]
    fn a_record_has_the_length_the_version_stands_for() {
        let one = encode(&[kept("2001:db8:1::10", "10.64.0.1", 1)]);
        assert_eq!(one.len(), HEADER_LEN + RECORD_LEN);
        assert_eq!(&one[..MAGIC.len()], MAGIC);
        assert_eq!(one[MAGIC.len()..HEADER_LEN], [VERSION.to_le_bytes(), 1u32.to_le_bytes()].concat());
        // More records than any configuration has pool addresses.
        let mut excessive = encode(&[]);
        excessive[MAGIC.len() + 4..].copy_from_slice(&(MAX_RECORDS as u32 + 1).to_le_bytes());
        assert!(decode(&excessive).is_err());
    }
}
