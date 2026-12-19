use std::{
    collections::VecDeque,
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(not(windows))]
use std::{fs, io::Write};

const MAX_BYTES: u64 = 10 * 1024 * 1024;
const MAX_FILES: usize = 5;
const LOG_NAME: &str = "SUPRA-PDA-Manager.log";
const REDACTED: &str = "[REDACTED sensitive setup data]";
static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn sanitize_record(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    let markers = [
        "--otp",
        "otp=",
        "otp:",
        "otp ",
        "--pairing",
        "pairing_code",
        "pairing-code",
        "pairing code",
        "pair_code",
        "pair-code",
        "pair code",
        "--pin",
        "pin=",
        "pin:",
        "pin ",
        "--token",
        "token=",
        "token:",
        "token ",
        "access_token",
        "refresh_token",
        "bearer ",
        "authorization:",
        "--password",
        "password=",
        "password:",
        "password ",
        "passphrase",
        "pwd=",
        "--secret",
        "secret=",
        "secret:",
        "secret ",
        "--credential",
        "credential=",
        "credential:",
        "qr_payload",
        "qr payload",
        "qr=",
        "qr:",
        ";p:",
    ];
    if markers.iter().any(|marker| lower.contains(marker))
        || ((lower.contains("wifi:t:adb") || lower.contains("wifi:t:wpa"))
            && (lower.contains("p:") || lower.contains("p=")))
    {
        return REDACTED.into();
    }
    value
        .chars()
        .take(4096)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}
fn should_rotate(current: u64, incoming: usize) -> bool {
    current.saturating_add(incoming as u64) > MAX_BYTES
}
#[cfg(test)]
fn generation_path(path: &Path, generation: usize) -> PathBuf {
    if generation == 0 {
        return path.to_owned();
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{generation}"));
    path.with_file_name(name)
}
fn completion_outcome(exit: Option<bool>, cancelled: bool, timed_out: bool) -> &'static str {
    if cancelled {
        "CANCELLED"
    } else if timed_out {
        "TIMEOUT"
    } else {
        match exit {
            Some(true) => "PASS",
            Some(false) => "FAIL",
            None => "ERROR",
        }
    }
}
fn sanitize_arguments(args: &[OsString]) -> String {
    let mut output = Vec::with_capacity(args.len());
    let mut redact_next = VecDeque::<&str>::new();
    for arg in args {
        let value = arg.to_string_lossy();
        if let Some(replacement) = redact_next.pop_front() {
            output.push(replacement.to_owned());
            continue;
        }
        let lower = value.to_ascii_lowercase();
        let replacement = match lower.as_str() {
            "-s" => {
                redact_next.push_back("[DEVICE]");
                None
            }
            "connect" => {
                redact_next.push_back("[ENDPOINT]");
                None
            }
            "pair" => {
                redact_next.push_back("[ENDPOINT]");
                redact_next.push_back(REDACTED);
                None
            }
            "--password" | "--otp" | "--pairing" | "--pairing-code" | "--pairing_code"
            | "--pin" | "--token" | "--secret" | "--credential" | "--code" => {
                redact_next.push_back(REDACTED);
                None
            }
            _ if Path::new(value.as_ref()).is_absolute() => Some("[LOCAL_PATH]"),
            _ => None,
        };
        if let Some(replacement) = replacement {
            output.push(replacement.into())
        } else {
            output.push(sanitize_record(&value));
        }
    }
    output.join(" ")
}

pub(crate) struct CommandLog<'a> {
    exe: &'a Path,
    args: &'a [OsString],
    outcome: &'static str,
}
impl<'a> CommandLog<'a> {
    pub(crate) fn new(exe: &'a Path, args: &'a [OsString]) -> Self {
        Self {
            exe,
            args,
            outcome: completion_outcome(None, false, false),
        }
    }
    pub(crate) fn finish(&mut self, success: bool) {
        self.outcome = completion_outcome(Some(success), false, false);
    }
    pub(crate) fn cancelled(&mut self) {
        self.outcome = completion_outcome(None, true, false);
    }
    pub(crate) fn timed_out(&mut self) {
        self.outcome = completion_outcome(None, false, true);
    }
}
fn command_record(timestamp: u128, exe: &Path, args: &[OsString], outcome: &str) -> String {
    let command = exe.file_name().unwrap_or_default().to_string_lossy();
    format!(
        "{timestamp}\t{command}\t{outcome}\t{}\n",
        sanitize_arguments(args)
    )
}
impl Drop for CommandLog<'_> {
    fn drop(&mut self) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let record = command_record(timestamp, self.exe, self.args, self.outcome);
        let _ = append_record(record.as_bytes());
    }
}

fn append_record(record: &[u8]) -> io::Result<()> {
    append_record_to_dirs(record, &log_dirs())
}
fn append_record_to_dirs(record: &[u8], dirs: &[PathBuf]) -> io::Result<()> {
    let mut last_error = None;
    for (index, dir) in dirs.iter().enumerate() {
        let path = dir.join(LOG_NAME);
        match append_to_with_priority(&path, record, index == 0) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no writable diagnostic log directory",
        )
    }))
}
fn log_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_owned))
    {
        dirs.push(dir)
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(local).join("SUPRA").join("Setup-Logs"))
    }
    dirs
}
#[cfg(test)]
fn append_to(path: &Path, record: &[u8]) -> io::Result<()> {
    append_to_with_priority(path, record, true)
}
fn append_to_with_priority(path: &Path, record: &[u8], primary_directory: bool) -> io::Result<()> {
    let _thread_lock = LOG_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    #[cfg(windows)]
    {
        let directory = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "diagnostic path has no parent")
        })?;
        let process_lock = secure_windows::InterProcessLock::acquire(directory, primary_directory)?;
        secure_windows::append(path, record, process_lock.was_abandoned())
    }
    #[cfg(not(windows))]
    {
        append_to_non_windows(path, record)
    }
}
/// Writes a QR report to a unique file in a verified storage directory.
///
/// Callers must pass already-redacted bytes; this function does not sanitize report contents.
pub fn write_qr_export(report: &[u8]) -> io::Result<PathBuf> {
    let mut last_error = None;
    for (index, dir) in log_dirs().iter().enumerate() {
        match write_qr_export_in_with_priority(dir, report, index == 0) {
            Ok(path) => return Ok(path),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no writable QR export directory")
    }))
}
#[cfg(test)]
fn write_qr_export_in(dir: &Path, report: &[u8]) -> io::Result<PathBuf> {
    write_qr_export_in_with_priority(dir, report, true)
}
fn write_qr_export_in_with_priority(
    dir: &Path,
    report: &[u8],
    primary_directory: bool,
) -> io::Result<PathBuf> {
    let _thread_lock = LOG_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    #[cfg(windows)]
    {
        let process_lock = secure_windows::InterProcessLock::acquire(dir, primary_directory)?;
        secure_windows::write_qr_export(dir, report, process_lock.was_abandoned())
    }
    #[cfg(not(windows))]
    {
        append_export_non_windows(dir, report)
    }
}
fn qr_export_filename() -> OsString {
    #[cfg(windows)]
    {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        format!("SUPRA-PDA-QR-{timestamp}-{}.log", uuid::Uuid::new_v4()).into()
    }
    #[cfg(not(windows))]
    {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!(
            "SUPRA-PDA-QR-{timestamp}-{}-{sequence}.log",
            std::process::id()
        )
        .into()
    }
}
#[cfg(not(windows))]
fn append_to_non_windows(path: &Path, record: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
        if fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "diagnostic log directory is a symbolic link",
            ));
        }
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "diagnostic log target is a symbolic link",
        ));
    }
    let current = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if should_rotate(current, record.len()) {
        let expired = generation_path(path, MAX_FILES - 1);
        let _ = fs::remove_file(expired);
        for generation in (1..MAX_FILES - 1).rev() {
            let from = generation_path(path, generation);
            if from.exists() {
                let to = generation_path(path, generation + 1);
                let _ = fs::remove_file(&to);
                fs::rename(from, to)?;
            }
        }
        if path.exists() {
            let first = generation_path(path, 1);
            let _ = fs::remove_file(&first);
            fs::rename(path, first)?;
        }
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(record)?;
    file.flush()
}
#[cfg(not(windows))]
fn append_export_non_windows(dir: &Path, report: &[u8]) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    for _ in 0..8 {
        let path = dir.join(qr_export_filename());
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(report)?;
                file.flush()?;
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique QR export name",
    ))
}
#[cfg(windows)]
mod secure_windows {
    use super::{qr_export_filename, should_rotate, MAX_FILES};
    use std::path::PathBuf;
    use std::{
        ffi::{c_void, OsStr},
        fs::File,
        io::{self, Write},
        mem::{offset_of, size_of},
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, RawHandle},
        },
        path::{Component, Path, Prefix, PrefixComponent},
        ptr,
    };
    type Handle = *mut c_void;
    type NtStatus = i32;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_TRAVERSE: u32 = 0x20;
    const FILE_APPEND_DATA: u32 = 0x4;
    const DELETE: u32 = 0x0001_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const FILE_SHARE_NO_DELETE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const OBJ_DONT_REPARSE: u32 = 0x1000;
    const FILE_DIRECTORY_FILE: u32 = 1;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_OPEN: u32 = 1;
    const FILE_CREATE: u32 = 2;
    const FILE_OPEN_IF: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034u32 as i32;
    const STATUS_OBJECT_PATH_NOT_FOUND: NtStatus = 0xC000_003Au32 as i32;
    const STATUS_OBJECT_NAME_COLLISION: NtStatus = 0xC000_0035u32 as i32;
    const FILE_RENAME_INFORMATION_CLASS: i32 = 10;
    const FILE_DISPOSITION_INFO_CLASS: i32 = 4;
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }
    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: Handle,
        object_name: *mut UnicodeString,
        attributes: u32,
        security_descriptor: *mut c_void,
        security_quality_of_service: *mut c_void,
    }
    #[repr(C)]
    struct IoStatusBlock {
        status: usize,
        information: usize,
    }
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        size_high: u32,
        size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }
    #[repr(C)]
    union RenameFlags {
        replace_if_exists: u8,
        flags: u32,
    }
    #[repr(C)]
    struct FileRenameInfo {
        flags: RenameFlags,
        root_directory: Handle,
        file_name_length: u32,
        file_name: [u16; 1],
    }
    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: u8,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            creation: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn GetFileInformationByHandle(
            file: Handle,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn SetFileInformationByHandle(
            file: Handle,
            class: i32,
            information: *const c_void,
            size: u32,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn CreateMutexW(attributes: *mut c_void, initial_owner: i32, name: *const u16) -> Handle;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn ReleaseMutex(handle: Handle) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtCreateFile(
            file: *mut Handle,
            access: u32,
            attributes: *mut ObjectAttributes,
            io_status: *mut IoStatusBlock,
            allocation_size: *mut i64,
            file_attributes: u32,
            share: u32,
            disposition: u32,
            options: u32,
            ea_buffer: *mut c_void,
            ea_length: u32,
        ) -> NtStatus;
        fn NtSetInformationFile(
            file: Handle,
            io_status: *mut IoStatusBlock,
            information: *mut c_void,
            length: u32,
            class: i32,
        ) -> NtStatus;
    }
    pub(super) struct InterProcessLock {
        handle: Handle,
        abandoned: bool,
    }
    pub(super) const LOCK_TIMEOUT_MS: u32 = 5000;
    impl InterProcessLock {
        pub(super) fn acquire(directory: &Path, primary: bool) -> io::Result<Self> {
            Self::acquire_with_timeout(directory, primary, LOCK_TIMEOUT_MS)
        }
        pub(super) fn acquire_with_timeout(
            directory: &Path,
            primary: bool,
            timeout_ms: u32,
        ) -> io::Result<Self> {
            // Global mutexes need no SeCreateGlobalPrivilege. The default token DACL lets the same SID coordinate across sessions; if another SID blocks the primary name, append_record_to_dirs retries LOCALAPPDATA with a path-hashed Global name.
            let lock_name = if primary {
                format!(
                    "Global{}SUPRA-PDA-Manager-ADB-Log-v1",
                    std::path::MAIN_SEPARATOR
                )
            } else {
                fallback_lock_name(directory)
            };
            let mut name: Vec<u16> = lock_name.encode_utf16().collect();
            name.push(0);
            let handle = unsafe { CreateMutexW(ptr::null_mut(), 0, name.as_ptr()) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let result = unsafe { WaitForSingleObject(handle, timeout_ms) };
            match result {
                0 => Ok(Self {
                    handle,
                    abandoned: false,
                }),
                0x80 => Ok(Self {
                    handle,
                    abandoned: true,
                }),
                258 => {
                    unsafe {
                        CloseHandle(handle);
                    }
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "diagnostic log inter-process lock timed out",
                    ))
                }
                u32::MAX => {
                    let error = io::Error::last_os_error();
                    unsafe {
                        CloseHandle(handle);
                    }
                    Err(error)
                }
                _ => {
                    unsafe {
                        CloseHandle(handle);
                    }
                    Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("unexpected diagnostic lock wait result {result}"),
                    ))
                }
            }
        }
        pub(super) fn was_abandoned(&self) -> bool {
            self.abandoned
        }
    }
    impl Drop for InterProcessLock {
        fn drop(&mut self) {
            unsafe {
                ReleaseMutex(self.handle);
                CloseHandle(self.handle);
            }
        }
    }
    fn fallback_lock_name(directory: &Path) -> String {
        let normalized = directory.to_string_lossy().to_lowercase();
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for unit in normalized.encode_utf16() {
            for byte in unit.to_le_bytes() {
                hash = (hash ^ byte as u64).wrapping_mul(0x100_0000_01b3)
            }
        }
        format!(
            "Global{}SUPRA-PDA-Manager-ADB-Log-v1-Fallback-{hash:016x}",
            std::path::MAIN_SEPARATOR
        )
    }
    #[derive(Debug)]
    struct NtStatusError(NtStatus);
    impl std::fmt::Display for NtStatusError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                formatter,
                "Windows handle-relative operation failed (NTSTATUS 0x{:08X})",
                self.0 as u32
            )
        }
    }
    impl std::error::Error for NtStatusError {}
    fn nt_status(error: &io::Error) -> Option<NtStatus> {
        error
            .get_ref()?
            .downcast_ref::<NtStatusError>()
            .map(|status| status.0)
    }
    fn nt_error(status: NtStatus) -> io::Error {
        let kind = match status {
            STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND => io::ErrorKind::NotFound,
            STATUS_OBJECT_NAME_COLLISION => io::ErrorKind::AlreadyExists,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, NtStatusError(status))
    }
    fn last_error() -> io::Error {
        io::Error::last_os_error()
    }
    fn file_info(file: &File) -> io::Result<ByHandleFileInformation> {
        let mut info = unsafe { std::mem::zeroed::<ByHandleFileInformation>() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle() as Handle, &mut info) } == 0 {
            return Err(last_error());
        }
        Ok(info)
    }
    fn reject_reparse(file: &File) -> io::Result<ByHandleFileInformation> {
        let info = file_info(file)?;
        if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing a Windows reparse point in diagnostic storage",
            ));
        }
        Ok(info)
    }
    fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
        let value: Vec<u16> = value.encode_wide().collect();
        if value
            .len()
            .checked_mul(2)
            .filter(|size| *size <= u16::MAX as usize)
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows path component is too long",
            ));
        }
        Ok(value)
    }
    fn root_handle(prefix: &PrefixComponent<'_>) -> io::Result<File> {
        if !matches!(
            prefix.kind(),
            Prefix::Disk(_)
                | Prefix::VerbatimDisk(_)
                | Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported Windows storage namespace",
            ));
        }
        let mut root = prefix.as_os_str().to_os_string();
        root.push(std::path::MAIN_SEPARATOR.to_string());
        let mut name: Vec<u16> = root.encode_wide().collect();
        name.push(0);
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
                FILE_SHARE_NO_DELETE,
                ptr::null_mut(),
                3,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        let file = unsafe { File::from_raw_handle(handle as RawHandle) };
        let info = reject_reparse(&file)?;
        if info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "Windows storage root is not a directory",
            ));
        }
        Ok(file)
    }
    fn open_relative(
        parent: &File,
        name: &OsStr,
        access: u32,
        disposition: u32,
        options: u32,
        attributes: u32,
    ) -> io::Result<File> {
        let mut name = wide(name)?;
        if name.is_empty()
            || name
                .iter()
                .any(|unit| *unit == 0 || *unit == 92u16 || *unit == 47u16)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "handle-relative name must be one path component",
            ));
        }
        let mut unicode = UnicodeString {
            length: (name.len() * 2) as u16,
            maximum_length: (name.len() * 2) as u16,
            buffer: name.as_mut_ptr(),
        };
        let mut object = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root_directory: parent.as_raw_handle() as Handle,
            object_name: &mut unicode,
            attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            security_descriptor: ptr::null_mut(),
            security_quality_of_service: ptr::null_mut(),
        };
        let mut io_status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut handle = ptr::null_mut();
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                access,
                &mut object,
                &mut io_status,
                ptr::null_mut(),
                attributes,
                FILE_SHARE_NO_DELETE,
                disposition,
                options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                ptr::null_mut(),
                0,
            )
        };
        if status < 0 {
            return Err(nt_error(status));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "NtCreateFile returned an invalid handle",
            ));
        }
        let file = unsafe { File::from_raw_handle(handle as RawHandle) };
        reject_reparse(&file)?;
        Ok(file)
    }
    fn open_directory(path: &Path) -> io::Result<File> {
        let mut components = path.components();
        let prefix = match components.next() {
            Some(Component::Prefix(prefix)) => prefix,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "diagnostic directory must be absolute",
                ))
            }
        };
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "diagnostic directory has no root",
            ));
        }
        let mut directory = root_handle(&prefix)?;
        for component in components {
            match component {
                Component::Normal(name) => {
                    let child = open_relative(
                        &directory,
                        name,
                        FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
                        FILE_OPEN_IF,
                        FILE_DIRECTORY_FILE,
                        FILE_ATTRIBUTE_DIRECTORY,
                    )?;
                    let info = reject_reparse(&child)?;
                    if info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::NotADirectory,
                            "diagnostic path component is not a directory",
                        ));
                    }
                    directory = child
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "parent traversal is not allowed in diagnostic storage",
                    ))
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unexpected Windows path component",
                    ))
                }
            }
        }
        Ok(directory)
    }
    fn file_name(path: &Path) -> io::Result<&OsStr> {
        path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "diagnostic path has no filename",
            )
        })
    }
    fn open_existing(parent: &File, name: &OsStr, access: u32) -> io::Result<Option<File>> {
        match open_relative(
            parent,
            name,
            access,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            FILE_ATTRIBUTE_NORMAL,
        ) {
            Ok(file) => Ok(Some(file)),
            Err(error)
                if matches!(
                    nt_status(&error),
                    Some(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND)
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
    fn open_destination(parent: &File, name: &OsStr) -> io::Result<()> {
        if let Some(file) = open_existing(parent, name, FILE_READ_ATTRIBUTES | SYNCHRONIZE)? {
            let info = reject_reparse(&file)?;
            if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "generation target is a directory",
                ));
            }
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "generation target already exists",
            ));
        }
        Ok(())
    }
    fn set_rename(source: &File, parent: &File, name: &OsStr) -> io::Result<()> {
        let name = wide(name)?;
        let name_offset = offset_of!(FileRenameInfo, file_name);
        // NtSetInformationFile expects the full structure and UTF-16 name bytes.
        let total = size_of::<FileRenameInfo>().checked_add(name.len() * 2).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "rename buffer length overflow")
        })?;
        if total > u32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rename buffer is too large",
            ));
        }
        let mut storage = vec![0usize; (total + size_of::<usize>() - 1) / size_of::<usize>()];
        let base = storage.as_mut_ptr().cast::<u8>();
        unsafe {
            ptr::write(
                base.cast::<RenameFlags>(),
                RenameFlags { replace_if_exists: 0 },
            );
            ptr::write(
                base.add(offset_of!(FileRenameInfo, root_directory))
                    .cast::<Handle>(),
                parent.as_raw_handle() as Handle,
            );
            ptr::write(
                base.add(offset_of!(FileRenameInfo, file_name_length))
                    .cast::<u32>(),
                (name.len() * 2) as u32,
            );
            ptr::copy_nonoverlapping(
                name.as_ptr(),
                base.add(name_offset).cast::<u16>(),
                name.len(),
            );
        }
        let mut io_status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let status = unsafe {
            NtSetInformationFile(
                source.as_raw_handle() as Handle,
                &mut io_status,
                base.cast(),
                total as u32,
                FILE_RENAME_INFORMATION_CLASS,
            )
        };
        if status < 0 {
            return Err(nt_error(status));
        }
        Ok(())
    }
    fn mark_delete(file: &File) -> io::Result<()> {
        let info = FileDispositionInfo { delete_file: 1 };
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle() as Handle,
                FILE_DISPOSITION_INFO_CLASS,
                (&info as *const FileDispositionInfo).cast(),
                size_of::<FileDispositionInfo>() as u32,
            )
        } == 0
        {
            return Err(last_error());
        }
        Ok(())
    }
    fn rename_if_present(parent: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let Some(source) =
            open_existing(parent, from, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
                .map_err(|error| io::Error::new(error.kind(), format!("open rotation source: {error}")))?
        else {
            return Ok(());
        };
        let info = reject_reparse(&source)?;
        if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "generation source is a directory",
            ));
        }
        open_destination(parent, to)
            .map_err(|error| io::Error::new(error.kind(), format!("validate rotation destination: {error}")))?;
        set_rename(&source, parent, to)
            .map_err(|error| io::Error::new(error.kind(), format!("rename rotation source: {error}")))
    }
    fn delete_if_present(parent: &File, name: &OsStr) -> io::Result<()> {
        let Some(file) = open_existing(parent, name, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)?
        else {
            return Ok(());
        };
        let info = reject_reparse(&file)?;
        if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "generation file is a directory",
            ));
        }
        mark_delete(&file)
    }
    fn leaf(base: &OsStr, generation: usize) -> std::ffi::OsString {
        if generation == 0 {
            return base.to_os_string();
        }
        let mut name = base.to_os_string();
        name.push(format!(".{generation}"));
        name
    }
    fn rotate(parent: &File, name: &OsStr) -> io::Result<()> {
        delete_if_present(parent, &leaf(name, MAX_FILES - 1))?;
        for generation in (1..MAX_FILES - 1).rev() {
            rename_if_present(parent, &leaf(name, generation), &leaf(name, generation + 1))?
        }
        rename_if_present(parent, name, &leaf(name, 1))
    }
    fn validate_generation_chain(parent: &File, name: &OsStr) -> io::Result<()> {
        for generation in 0..MAX_FILES {
            if let Some(file) = open_existing(
                parent,
                &leaf(name, generation),
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            )? {
                let info = reject_reparse(&file)?;
                if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "diagnostic generation is a directory",
                    ));
                }
            }
        }
        Ok(())
    }
    pub(super) fn append(path: &Path, record: &[u8], abandoned: bool) -> io::Result<()> {
        let parent_path = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "diagnostic path has no parent")
        })?;
        let parent = open_directory(parent_path)?;
        let name = file_name(path)?;
        if abandoned {
            validate_generation_chain(&parent, name)?
        }
        let current = {
            let file = open_relative(
                &parent,
                name,
                FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_OPEN_IF,
                FILE_NON_DIRECTORY_FILE,
                FILE_ATTRIBUTE_NORMAL,
            )?;
            let info = reject_reparse(&file)?;
            ((info.size_high as u64) << 32) | info.size_low as u64
        };
        if should_rotate(current, record.len()) {
            rotate(&parent, name)?
        }
        let mut file = open_relative(
            &parent,
            name,
            FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        reject_reparse(&file)?;
        file.write_all(record)?;
        file.flush()
    }
    pub(super) fn write_qr_export(
        dir: &Path,
        report: &[u8],
        _abandoned: bool,
    ) -> io::Result<PathBuf> {
        write_qr_export_using(dir, report, qr_export_filename)
    }
    fn write_qr_export_using<F>(dir: &Path, report: &[u8], mut next_name: F) -> io::Result<PathBuf>
    where
        F: FnMut() -> std::ffi::OsString,
    {
        let directory = open_directory(dir)?;
        for _ in 0..8 {
            let name = next_name();
            match open_relative(
                &directory,
                &name,
                FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_CREATE,
                FILE_NON_DIRECTORY_FILE,
                FILE_ATTRIBUTE_NORMAL,
            ) {
                Ok(mut file) => {
                    let info = reject_reparse(&file)?;
                    if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "QR export target is not a regular file",
                        ));
                    }
                    file.write_all(report)?;
                    file.flush()?;
                    return Ok(dir.join(name));
                }
                Err(error) if nt_status(&error) == Some(STATUS_OBJECT_NAME_COLLISION) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique QR export name",
        ))
    }
    #[cfg(test)]
    pub(super) fn write_qr_export_with_candidate<F>(
        dir: &Path,
        report: &[u8],
        next_name: F,
    ) -> io::Result<PathBuf>
    where
        F: FnMut() -> std::ffi::OsString,
    {
        write_qr_export_using(dir, report, next_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn auto_log_export_records_pass_fail_cancel_without_secrets() {
        let args = [
            OsString::from("-s"),
            OsString::from("CANARY-SERIAL"),
            OsString::from("connect"),
            OsString::from("192.0.2.44:5555"),
            OsString::from("install"),
            OsString::from(r"C:\Users\CANARY\private.apk"),
            OsString::from("--token"),
            OsString::from("CANARY-TOKEN"),
        ];
        for outcome in [
            completion_outcome(Some(true), false, false),
            completion_outcome(Some(false), false, false),
            completion_outcome(None, true, false),
        ] {
            let record = command_record(
                123,
                Path::new(r"C:\Program Files\platform-tools\adb.exe"),
                &args,
                outcome,
            );
            assert!(record.starts_with(&format!("123\tadb.exe\t{outcome}\t")));
            assert_eq!(record.lines().count(), 1);
            for secret in [
                "CANARY-SERIAL",
                "192.0.2.44",
                "CANARY\\private.apk",
                "CANARY-TOKEN",
                "Program Files",
            ] {
                assert!(!record.contains(secret), "log leaked {secret}");
            }
            assert!(
                record.contains("[DEVICE]")
                    && record.contains("[ENDPOINT]")
                    && record.contains("[LOCAL_PATH]")
                    && record.contains(REDACTED)
            );
        }
    }
    #[test]
    fn auto_log_redacts_positional_wireless_pairing_code() {
        let args = [
            OsString::from("-s"),
            OsString::from("PAIR-DEVICE-CANARY"),
            OsString::from("pair"),
            OsString::from("192.0.2.45:4567"),
            OsString::from("654321"),
        ];
        let record = command_record(123, Path::new("adb.exe"), &args, "PASS");
        for secret in ["PAIR-DEVICE-CANARY", "192.0.2.45", "654321"] {
            assert!(!record.contains(secret), "log leaked {secret}");
        }
        assert!(
            record.contains("[DEVICE]")
                && record.contains("[ENDPOINT]")
                && record.contains(REDACTED)
        );
    }
    #[test]
    fn redacts_secret_canaries_and_keeps_records_single_line() {
        for text in [
            "otp=CANARY-OTP",
            "pairing_code=CANARY-PAIR",
            "token=CANARY-TOKEN",
            "password=CANARY-PASSWORD",
            "--password CANARY-PASSWORD",
            "WIFI:T:ADB;S:studio-canary;P:CANARY-QR;;",
        ] {
            assert_eq!(sanitize_record(text), REDACTED);
        }
        assert_eq!(
            sanitize_record("adb shell getprop\nDONE"),
            "adb shell getprop DONE"
        );
    }
    #[test]
    fn rotates_at_ten_mib_and_keeps_five_file_generations() {
        assert!(!should_rotate(MAX_BYTES - 1, 1));
        assert!(should_rotate(MAX_BYTES, 1));
        assert_eq!(
            generation_path(Path::new("manager.log"), 0),
            PathBuf::from("manager.log")
        );
        assert_eq!(
            generation_path(Path::new("manager.log"), 4),
            PathBuf::from("manager.log.4")
        );
        assert_eq!(MAX_FILES, 5);
    }
    #[test]
    fn distinguishes_cancelled_commands_from_pass_fail_and_error() {
        assert_eq!(completion_outcome(Some(true), false, false), "PASS");
        assert_eq!(completion_outcome(Some(false), false, false), "FAIL");
        assert_eq!(completion_outcome(None, false, false), "ERROR");
        assert_eq!(completion_outcome(None, true, false), "CANCELLED");
        assert_eq!(completion_outcome(None, false, true), "TIMEOUT");
    }
    #[test]
    fn redacts_device_endpoints_local_paths_and_separate_secret_values() {
        let args = [
            OsString::from("-s"),
            OsString::from("DEVICE-ID-CANARY"),
            OsString::from("connect"),
            OsString::from("192.0.2.44:5555"),
            OsString::from("install"),
            OsString::from(r"C:\Users\CANARY\private.apk"),
            OsString::from("--token"),
            OsString::from("CANARY-TOKEN"),
        ];
        let safe = sanitize_arguments(&args);
        assert!(!safe.contains("DEVICE-ID-CANARY"));
        assert!(!safe.contains("192.0.2.44"));
        assert!(!safe.contains(r"CANARY\private.apk"));
        assert!(!safe.contains("CANARY-TOKEN"));
        assert!(safe.contains("[DEVICE]"));
        assert!(safe.contains("[ENDPOINT]"));
        assert!(safe.contains("[LOCAL_PATH]"));
        assert!(safe.contains(REDACTED));
    }
    struct TestDir(PathBuf);
    static TEST_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    impl TestDir {
        fn new() -> Self {
            let sequence = TEST_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let name = format!("supra-adb-log-test-{}-{timestamp}-{sequence}", std::process::id());
            let path = std::env::temp_dir().join(&name);
            if let Err(temp_error) = fs::create_dir(&path) {
                let fallback = std::env::current_dir().expect("test working directory").join(".tmp").join(name);
                fs::create_dir_all(fallback.parent().expect("fallback parent")).expect("create test fallback parent");
                fs::create_dir(&fallback).unwrap_or_else(|fallback_error| {
                    panic!("create temporary test directory failed ({temp_error}); workspace fallback failed ({fallback_error})")
                });
                return Self(fallback);
            }
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn append_record_falls_back_when_primary_directory_is_unusable() {
        let temp = TestDir::new();
        let primary = temp.path().join("primary-is-a-file");
        fs::write(&primary, b"not a directory").unwrap();
        let fallback = temp.path().join("fallback");
        append_record_to_dirs(b"fallback-canary\n", &[primary, fallback.clone()]).unwrap();
        assert_eq!(
            fs::read(fallback.join(LOG_NAME)).unwrap(),
            b"fallback-canary\n"
        );
    }
    #[test]
    fn qr_export_writer_uses_distinct_create_new_files() {
        let temp = TestDir::new();
        let first = write_qr_export_in(temp.path(), b"first report").unwrap();
        let second = write_qr_export_in(temp.path(), b"second report").unwrap();
        assert_ne!(first, second);
        assert!(first
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("SUPRA-PDA-QR-"));
        assert_eq!(fs::read(first).unwrap(), b"first report");
        assert_eq!(fs::read(second).unwrap(), b"second report");
    }
    #[cfg(windows)]
    #[test]
    fn qr_export_retries_create_new_collision_without_overwriting() {
        let temp = TestDir::new();
        let collision = OsString::from("SUPRA-PDA-QR-deterministic-collision.log");
        let unique = OsString::from("SUPRA-PDA-QR-deterministic-unique.log");
        let collision_path = temp.path().join(&collision);
        fs::write(&collision_path, b"preserve existing report").unwrap();
        let mut candidates = vec![collision.clone(), unique.clone()].into_iter();
        let created =
            secure_windows::write_qr_export_with_candidate(temp.path(), b"new report", || {
                candidates
                    .next()
                    .expect("two deterministic candidate names")
            })
            .unwrap();
        assert_eq!(created.file_name().unwrap(), unique.as_os_str());
        assert_eq!(
            fs::read(collision_path).unwrap(),
            b"preserve existing report"
        );
        assert_eq!(fs::read(created).unwrap(), b"new report");
    }
    #[cfg(windows)]
    #[test]
    fn rejects_reparse_parent_and_preserves_target_canary() {
        use std::os::windows::fs::symlink_dir;
        let temp = TestDir::new();
        let target = temp.path().join("real");
        fs::create_dir(&target).unwrap();
        let canary = target.join("canary.log");
        fs::write(&canary, b"unchanged").unwrap();
        let link = temp.path().join("redirect");
        if !symlink_or_skip(symlink_dir(&target, &link), "parent-directory symlink") {
            return;
        }
        let result = append_to(&link.join(LOG_NAME), b"must not follow\n");
        assert!(result.is_err());
        assert_eq!(fs::read(&canary).unwrap(), b"unchanged");
        assert!(!target.join(LOG_NAME).exists());
    }
    #[cfg(windows)]
    fn symlink_or_skip(result: io::Result<()>, test_case: &str) -> bool {
        match result {
            Ok(()) => true,
            Err(error) if matches!(error.raw_os_error(), Some(5 | 1314)) => {
                eprintln!(
                    "SKIP: {test_case}: Windows symlink privilege/access denied (code {:?})",
                    error.raw_os_error()
                );
                false
            }
            Err(error) => panic!("unexpected {test_case} creation error: {error}"),
        }
    }
    #[cfg(windows)]
    #[test]
    fn rejects_generation_reparse_and_preserves_external_canary() {
        use std::os::windows::fs::symlink_file;
        let temp = TestDir::new();
        let log = temp.path().join(LOG_NAME);
        fs::write(&log, vec![b'a'; MAX_BYTES as usize]).unwrap();
        let canary = temp.path().join("external-canary.log");
        fs::write(&canary, b"unchanged").unwrap();
        let generation = generation_path(&log, 1);
        if !symlink_or_skip(
            symlink_file(&canary, &generation),
            "generation-file symlink",
        ) {
            return;
        }
        assert!(append_to(&log, b"next record\n").is_err());
        assert_eq!(fs::read(&canary).unwrap(), b"unchanged");
        assert!(fs::symlink_metadata(&generation)
            .unwrap()
            .file_type()
            .is_symlink());
    }
    #[cfg(windows)]
    #[test]
    fn rotates_real_files_through_five_generations_and_evicts_oldest() {
        let temp = TestDir::new();
        let active = temp.path().join(LOG_NAME);
        let record_size = 6 * 1024 * 1024;
        for index in 0..6 {
            let mut record = format!("record-{index}:").into_bytes();
            record.resize(record_size - 1, b'x');
            record.push(b'\n');
            append_to(&active, &record).unwrap();
        }
        for generation in 0..MAX_FILES {
            let bytes = fs::read(generation_path(&active, generation)).unwrap();
            let expected = 5 - generation;
            assert_eq!(bytes.len(), record_size);
            assert!(bytes.starts_with(format!("record-{expected}:").as_bytes()));
        }
    }
    #[cfg(windows)]
    #[test]
    fn rotation_recovers_from_a_partial_generation_chain() {
        let temp = TestDir::new();
        let active = temp.path().join(LOG_NAME);
        fs::write(&active, vec![b'a'; MAX_BYTES as usize]).unwrap();
        fs::write(generation_path(&active, 2), b"older-two").unwrap();
        fs::write(generation_path(&active, 3), b"older-three").unwrap();
        fs::write(generation_path(&active, 4), b"oldest-four").unwrap();
        append_to(&active, b"recovered-active\n").unwrap();
        assert_eq!(fs::read(&active).unwrap(), b"recovered-active\n");
        assert_eq!(
            fs::read(generation_path(&active, 1)).unwrap().len(),
            MAX_BYTES as usize
        );
        assert!(!generation_path(&active, 2).exists());
        assert_eq!(fs::read(generation_path(&active, 3)).unwrap(), b"older-two");
        assert_eq!(
            fs::read(generation_path(&active, 4)).unwrap(),
            b"older-three"
        );
    }
    #[cfg(windows)]
    const MULTIPROCESS_TEST_DIR: &str = "SUPRA_ADB_LOG_MULTIPROCESS_TEST_DIR";
    #[cfg(windows)]
    #[test]
    fn append_process_worker() {
        let Some(dir) = std::env::var_os(MULTIPROCESS_TEST_DIR) else {
            return;
        };
        let id = std::env::var("SUPRA_ADB_LOG_MULTIPROCESS_TEST_ID").unwrap();
        let path = PathBuf::from(dir).join(LOG_NAME);
        for record in 0..2 {
            let mut bytes = format!("worker-{id}-record-{record}:").into_bytes();
            bytes.resize(6 * 1024 * 1024, b'x');
            bytes.push(b'\n');
            append_to(&path, &bytes).unwrap();
        }
    }
    #[cfg(windows)]
    #[test]
    fn interprocess_lock_preserves_concurrent_rotation_records() {
        assert_eq!(secure_windows::LOCK_TIMEOUT_MS, 5000);
        use std::process::Command;
        let temp = TestDir::new();
        let executable = std::env::current_exe().unwrap();
        let mut children = Vec::new();
        for id in 0..2 {
            children.push(
                Command::new(&executable)
                    .arg("--exact")
                    .arg("adb_log::tests::append_process_worker")
                    .arg("--nocapture")
                    .env(MULTIPROCESS_TEST_DIR, temp.path())
                    .env("SUPRA_ADB_LOG_MULTIPROCESS_TEST_ID", id.to_string())
                    .spawn()
                    .unwrap(),
            );
        }
        for mut child in children {
            assert!(
                child.wait().unwrap().success(),
                "multiprocess writer exited unsuccessfully"
            );
        }
        let active = temp.path().join(LOG_NAME);
        let mut starts = Vec::new();
        for generation in 0..MAX_FILES {
            let path = generation_path(&active, generation);
            if let Ok(bytes) = fs::read(path) {
                for line in bytes.split(|byte| *byte == b'\n') {
                    if line.starts_with(b"worker-") {
                        starts.push(
                            String::from_utf8_lossy(
                                line.split(|byte| *byte == b':').next().unwrap(),
                            )
                            .into_owned(),
                        );
                    }
                }
            }
        }
        starts.sort();
        assert_eq!(
            starts,
            [
                "worker-0-record-0",
                "worker-0-record-1",
                "worker-1-record-0",
                "worker-1-record-1"
            ]
        );
    }
    #[cfg(windows)]
    #[test]
    fn named_mutex_contention_times_out_with_injected_short_limit() {
        use std::{thread, time::Instant};
        assert_eq!(secure_windows::LOCK_TIMEOUT_MS, 5000);
        let temp = TestDir::new();
        let directory = temp.path().to_owned();
        let held = secure_windows::InterProcessLock::acquire(&directory, false).unwrap();
        let contender_directory = directory.clone();
        let started = Instant::now();
        let result = thread::spawn(move || {
            secure_windows::InterProcessLock::acquire_with_timeout(&contender_directory, false, 40)
                .map(|_| ())
                .map_err(|error| error.kind())
        })
        .join()
        .unwrap();
        assert_eq!(result, Err(io::ErrorKind::TimedOut));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        drop(held);
    }
}
