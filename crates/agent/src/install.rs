use crate::config::{
    INSTALL_DIR, LOCAL_CONFIG, MANAGED_CONFIG, MANAGED_DATA, endpoint_config, local_state_path,
    managed_config,
};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
    },
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::NamedTempFile;

const UNIT: &str = "top-relay.service";
const ACCOUNT: &str = "top-relay";
const UNIT_FILE: &str = "/etc/systemd/system/top-relay.service";
const UNIT_CONTENT: &str = include_str!("../../../systemd/top-relay.service");
const SYSTEMCTL: &str = "/usr/bin/systemctl";

pub struct ForegroundStartup {
    pub config: PathBuf,
    _runtime_lock: File,
    _setup_lock: Option<File>,
}

fn systemd_is_available(pid_one: &str, runtime: bool, controller: bool) -> bool {
    pid_one.trim_end() == "systemd" && runtime && controller
}

pub fn uses_systemd() -> bool {
    let pid_one = fs::read_to_string("/proc/1/comm").unwrap_or_default();
    systemd_is_available(
        &pid_one,
        Path::new("/run/systemd/system").is_dir(),
        Path::new(SYSTEMCTL).is_file(),
    )
}

pub fn start(endpoint: &str) -> Result<()> {
    let config = managed_config(endpoint)?;
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "run with sudo to install and enable the system service"
    );
    let (_setup_lock, _) = prepare_root_state()?;
    let executable = fs::read("/proc/self/exe").context("read the current relay executable")?;
    let binary = Path::new(INSTALL_DIR).join(ACCOUNT);
    let config_path = Path::new(MANAGED_CONFIG);
    let unit_path = Path::new(UNIT_FILE);
    for path in [binary.as_path(), config_path, unit_path] {
        secure_file(path)?;
    }
    let unit_changed = install_file(unit_path, UNIT_CONTENT.as_bytes(), 0o644)?;
    let binary_changed = install_file(&binary, &executable, 0o755)?;
    let config_changed = install_file(config_path, config.as_bytes(), 0o644)?;
    system(SYSTEMCTL, &["daemon-reload"])?;
    system(SYSTEMCTL, &["enable", UNIT])?;
    let operation = if unit_changed || binary_changed || config_changed {
        "restart"
    } else {
        "start"
    };
    system(SYSTEMCTL, &[operation, UNIT])?;
    println!("{UNIT} is enabled and started. The relay will connect in the background.");
    println!("Check registration with {INSTALL_DIR}/{ACCOUNT} status.");
    Ok(())
}

fn prepare_root_state() -> Result<(File, Account)> {
    ensure!(
        unsafe { libc::getuid() } == 0,
        "relay setup requires a regular root session"
    );
    let install = Path::new(INSTALL_DIR);
    let parent = install
        .parent()
        .context("relay install directory has no parent")?;
    if create_directory(parent, 0o755)? {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o755))?;
    }
    let meta = parent.metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "{} must be a root-owned directory with protected write access",
        parent.display()
    );
    if create_directory(install, 0o755)? {
        fs::set_permissions(install, fs::Permissions::from_mode(0o755))?;
    }
    let meta = fs::symlink_metadata(install)?;
    ensure!(
        meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "{INSTALL_DIR} must be a root-owned directory with protected write access"
    );
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(install.join(".install.lock"))?;
    lock.try_lock()
        .context("another relay installation is running")?;
    let account = ensure_account()?;
    let data = Path::new(MANAGED_DATA);
    create_directory(data, 0o700)?;
    let meta = fs::symlink_metadata(data)?;
    if meta.is_dir()
        && meta.uid() == 0
        && meta.mode() & 0o022 == 0
        && fs::read_dir(data)?.next().is_none()
    {
        fs::set_permissions(data, fs::Permissions::from_mode(0o700))?;
        chown(data, Some(account.uid), Some(account.gid))
            .context("assign ownership of relay state")?;
    }
    let meta = fs::symlink_metadata(data)?;
    ensure!(
        meta.is_dir() && meta.uid() == account.uid && meta.mode() & 0o777 == 0o700,
        "{MANAGED_DATA} must be private and owned by the dedicated {ACCOUNT} account"
    );
    Ok((lock, account))
}

pub fn prepare_foreground(endpoint: &str) -> Result<ForegroundStartup> {
    ensure!(cfg!(target_os = "linux"), "top-relay requires Linux");
    if unsafe { libc::geteuid() } != 0 {
        let dir = local_state_path().context("set HOME to an absolute, writable home directory")?;
        return prepare_local_foreground(endpoint, &dir);
    }
    let raw_config = managed_config(endpoint)?;
    let (setup_lock, account) = prepare_root_state()?;
    let runtime_lock = lock_runtime_as(Path::new(MANAGED_DATA), account.uid, Some(account.gid))?;
    let config = PathBuf::from(MANAGED_CONFIG);
    install_file(&config, raw_config.as_bytes(), 0o644)?;
    drop_privileges(&account)?;
    Ok(ForegroundStartup {
        config,
        _runtime_lock: runtime_lock,
        _setup_lock: Some(setup_lock),
    })
}

fn prepare_local_foreground(endpoint: &str, dir: &Path) -> Result<ForegroundStartup> {
    let raw_config = endpoint_config(endpoint, "data")?;
    crate::identity::ensure_directory(dir)?;
    let data = dir.join("data");
    crate::identity::ensure_directory(&data)?;
    let runtime_lock = lock_runtime(&data)?;
    let config = dir.join(LOCAL_CONFIG);
    install_file(&config, raw_config.as_bytes(), 0o600)?;
    Ok(ForegroundStartup {
        config,
        _runtime_lock: runtime_lock,
        _setup_lock: None,
    })
}

pub fn lock_runtime(directory: &Path) -> Result<File> {
    lock_runtime_as(directory, unsafe { libc::geteuid() }, None)
}

fn lock_runtime_as(directory: &Path, uid: u32, assign_gid: Option<u32>) -> Result<File> {
    let path = directory.join("agent.lock");
    let open = || {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options
    };
    let file = match open().create_new(true).open(&path) {
        Ok(file) => {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            if let Some(gid) = assign_gid {
                // The descriptor refers to our new file even if its entry is replaced.
                let result = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
                os_result(result, "assign ownership of relay process lock")?;
            }
            file
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => open().open(&path)?,
        Err(error) => return Err(error).context("open relay process lock"),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == uid && meta.mode() & 0o077 == 0 && meta.nlink() == 1,
        "relay process lock must be a private file owned by the relay user"
    );
    file.try_lock().context("acquire exclusive relay lock")?;
    let current = path.symlink_metadata()?;
    ensure!(
        current.ino() == meta.ino() && current.dev() == meta.dev(),
        "relay process lock changed while opening it"
    );
    Ok(file)
}

fn create_directory(path: &Path, mode: u32) -> Result<bool> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error).with_context(|| format!("create {}", path.display())),
    }
}

fn system(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program).args(args).status()?;
    ensure!(
        status.success(),
        "{} {} failed ({status})",
        program,
        args.join(" ")
    );
    Ok(())
}

struct Account {
    uid: u32,
    gid: u32,
    non_login: bool,
}

fn user() -> Result<Option<Account>> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let mut buffer = [0; 16 * 1024];
    let code = unsafe {
        libc::getpwnam_r(
            c"top-relay".as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code)).context("look up the top-relay user");
    }
    if result.is_null() {
        return Ok(None);
    }
    let non_login = !entry.pw_shell.is_null()
        && matches!(
            unsafe { CStr::from_ptr(entry.pw_shell) }.to_bytes(),
            b"/usr/sbin/nologin" | b"/sbin/nologin" | b"/bin/false" | b"/usr/bin/false"
        );
    Ok(Some(Account {
        uid: entry.pw_uid,
        gid: entry.pw_gid,
        non_login,
    }))
}

fn group() -> Result<Option<u32>> {
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let mut buffer = [0; 16 * 1024];
    let code = unsafe {
        libc::getgrnam_r(
            c"top-relay".as_ptr(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code)).context("look up the top-relay group");
    }
    Ok((!result.is_null()).then_some(entry.gr_gid))
}

fn create_group(shadow_utils: bool) -> Result<()> {
    if shadow_utils {
        system("/usr/sbin/groupadd", &["--system", ACCOUNT])
    } else {
        system("/usr/sbin/addgroup", &["-S", ACCOUNT])
    }
}

fn create_user(shadow_utils: bool) -> Result<()> {
    let shell = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"]
        .into_iter()
        .find(|shell| Path::new(shell).is_file())
        .context("no non-login shell is available for the top-relay account")?;
    if shadow_utils {
        system(
            "/usr/sbin/useradd",
            &[
                "--system",
                "--gid",
                ACCOUNT,
                "--home-dir",
                INSTALL_DIR,
                "--no-create-home",
                "--shell",
                shell,
                ACCOUNT,
            ],
        )
    } else {
        system(
            "/usr/sbin/adduser",
            &[
                "-S",
                "-D",
                "-H",
                "-G",
                ACCOUNT,
                "-h",
                INSTALL_DIR,
                "-s",
                shell,
                ACCOUNT,
            ],
        )
    }
}

fn ensure_account() -> Result<Account> {
    let existing_user = user()?;
    let mut gid = group()?;
    if existing_user.is_none() || gid.is_none() {
        let shadow_utils =
            Path::new("/usr/sbin/groupadd").is_file() && Path::new("/usr/sbin/useradd").is_file();
        ensure!(
            shadow_utils
                || (Path::new("/usr/sbin/addgroup").is_file()
                    && Path::new("/usr/sbin/adduser").is_file()),
            "set up a non-login top-relay user and group in the image, or start as a non-root user"
        );
        if gid.is_none() {
            // Avoid attaching a preexisting account to an unexpected group ID.
            ensure!(existing_user.is_none(), "relay service group is missing");
            create_group(shadow_utils)?;
            gid = group()?;
        }
        if existing_user.is_none() {
            create_user(shadow_utils)?;
        }
    }
    let account = user()?.context("relay service account is missing")?;
    ensure!(
        Some(account.gid) == gid,
        "the relay service account and dedicated primary group must match"
    );
    ensure!(
        account.uid != 0 && account.gid != 0 && account.non_login,
        "the relay requires a dedicated non-root service account with no login shell"
    );
    Ok(account)
}

fn os_result(code: libc::c_int, operation: &str) -> Result<()> {
    if code != 0 {
        return Err(io::Error::last_os_error()).context(operation.to_owned());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drop_privileges(account: &Account) -> Result<()> {
    #[repr(C)]
    struct CapabilityHeader {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Capabilities {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let cap_header = CapabilityHeader {
        version: 0x20080522,
        pid: 0,
    };
    let empty_caps = [Capabilities {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // This runs on the initial thread, before the async runtime or relay exists.
    // Clear all credential IDs and any inherited capabilities before networking.
    unsafe {
        os_result(
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ),
            "prevent privilege gains for the relay",
        )?;
        os_result(
            libc::setgroups(0, std::ptr::null()),
            "clear supplementary groups",
        )?;
        os_result(
            libc::setresgid(account.gid, account.gid, account.gid),
            "switch to the relay group",
        )?;
        os_result(
            libc::setresuid(account.uid, account.uid, account.uid),
            "switch to the relay user",
        )?;
        os_result(
            libc::syscall(
                libc::SYS_capset,
                std::ptr::from_ref(&cap_header),
                empty_caps.as_ptr(),
            ) as libc::c_int,
            "clear relay capabilities",
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn drop_privileges(_account: &Account) -> Result<()> {
    anyhow::bail!("automatic relay setup requires Linux")
}

fn secure_file(path: &Path) -> Result<Option<fs::Metadata>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
        "{} must be a regular file owned by the installing user with protected write access",
        path.display()
    );
    Ok(Some(meta))
}

fn install_file(path: &Path, bytes: &[u8], mode: u32) -> Result<bool> {
    if secure_file(path)?.is_some_and(|meta| meta.mode() & 0o7777 == mode)
        && fs::read(path)? == bytes
    {
        return Ok(false);
    }
    let parent = path.parent().context("missing installation directory")?;
    let mut staged = NamedTempFile::new_in(parent)?;
    staged.write_all(bytes)?;
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_running_systemd_selects_the_service_installer() {
        assert!(systemd_is_available("systemd\n", true, true));
        assert!(!systemd_is_available("tini\n", true, true));
        assert!(!systemd_is_available("systemd\n", false, true));
        assert!(!systemd_is_available("systemd\n", true, false));
    }

    #[test]
    fn foreground_relaunch_keeps_identity_and_never_changes_live_configuration() -> Result<()> {
        let work = tempfile::tempdir()?;
        let state = work.path().join(".top-relay");
        let first = prepare_local_foreground("192.0.2.9:18888", &state)?;
        let cfg = crate::config::Config::load(&first.config)?;
        assert_eq!(cfg.device.data_dir, state.join("data"));
        let device_id = crate::identity::device_id(&cfg.device.data_dir)?;
        let error = prepare_local_foreground("192.0.2.10:18888", &state)
            .err()
            .context("duplicate startup unexpectedly acquired the running relay's lock")?;
        assert_eq!(error.to_string(), "acquire exclusive relay lock");
        assert_eq!(
            crate::config::Config::load(&first.config)?.node.address,
            "192.0.2.9:18888"
        );
        drop(first);

        let restarted = prepare_local_foreground("192.0.2.10:18888", &state)?;
        let cfg = crate::config::Config::load(&restarted.config)?;
        assert_eq!(cfg.node.address, "192.0.2.10:18888");
        assert_eq!(device_id, crate::identity::device_id(&cfg.device.data_dir)?);
        Ok(())
    }
}
