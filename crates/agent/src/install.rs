use crate::config::{INSTALL_DIR, MANAGED_CONFIG, MANAGED_DATA, managed_config};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
    path::Path,
    process::Command,
};
use tempfile::NamedTempFile;

const UNIT: &str = "top-relay.service";
const ACCOUNT: &str = "top-relay";
const UNIT_FILE: &str = "/etc/systemd/system/top-relay.service";
const UNIT_CONTENT: &str = include_str!("../../../systemd/top-relay.service");
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const GETENT: &str = "/usr/bin/getent";

pub fn start(endpoint: &str) -> Result<()> {
    let config = managed_config(endpoint)?;
    ensure!(
        cfg!(target_os = "linux") && Path::new("/run/systemd/system").is_dir(),
        "the endpoint command requires a Linux server running systemd"
    );
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "run with sudo to install and enable the system service"
    );
    let install = Path::new(INSTALL_DIR);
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
    let (uid, gid) = ensure_account()?;
    let data = Path::new(MANAGED_DATA);
    create_directory(data, 0o700)?;
    let meta = fs::symlink_metadata(data)?;
    if meta.is_dir()
        && meta.uid() == 0
        && meta.mode() & 0o077 == 0
        && fs::read_dir(data)?.next().is_none()
    {
        fs::set_permissions(data, fs::Permissions::from_mode(0o700))?;
        chown(data, Some(uid), Some(gid)).context("assign ownership of relay state")?;
    }
    let meta = fs::symlink_metadata(data)?;
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700,
        "{MANAGED_DATA} must be private and owned by the dedicated {ACCOUNT} account"
    );

    let executable = fs::read("/proc/self/exe").context("read the current relay executable")?;
    let binary = install.join(ACCOUNT);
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

fn create_directory(path: &Path, mode: u32) -> Result<bool> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error).with_context(|| format!("create {}", path.display())),
    }
}

fn user_database(database: &str) -> Result<Option<String>> {
    let result = Command::new(GETENT).args([database, ACCOUNT]).output()?;
    match result.status.code() {
        Some(0) => Ok(Some(String::from_utf8(result.stdout)?)),
        Some(2) => Ok(None),
        _ => bail!("could not check the {ACCOUNT} system {database} record"),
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

fn ensure_account() -> Result<(u32, u32)> {
    if user_database("group")?.is_none() {
        system("/usr/sbin/groupadd", &["--system", ACCOUNT])?;
    }
    if user_database("passwd")?.is_none() {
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
                "/usr/sbin/nologin",
                ACCOUNT,
            ],
        )?;
    }
    let user = user_database("passwd")?.context("relay service account is missing")?;
    let group = user_database("group")?.context("relay service group is missing")?;
    let user: Vec<_> = user.trim_end().split(':').collect();
    let group: Vec<_> = group.trim_end().split(':').collect();
    ensure!(
        user.len() == 7 && group.len() == 4 && user[3] == group[2],
        "the relay service account and dedicated primary group must match"
    );
    let uid: u32 = user[2].parse()?;
    let gid: u32 = group[2].parse()?;
    ensure!(
        uid != 0
            && gid != 0
            && matches!(
                user[6],
                "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false"
            ),
        "the relay requires a dedicated non-root service account with no login shell"
    );
    Ok((uid, gid))
}

fn secure_file(path: &Path) -> Result<Option<fs::Metadata>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    ensure!(
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        "{} must be a root-owned regular file with protected write access",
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
