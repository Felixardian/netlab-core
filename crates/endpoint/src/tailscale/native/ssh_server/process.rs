//! An authenticated local account owns the child. Never run a mapped
//! account as the daemon or propagate its environment to the child.
use super::*;
use nix::{
    pty::{openpty, Winsize},
    sys::termios::{self, InputFlags, LocalFlags, OutputFlags, SetArg},
};
use russh::{ChannelWriteHalf, Pty};
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::{OsStrExt, OsStringExt},
            process::ExitStatusExt,
        },
    },
    process::Stdio,
};
use tokio::{
    io::{unix::AsyncFd, Interest},
    process::{Child, Command},
};

pub(super) enum Program {
    Shell,
    Exec(Vec<u8>),
    Sftp,
}

#[derive(Clone)]
pub(super) struct Terminal {
    master: Arc<AsyncFd<File>>,
    slave: Option<Arc<File>>,
    term: String,
}
fn dimensions([cols, rows, w, h]: [u32; 4]) -> Winsize {
    let clamp = |n: u32| n.min(u16::MAX.into()) as u16;
    Winsize {
        ws_col: clamp(cols),
        ws_row: clamp(rows),
        ws_xpixel: clamp(w),
        ws_ypixel: clamp(h),
    }
}
impl Terminal {
    pub fn release_slave(&mut self) {
        self.slave.take();
    }
    pub fn open(term: &str, size: [u32; 4], modes: &[(Pty, u32)]) -> io::Result<Self> {
        if term.len() > 128 || term.chars().any(char::is_control) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let pair = openpty(Some(&dimensions(size)), None)?;
        let mut attrs = termios::tcgetattr(&pair.slave)?;
        for (key, value) in modes {
            let set = *value != 0;
            match key {
                Pty::ECHO => attrs.local_flags.set(LocalFlags::ECHO, set),
                Pty::ECHOE => attrs.local_flags.set(LocalFlags::ECHOE, set),
                Pty::ECHOK => attrs.local_flags.set(LocalFlags::ECHOK, set),
                Pty::ISIG => attrs.local_flags.set(LocalFlags::ISIG, set),
                Pty::ICANON => attrs.local_flags.set(LocalFlags::ICANON, set),
                Pty::IEXTEN => attrs.local_flags.set(LocalFlags::IEXTEN, set),
                Pty::ICRNL => attrs.input_flags.set(InputFlags::ICRNL, set),
                Pty::IXON => attrs.input_flags.set(InputFlags::IXON, set),
                Pty::IXANY => attrs.input_flags.set(InputFlags::IXANY, set),
                Pty::OPOST => attrs.output_flags.set(OutputFlags::OPOST, set),
                Pty::ONLCR => attrs.output_flags.set(OutputFlags::ONLCR, set),
                _ => {}
            }
        }
        termios::tcsetattr(&pair.slave, SetArg::TCSANOW, &attrs)?;
        use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
        for fd in [&pair.master, &pair.slave] {
            fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
        }
        fcntl(&pair.master, FcntlArg::F_SETFL(OFlag::O_NONBLOCK))?;
        Ok(Self {
            master: Arc::new(AsyncFd::new(pair.master.into())?),
            slave: Some(Arc::new(pair.slave.into())),
            term: term.into(),
        })
    }
    pub fn resize(&self, size: [u32; 4]) -> io::Result<()> {
        // SAFETY: master remains owned and the winsize is valid throughout ioctl.
        if unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &dimensions(size)) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    async fn write(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self
                .master
                .async_io(Interest::WRITABLE, |mut f| f.write(buf))
                .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buf = &buf[n..];
        }
        Ok(())
    }
    async fn output(&self, writer: &ChannelWriteHalf<Msg>) -> io::Result<()> {
        let mut buf = vec![0u8; 16384];
        loop {
            match self
                .master
                .async_io(Interest::READABLE, |mut f| f.read(&mut buf))
                .await
            {
                Ok(0) => return Ok(()),
                Ok(n) => writer.data(&buf[..n]).await.map_err(io::Error::other)?,
                Err(e) if e.raw_os_error() == Some(libc::EIO) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

pub(super) struct Job {
    child: Child,
    terminal: Option<Terminal>,
}

fn sftp_path() -> io::Result<&'static str> {
    [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .ok_or_else(|| io::Error::other("no system SFTP subsystem"))
}

pub(super) fn spawn(
    account: &User,
    program: Program,
    mut terminal: Option<Terminal>,
) -> io::Result<Job> {
    let mut cmd = match program {
        Program::Shell => Command::new(&account.shell),
        Program::Exec(raw) => {
            let mut cmd = Command::new(&account.shell);
            cmd.arg("-c").arg(std::ffi::OsString::from_vec(raw));
            cmd
        }
        Program::Sftp => Command::new(sftp_path()?),
    };
    cmd.kill_on_drop(true)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin")
        .env("HOME", &account.dir)
        .env("SHELL", &account.shell)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name);
    let controlling = terminal.is_some();
    if let Some(pty) = terminal.as_mut() {
        let slave = pty.slave.take().ok_or(io::ErrorKind::InvalidInput)?;
        cmd.env("TERM", &pty.term)
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave.try_clone()?);
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    let (uid, gid) = (account.uid.as_raw(), account.gid.as_raw());
    let root = Uid::effective().is_root();
    let home = CString::new(account.dir.as_os_str().as_bytes())?;
    // SAFETY: only async-signal-safe system calls after fork. Drop all
    // supplementary privileges before changing directory or executing.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0
                || (controlling && libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0)
                || (root
                    && (libc::setgroups(1, &gid) != 0
                        || libc::setgid(gid) != 0
                        || libc::setuid(uid) != 0))
                || libc::geteuid() != uid
                || libc::chdir(home.as_ptr()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(Job {
        child: cmd.spawn()?,
        terminal,
    })
}

impl Job {
    pub async fn run(mut self, channel: Channel<Msg>) {
        let (mut rx, tx) = channel.split();
        let mut stdin = self.child.stdin.take();
        let (stdout, stderr) = (self.child.stdout.take(), self.child.stderr.take());
        let terminal = self.terminal.as_ref();
        let input = async {
            let mut buf = vec![0u8; 16384];
            let mut reader = rx.make_reader();
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    if let Some(t) = terminal {
                        t.write(&[4]).await?;
                    }
                    drop(stdin.take());
                    break;
                }
                if let Some(t) = terminal {
                    t.write(&buf[..n]).await?;
                } else if let Some(pipe) = stdin.as_mut() {
                    pipe.write_all(&buf[..n]).await?;
                }
            }
            Ok::<_, io::Error>(())
        };
        let output = async {
            if let Some(t) = terminal {
                t.output(&tx).await
            } else if let (Some(mut out), Some(mut err)) = (stdout, stderr) {
                let mut o = tx.make_writer();
                let mut e = tx.make_writer_ext(Some(1));
                tokio::try_join!(
                    tokio::io::copy(&mut out, &mut o),
                    tokio::io::copy(&mut err, &mut e)
                )
                .map(|_| ())
            } else {
                Ok(())
            }
        };
        let completion = async { tokio::join!(self.child.wait(), output).0 };
        tokio::pin!(completion);
        let status = tokio::select! {status=&mut completion=>status,_=input=>completion.await};
        let code = status.map_or(255, |s| {
            s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
        }) as u32;
        let _ = tx.exit_status(code).await;
        let _ = tx.eof().await;
        let _ = tx.close().await;
    }
}
