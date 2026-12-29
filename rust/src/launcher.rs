//! The installed command forwards to the sibling engine shipped in the wheel.
use std::env;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let error = match env::current_exe() {
        Ok(path) => Command::new(path.with_file_name("meizel-rs"))
            .args(env::args_os().skip(1))
            .exec(),
        Err(error) => error,
    };
    eprintln!("meizel: cannot launch meizel-rs: {error}");
    ExitCode::from(2)
}
