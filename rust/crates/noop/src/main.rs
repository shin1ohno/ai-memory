#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

#[derive(Debug, PartialEq, Eq)]
enum Action {
    PrintVersion,
    Park,
}

fn parse_action<I, S>(args: I) -> Action
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    if args.into_iter().skip(1).any(|a| a.as_ref() == "--version") {
        Action::PrintVersion
    } else {
        Action::Park
    }
}

fn version_line() -> String {
    format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

fn run_with<I, S, W, F>(args: I, out: &mut W, park_fn: F) -> io::Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    W: Write,
    F: FnOnce(),
{
    match parse_action(args) {
        Action::PrintVersion => writeln!(out, "{}", version_line()),
        Action::Park => {
            park_fn();
            Ok(())
        }
    }
}

fn park_forever() -> ! {
    loop {
        std::thread::park();
    }
}

fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    match run_with(std::env::args(), &mut stdout, || park_forever()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_prints_name_and_version_without_parking() {
        let mut buf = Vec::new();
        let mut parked = false;
        run_with(["ai-memory-noop", "--version"], &mut buf, || {
            parked = true;
        })
        .expect("writing version should succeed");

        assert!(!parked);
        assert_eq!(
            String::from_utf8(buf).expect("valid utf8"),
            format!("ai-memory-noop {}\n", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn no_args_enters_park_loop() {
        let mut buf = Vec::new();
        let mut parked = false;
        run_with(["ai-memory-noop"], &mut buf, || {
            parked = true;
        })
        .expect("parking should return Ok in test stub");

        assert!(parked);
        assert!(buf.is_empty());
    }

    #[test]
    fn parse_action_recognizes_version_anywhere_in_args() {
        assert_eq!(
            parse_action(["ai-memory-noop", "--version"]),
            Action::PrintVersion
        );
        assert_eq!(
            parse_action(["ai-memory-noop", "--ignored", "--version"]),
            Action::PrintVersion
        );
        assert_eq!(parse_action(["ai-memory-noop"]), Action::Park);
    }
}
