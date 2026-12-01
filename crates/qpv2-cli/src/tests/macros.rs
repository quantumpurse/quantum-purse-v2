//! The printing macros of a test build. They replace the standard ones in
//! this crate and keep the text instead of printing it, so a test can read
//! what a command showed the user. The program itself uses the standard
//! macros.
//!
//! `main.rs` imports them with `use`, in test builds only.

macro_rules! println {
    () => { println!("") };
    ($($arg:tt)*) => { crate::tests::stand_ins::printed::out(format!($($arg)*) + "\n") };
}

macro_rules! eprintln {
    () => { eprintln!("") };
    ($($arg:tt)*) => { crate::tests::stand_ins::printed::err(format!($($arg)*) + "\n") };
}

macro_rules! eprint {
    ($($arg:tt)*) => { crate::tests::stand_ins::printed::err(format!($($arg)*)) };
}

pub(crate) use {eprint, eprintln, println};
