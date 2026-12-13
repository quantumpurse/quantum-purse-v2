//! Stand-ins for the user's machine in a CLI test: the keyboard
//! (`read_password` and `stdin`, which give the answers a test prepared), the
//! screen (`printed`), and the files named on the command line (`TestFile`).
//! Like the core's `TestStore`, they keep everything a test does away from
//! the user's own terminal and folders.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;

thread_local! {
    /// The answers the next command gets, one line for each question it
    /// asks, in order.
    static ANSWERS: RefCell<VecDeque<String>> = const { RefCell::new(VecDeque::new()) };
}

/// Sets the answers the next command gets: one line for each question it
/// asks, in order, as the user would type them and press Enter.
pub(crate) fn prepare_answers(lines: &[&str]) {
    ANSWERS.with(|answers| {
        *answers.borrow_mut() = lines.iter().map(|line| line.to_string()).collect();
    });
}

fn next_answer() -> Option<String> {
    ANSWERS.with(|answers| answers.borrow_mut().pop_front())
}

/// Stands in for `rpassword::read_password`: gives the next prepared answer,
/// or an empty one when none is left.
pub(crate) fn read_password() -> std::io::Result<String> {
    Ok(next_answer().unwrap_or_default())
}

// The real function must have the stand-in's signature, or the program would
// read passwords differently from the way the tests do. Naming it here also
// keeps `rpassword` in use in test builds, where nothing else uses it.
const _: fn() -> std::io::Result<String> = rpassword::read_password;

/// Stands in for `std::io::stdin`.
pub(crate) fn stdin() -> Keyboard {
    Keyboard
}

/// What `stdin` gives in a test.
pub(crate) struct Keyboard;

impl Keyboard {
    /// Adds the next prepared answer to `line`, ended by Enter, as a terminal
    /// does. When none is left, it adds nothing, as at the end of input.
    pub(crate) fn read_line(&self, line: &mut String) -> std::io::Result<usize> {
        let Some(answer) = next_answer() else {
            return Ok(0);
        };
        line.push_str(&answer);
        line.push('\n');
        Ok(answer.len() + 1)
    }
}

/// What the commands printed in a test, kept per test thread. The printing
/// macros in `macros.rs` write here in a test build.
pub(crate) mod printed {
    use std::cell::RefCell;

    thread_local! {
        static OUT: RefCell<String> = const { RefCell::new(String::new()) };
        static ERR: RefCell<String> = const { RefCell::new(String::new()) };
    }

    /// Keeps text a command printed to standard output.
    pub(crate) fn out(text: String) {
        OUT.with(|out| out.borrow_mut().push_str(&text));
    }

    /// Keeps text a command printed to standard error.
    pub(crate) fn err(text: String) {
        ERR.with(|err| err.borrow_mut().push_str(&text));
    }

    /// What was printed on this thread since the last call, as standard
    /// output and standard error.
    pub(crate) fn take() -> (String, String) {
        let out = OUT.with(|out| std::mem::take(&mut *out.borrow_mut()));
        let err = ERR.with(|err| std::mem::take(&mut *err.borrow_mut()));
        (out, err)
    }
}

/// A file of one test, in the system's temporary folder. It does not exist
/// until the test or its command writes it, and is removed when this is
/// dropped.
pub(super) struct TestFile(std::path::PathBuf);

impl TestFile {
    pub(super) fn new(name: &str) -> Self {
        let file_name = format!("qp-test-{}-{}", std::process::id(), name);
        let path = std::env::temp_dir().join(file_name);
        // A run that crashed under the same process id may have left it.
        let _ = fs::remove_file(&path);
        Self(path)
    }

    pub(super) fn path(&self) -> &str {
        self.0
            .to_str()
            .expect("The temporary folder's path is not UTF-8.")
    }

    pub(super) fn exists(&self) -> bool {
        self.0.exists()
    }
}

impl Drop for TestFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
