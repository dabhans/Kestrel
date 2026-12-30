//! Types shared between the UI and connection backends.

use crate::backend::problem::Problem;
use crate::terminal::TermShared;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::oneshot;
use zeroize::{Zeroize, Zeroizing};

/// Data flowing from the UI to a backend.
pub enum Input {
    /// What the user typed or pasted.
    Data(Vec<u8>),
    /// What the terminal answers by itself, such as the cursor position.
    Reply(Reply),
    /// The user accepted the offer with this number to use the saved password.
    UseSavedPassword(u64),
    Resize { cols: u16, rows: u16, px_w: u16, px_h: u16 },
    /// The vault was locked: drop passwords kept for later use.
    ForgetSecrets,
    Close,
}

/// An answer of the terminal, counted while it waits to be sent.
pub struct Reply {
    pub bytes: Vec<u8>,
    waiting: Arc<AtomicUsize>,
}

impl Reply {
    pub fn new(bytes: Vec<u8>, waiting: Arc<AtomicUsize>) -> Self {
        waiting.fetch_add(bytes.len(), Ordering::Relaxed);
        Self { bytes, waiting }
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.waiting.fetch_sub(self.bytes.len(), Ordering::Relaxed);
    }
}

/// Lets the UI end a login that is still going on.
#[derive(Clone, Default)]
pub struct Cancel(Arc<(AtomicBool, tokio::sync::Notify)>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.0.store(true, Ordering::SeqCst);
        self.0.1.notify_one();
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.0.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        while !self.is_cancelled() {
            self.0.1.notified().await;
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Connecting,
    Connected,
    /// The connection was up and has ended; says why.
    Disconnected(String),
    /// The connection could not be made.
    Failed(Problem),
    /// The remote shell or local process ended normally (e.g. `exit`).
    Exited,
}

pub struct PromptField {
    pub label: String,
    pub secret: bool,
    pub value: String,
}

impl Drop for PromptField {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

pub struct Prompt {
    pub tab_id: u64,
    pub title: String,
    pub message: String,
    /// Monospace detail block (e.g. a key fingerprint).
    pub detail: String,
    pub fields: Vec<PromptField>,
    pub accept_label: String,
    pub danger: bool,
    /// Offer a "remember" checkbox (e.g. save password).
    pub remember: Option<String>,
    pub reply: oneshot::Sender<Option<PromptReply>>,
}

/// Requests a backend sends to the UI thread.
pub enum UiRequest {
    Prompt(Prompt),
    /// Login succeeded with credentials the user asked to keep.
    SaveCredential { tab_id: u64, username: String, password: Zeroizing<String> },
}

pub struct PromptReply {
    pub values: Vec<String>,
    pub remember: bool,
}

impl PromptReply {
    /// The answer to a prompt with one field.
    pub fn first(&mut self) -> Zeroizing<String> {
        Zeroizing::new(self.values.first_mut().map(std::mem::take).unwrap_or_default())
    }
}

impl Drop for PromptReply {
    fn drop(&mut self) {
        self.values.zeroize();
    }
}

/// Handed to every backend: how to report status and ask the user things.
#[derive(Clone)]
pub struct Link {
    pub tab_id: u64,
    pub status: Arc<Mutex<Status>>,
    pub term: Option<Arc<TermShared>>,
    pub prompts: std::sync::mpsc::Sender<UiRequest>,
    pub cancel: Cancel,
    pub ctx: egui::Context,
}

pub struct PromptSpec<'a> {
    pub title: &'a str,
    pub message: &'a str,
    pub detail: &'a str,
    pub fields: Vec<(&'a str, bool)>,
    pub accept: &'a str,
    pub danger: bool,
    pub remember: Option<&'a str>,
}

impl Link {
    pub fn save_credential(&self, username: &str, password: &str) {
        let _ = self.prompts.send(UiRequest::SaveCredential {
            tab_id: self.tab_id,
            username: username.to_string(),
            password: Zeroizing::new(password.to_string()),
        });
        self.ctx.request_repaint();
    }

    /// Report a failed connection attempt in the terminal and the status.
    pub fn fail(&self, p: Problem) {
        self.info(&p.text());
        self.set_status(Status::Failed(p));
    }

    pub fn set_status(&self, s: Status) {
        *self.status.lock() = s;
        self.ctx.request_repaint();
    }

    pub fn info(&self, msg: &str) {
        if let Some(t) = &self.term {
            t.status_line(msg);
        }
    }

    pub fn feed(&self, data: &[u8]) {
        if let Some(t) = &self.term {
            t.feed(data);
        }
    }

    fn make(&self, spec: PromptSpec<'_>) -> (Prompt, oneshot::Receiver<Option<PromptReply>>) {
        let (tx, rx) = oneshot::channel();
        let p = Prompt {
            tab_id: self.tab_id,
            title: spec.title.into(),
            message: spec.message.into(),
            detail: spec.detail.into(),
            fields: spec
                .fields
                .into_iter()
                .map(|(l, s)| PromptField { label: l.into(), secret: s, value: String::new() })
                .collect(),
            accept_label: spec.accept.into(),
            danger: spec.danger,
            remember: spec.remember.map(String::from),
            reply: tx,
        };
        (p, rx)
    }

    pub async fn ask(&self, spec: PromptSpec<'_>) -> Option<PromptReply> {
        let (p, rx) = self.make(spec);
        self.prompts.send(UiRequest::Prompt(p)).ok()?;
        self.ctx.request_repaint();
        rx.await.ok().flatten()
    }

    pub fn ask_blocking(&self, spec: PromptSpec<'_>) -> Option<PromptReply> {
        let (p, rx) = self.make(spec);
        self.prompts.send(UiRequest::Prompt(p)).ok()?;
        self.ctx.request_repaint();
        rx.blocking_recv().ok().flatten()
    }

    pub async fn ask_secret(&self, title: &str, message: &str, remember: Option<&str>) -> Option<PromptReply> {
        self.ask(PromptSpec {
            title,
            message,
            detail: "",
            fields: vec![("Password", true)],
            accept: "Continue",
            danger: false,
            remember,
        })
        .await
    }
}
