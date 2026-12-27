use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// Cloneable cooperative cancellation signal shared with an inspection worker.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    parent_cancelled: Option<Arc<AtomicBool>>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a child signal that is cancelled when either token is cancelled.
    pub(crate) fn child_token(&self) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            parent_cancelled: Some(Arc::clone(&self.cancelled)),
        }
    }

    /// Request cancellation. Collectors must check this between bounded steps.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
            || self
                .parent_cancelled
                .as_ref()
                .is_some_and(|parent| parent.load(Ordering::Acquire))
    }
}
