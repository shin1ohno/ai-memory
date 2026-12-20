//! Tower session-limit and idle-timeout enforcement (`C-MCP-10`).
//!
//! Enforces:
//! - At most `max_sessions` (default 10,000) active sessions; opening one more returns 503.
//! - Idle expiration after `idle_timeout` (default 1,800 s) with no in-flight requests
//!   (an open standalone GET counts as in-flight and suspends the countdown).

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rmcp::transport::streamable_http_server::session::SessionManager;
use tokio::sync::watch;
use tower::Service;

const HEADER_SESSION_ID: &str = "mcp-session-id";

#[derive(Debug, Clone)]
struct SessionEntry {
    in_flight: usize,
    last_activity: Instant,
}

#[derive(Debug)]
struct TrackerState {
    sessions: HashMap<String, SessionEntry>,
    pending: usize,
}

#[derive(Debug)]
pub struct SessionTracker {
    max_sessions: usize,
    idle_timeout: Duration,
    state: Mutex<TrackerState>,
}

pub struct SessionReservation {
    tracker: Arc<SessionTracker>,
    committed: bool,
}

impl SessionReservation {
    pub fn commit(mut self, id: String) {
        self.committed = true;
        let mut st = self.tracker.state.lock().unwrap();
        st.pending = st.pending.saturating_sub(1);
        st.sessions.insert(
            id,
            SessionEntry {
                in_flight: 0,
                last_activity: Instant::now(),
            },
        );
    }
}

impl Drop for SessionReservation {
    fn drop(&mut self) {
        if !self.committed {
            let mut st = self.tracker.state.lock().unwrap();
            st.pending = st.pending.saturating_sub(1);
        }
    }
}

impl SessionTracker {
    pub fn new(max_sessions: usize, idle_timeout: Duration) -> Self {
        Self {
            max_sessions,
            idle_timeout,
            state: Mutex::new(TrackerState {
                sessions: HashMap::new(),
                pending: 0,
            }),
        }
    }

    pub fn active_count(&self) -> usize {
        self.state.lock().unwrap().sessions.len()
    }

    /// Atomically check capacity and reserve one session slot.
    pub fn try_reserve(self: &Arc<Self>) -> Option<SessionReservation> {
        let mut st = self.state.lock().unwrap();
        if st.sessions.len() + st.pending >= self.max_sessions {
            return None;
        }
        st.pending += 1;
        Some(SessionReservation {
            tracker: Arc::clone(self),
            committed: false,
        })
    }

    pub fn register(&self, id: String) {
        let mut st = self.state.lock().unwrap();
        st.sessions.insert(
            id,
            SessionEntry {
                in_flight: 0,
                last_activity: Instant::now(),
            },
        );
    }

    pub fn remove(&self, id: &str) {
        self.state.lock().unwrap().sessions.remove(id);
    }

    /// Increment `in_flight` for an existing session, returning `true` if tracked.
    pub fn begin_request(&self, id: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        if let Some(entry) = st.sessions.get_mut(id) {
            entry.in_flight += 1;
            true
        } else {
            false
        }
    }

    /// Decrement `in_flight` and reset `last_activity` when the request (or open GET) ends.
    pub fn end_request(&self, id: &str) {
        let mut st = self.state.lock().unwrap();
        if let Some(entry) = st.sessions.get_mut(id) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            entry.last_activity = Instant::now();
        }
    }

    /// Remove and return all sessions whose idle timer has elapsed with zero in-flight requests.
    pub fn take_expired(&self, now: Instant) -> Vec<String> {
        let mut st = self.state.lock().unwrap();
        let expired: Vec<String> = st
            .sessions
            .iter()
            .filter(|(_, entry)| {
                entry.in_flight == 0 && now.duration_since(entry.last_activity) >= self.idle_timeout
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            st.sessions.remove(id);
        }
        expired
    }
}

/// Spawn a background task that reaps idle sessions via `SessionManager::close_session`.
pub fn spawn_session_reaper<M>(
    tracker: Arc<SessionTracker>,
    session_manager: Arc<M>,
    mut cancel_rx: watch::Receiver<bool>,
) where
    M: SessionManager + Send + Sync + 'static,
{
    let interval_dur = tracker
        .idle_timeout
        .div_f32(4.0)
        .clamp(Duration::from_millis(50), Duration::from_secs(5));
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let expired = tracker.take_expired(Instant::now());
                    for id in expired {
                        let _ = session_manager.close_session(&id.into()).await;
                    }
                }
            }
        }
    });
}

/// Bridge trait allowing `mcp-adapter` to inspect HTTP headers/status and wrap bodies
/// without importing `http` or `axum` directly.
pub trait HttpBridge<Req, Resp>: Clone + Send + Sync + 'static {
    fn method<'a>(&self, req: &'a Req) -> &'a str;
    fn header<'a>(&self, req: &'a Req, name: &str) -> Option<&'a str>;
    fn response_status(&self, resp: &Resp) -> u16;
    fn response_header<'a>(&self, resp: &'a Resp, name: &str) -> Option<&'a str>;
    fn service_unavailable(&self, message: &'static str) -> Resp;
    fn wrap_response_body(&self, resp: Resp, on_drop: Box<dyn FnOnce() + Send + Sync>) -> Resp;
}

/// Tower service enforcing `C-MCP-10` session limits around `StreamableHttpService`.
#[derive(Clone)]
pub struct SessionLimitService<S, Br> {
    inner: S,
    tracker: Arc<SessionTracker>,
    bridge: Br,
}

impl<S, Br> SessionLimitService<S, Br> {
    pub fn new(inner: S, tracker: Arc<SessionTracker>, bridge: Br) -> Self {
        Self {
            inner,
            tracker,
            bridge,
        }
    }
}

impl<S, Req, Resp, Br> Service<Req> for SessionLimitService<S, Br>
where
    S: Service<Req, Response = Resp, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
    Req: Send + 'static,
    Resp: Send + 'static,
    Br: HttpBridge<Req, Resp>,
{
    type Response = Resp;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Resp, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        let method = self.bridge.method(&req).to_owned();
        let req_session_id = self
            .bridge
            .header(&req, HEADER_SESSION_ID)
            .map(str::to_owned);

        let reservation = if method.eq_ignore_ascii_case("POST") && req_session_id.is_none() {
            match self.tracker.try_reserve() {
                Some(res) => Some(res),
                None => {
                    let resp = self.bridge.service_unavailable(
                        "Service Unavailable: maximum active sessions reached",
                    );
                    return Box::pin(std::future::ready(Ok(resp)));
                }
            }
        } else {
            None
        };

        let tracked_in_flight = req_session_id
            .as_deref()
            .is_some_and(|sid| self.tracker.begin_request(sid));

        let tracker = Arc::clone(&self.tracker);
        let bridge = self.bridge.clone();
        let fut = self.inner.call(req);

        Box::pin(async move {
            let mut guard = req_session_id
                .as_ref()
                .filter(|_| tracked_in_flight)
                .map(|sid| InFlightGuard {
                    tracker: Arc::clone(&tracker),
                    session_id: sid.clone(),
                    active: true,
                });

            let resp = fut.await?;
            let status = bridge.response_status(&resp);

            if method.eq_ignore_ascii_case("POST") && req_session_id.is_none() && status == 200 {
                if let Some(new_sid) = bridge.response_header(&resp, HEADER_SESSION_ID) {
                    if let Some(res) = reservation {
                        res.commit(new_sid.to_owned());
                    } else {
                        tracker.register(new_sid.to_owned());
                    }
                }
            } else if method.eq_ignore_ascii_case("DELETE")
                && (200..300).contains(&status)
                && let Some(sid) = req_session_id.as_deref()
            {
                tracker.remove(sid);
                if let Some(g) = guard.as_mut() {
                    g.active = false;
                }
            }

            if let Some(mut g) = guard {
                g.active = false;
                let sid = std::mem::take(&mut g.session_id);
                let tracker_for_body = Arc::clone(&tracker);
                let wrapped = bridge.wrap_response_body(
                    resp,
                    Box::new(move || {
                        tracker_for_body.end_request(&sid);
                    }),
                );
                Ok(wrapped)
            } else {
                Ok(resp)
            }
        })
    }
}

struct InFlightGuard {
    tracker: Arc<SessionTracker>,
    session_id: String,
    active: bool,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.active && !self.session_id.is_empty() {
            self.tracker.end_request(&self.session_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_suspends_expiration_while_in_flight_and_reserves_atomically() {
        let tracker = Arc::new(SessionTracker::new(2, Duration::from_secs(1800)));
        let r1 = tracker.try_reserve().expect("slot 1");
        let r2 = tracker.try_reserve().expect("slot 2");
        assert!(
            tracker.try_reserve().is_none(),
            "capacity reached atomically"
        );
        r1.commit("s1".to_owned());
        r2.commit("s2".to_owned());

        // Idle past rmcp's 300 s default does not expire when idle_timeout is 1800 s.
        let now = Instant::now();
        assert!(
            tracker
                .take_expired(now + Duration::from_secs(301))
                .is_empty()
        );

        assert!(tracker.begin_request("s1"));
        let later = now + Duration::from_secs(1805);
        // s1 has in_flight=1 so only s2 expires.
        let expired = tracker.take_expired(later);
        assert_eq!(expired, vec!["s2".to_owned()]);
        assert_eq!(tracker.active_count(), 1);

        // Ending the in-flight request restarts the countdown from now.
        tracker.end_request("s1");
        assert!(tracker.take_expired(Instant::now()).is_empty());

        // After idle_timeout elapses with in_flight=0, s1 expires.
        let expired2 = tracker.take_expired(Instant::now() + Duration::from_secs(1801));
        assert_eq!(expired2, vec!["s1".to_owned()]);
        assert_eq!(tracker.active_count(), 0);
    }
}
