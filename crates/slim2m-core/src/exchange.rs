//! CoAP message-layer reliability: retransmission of confirmables and deduplication of
//! what arrives (RFC 7252 §4.2–§4.5).
//!
//! Both are sans-I/O. [`Retransmitter`] never sends; it says *which message ID is due
//! now* and *when to wake up next*. [`Dedup`] never answers; it says *this arrived
//! before, and here is the code you replied with*.
//!
//! # This is not [`crate::machine::Policy`]
//!
//! `Policy` governs how long to keep re-attempting **registration**, in tens of seconds.
//! This governs retransmission of **one message**, in single seconds. Conflating them
//! produces a client that gives up on its server two seconds after the first lost packet,
//! which is why `CONFORMANCE.md` §5 calls the distinction out explicitly.
//!
//! # Timers
//!
//! The UDP binding does not override RFC 7252, so its defaults stand: `ACK_TIMEOUT` 2 s,
//! `ACK_RANDOM_FACTOR` 1.5, `MAX_RETRANSMIT` 4, `EXCHANGE_LIFETIME` 247 s. The 300 s /
//! 4 figures in the Transport TS appear only in Appendix C, for the LoRaWAN binding.

use crate::response::Code;
use crate::{Error, Millis, Rng};

/// `ACK_TIMEOUT` in milliseconds (RFC 7252 §4.8).
pub const ACK_TIMEOUT_MS: Millis = 2_000;

/// `ACK_RANDOM_FACTOR`, as a permille so the arithmetic stays integral — floating point
/// on an AVR pulls in a software library this crate has no reason to want.
pub const ACK_RANDOM_FACTOR_PERMILLE: u32 = 1_500;

/// `MAX_RETRANSMIT` (RFC 7252 §4.8): retransmissions after the original send.
pub const MAX_RETRANSMIT: u8 = 4;

/// `EXCHANGE_LIFETIME` in milliseconds (RFC 7252 §4.8.2). How long a message ID must be
/// remembered for deduplication to be meaningful.
pub const EXCHANGE_LIFETIME_MS: Millis = 247_000;

/// What a [`Retransmitter`] wants done, from [`Retransmitter::poll`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Retransmit {
    /// Send this message ID again, unchanged. The caller kept the bytes; the core did not.
    Send(u16),
    /// Give up on this message ID: `MAX_RETRANSMIT` retransmissions went unacknowledged.
    /// RFC 7252 §4.2 calls the endpoint unreachable at this point.
    GiveUp(u16),
}

#[derive(Clone, Copy)]
struct Pending {
    id: u16,
    /// Retransmissions sent so far, not counting the original.
    attempts: u8,
    /// Current timeout, doubling on each retransmission.
    timeout: Millis,
    /// When the current timeout expires.
    due_at: Millis,
}

/// Tracks unacknowledged confirmable messages and their backoff.
///
/// Fixed capacity: `N` is how many confirmables may be outstanding at once. RFC 7252's
/// `NSTART` is 1 by default, but a client with several servers plus notifications wants
/// more than one, which is why this is a table rather than a single slot.
pub struct Retransmitter<const N: usize> {
    slots: [Option<Pending>; N],
}

impl<const N: usize> Default for Retransmitter<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Retransmitter<N> {
    /// An empty tracker.
    pub const fn new() -> Self {
        Retransmitter { slots: [None; N] }
    }

    /// Start tracking a confirmable that has just been sent.
    ///
    /// The initial timeout is a random duration in `[ACK_TIMEOUT, ACK_TIMEOUT ×
    /// ACK_RANDOM_FACTOR)` — the randomisation is what stops a fleet of devices that lost
    /// the same packet from retransmitting in lockstep.
    ///
    /// Returns [`Error::CapacityExceeded`] when `N` messages are already outstanding, and
    /// [`Error::ResourceUnavailable`] if entropy is not available.
    pub fn track(&mut self, id: u16, now: Millis, rng: &mut impl Rng) -> Result<(), Error> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::CapacityExceeded)?;
        let timeout = initial_timeout(rng)?;
        *slot = Some(Pending {
            id,
            attempts: 0,
            timeout,
            due_at: now + timeout,
        });
        Ok(())
    }

    /// Stop tracking a message, because it was acknowledged or reset.
    ///
    /// Returns whether anything was actually being tracked, so a stray ACK for an unknown
    /// message ID is distinguishable from one that mattered.
    pub fn ack(&mut self, id: u16) -> bool {
        for slot in self.slots.iter_mut() {
            if slot.is_some_and(|pending| pending.id == id) {
                *slot = None;
                return true;
            }
        }
        false
    }

    /// The next timer expiry across all tracked messages, or `None` if none are tracked.
    ///
    /// This is what the event loop sleeps until.
    pub fn wake_at(&self) -> Option<Millis> {
        self.slots
            .iter()
            .flatten()
            .map(|pending| pending.due_at)
            .min()
    }

    /// Number of messages currently outstanding.
    pub fn len(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Whether nothing is outstanding.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Take the next due action, if any. Call in a loop until it returns `None`, because
    /// more than one timer can expire while the device was asleep.
    pub fn poll(&mut self, now: Millis) -> Option<Retransmit> {
        // Earliest due first, so a backlog is worked off in timer order rather than slot
        // order. With N small this scan is cheaper than maintaining a heap.
        let (index, pending) = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| slot.map(|p| (i, p)))
            .filter(|(_, p)| p.due_at <= now)
            .min_by_key(|(_, p)| p.due_at)?;

        if pending.attempts >= MAX_RETRANSMIT {
            self.slots[index] = None;
            return Some(Retransmit::GiveUp(pending.id));
        }
        let timeout = pending.timeout * 2;
        self.slots[index] = Some(Pending {
            attempts: pending.attempts + 1,
            timeout,
            due_at: now + timeout,
            ..pending
        });
        Some(Retransmit::Send(pending.id))
    }
}

/// A random initial timeout in `[ACK_TIMEOUT, ACK_TIMEOUT × ACK_RANDOM_FACTOR)`.
fn initial_timeout(rng: &mut impl Rng) -> Result<Millis, Error> {
    let mut bytes = [0u8; 2];
    rng.fill(&mut bytes)?;
    let spread = ACK_TIMEOUT_MS * (ACK_RANDOM_FACTOR_PERMILLE as Millis - 1_000) / 1_000;
    let jitter = u16::from_be_bytes(bytes) as Millis * spread / (u16::MAX as Millis + 1);
    Ok(ACK_TIMEOUT_MS + jitter)
}

/// What a [`Dedup`] found for an arriving message ID.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seen {
    /// Not seen within `EXCHANGE_LIFETIME`. Process it.
    Fresh,
    /// Seen before, and this is the response code that went back.
    ///
    /// Re-send that code rather than re-running the operation. This is what stops a
    /// retransmitted Create from creating twice or a retransmitted Execute from firing
    /// twice — the whole point of the cache.
    Duplicate(Option<Code>),
}

#[derive(Clone, Copy)]
struct Entry {
    id: u16,
    at: Millis,
    replied: Option<Code>,
}

/// Remembers recently seen message IDs for `EXCHANGE_LIFETIME` (RFC 7252 §4.5).
///
/// # What is cached, and what is not
///
/// The response **code**, not the response **payload**. The core owns no buffers
/// (`ARCHITECTURE.md` §3), so it cannot hold a payload to replay, and inventing a buffer
/// here would be the first crack in that rule.
///
/// This is enough for what deduplication is actually for. The danger in re-processing a
/// duplicate is the non-idempotent operations — Create, Delete, Execute, Write — and for
/// those the code is the entire response. Read and Discover are idempotent, so re-running
/// them is correct if the caller prefers that to replaying a bare code.
///
/// Entries are evicted oldest-first when full rather than refused: a full dedup cache
/// must not stop the client from accepting requests, and the oldest entry is the one
/// closest to expiry anyway.
#[derive(Clone, Copy)]
pub struct Dedup<const N: usize> {
    entries: [Option<Entry>; N],
}

impl<const N: usize> Default for Dedup<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Dedup<N> {
    /// An empty cache.
    pub const fn new() -> Self {
        Dedup { entries: [None; N] }
    }

    /// Test an arriving message ID, recording it if it is fresh.
    ///
    /// Expired entries are dropped as a side effect, so there is no separate sweep to
    /// schedule — a device that sleeps for an hour finds the cache empty when it wakes.
    pub fn check(&mut self, id: u16, now: Millis) -> Seen {
        self.expire(now);
        for entry in self.entries.iter().flatten() {
            if entry.id == id {
                return Seen::Duplicate(entry.replied);
            }
        }
        let fresh = Entry {
            id,
            at: now,
            replied: None,
        };
        match self.entries.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some(fresh),
            // Full: evict the oldest, which is nearest expiry regardless.
            None => {
                if let Some(slot) = self
                    .entries
                    .iter_mut()
                    .min_by_key(|slot| slot.map_or(Millis::MAX, |e| e.at))
                {
                    *slot = Some(fresh);
                }
            }
        }
        Seen::Fresh
    }

    /// Record the code sent in reply to `id`, so a duplicate can be answered with it.
    ///
    /// Returns whether the message ID was still in the cache; it will not be if the
    /// caller waited longer than `EXCHANGE_LIFETIME` to answer, which is itself a bug.
    pub fn replied(&mut self, id: u16, code: Code) -> bool {
        for entry in self.entries.iter_mut().flatten() {
            if entry.id == id {
                entry.replied = Some(code);
                return true;
            }
        }
        false
    }

    /// Number of live entries.
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    /// Whether nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn expire(&mut self, now: Millis) {
        for slot in self.entries.iter_mut() {
            if slot.is_some_and(|e| now.saturating_sub(e.at) >= EXCHANGE_LIFETIME_MS) {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::codes;

    /// Counts up, so every draw differs and the sequence is reproducible. A real `Rng`
    /// is a `/dev/urandom` handle; the timer logic must not care which.
    struct StepRng(u16);

    impl Rng for StepRng {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            for byte in dest.iter_mut() {
                *byte = self.0 as u8;
                self.0 = self.0.wrapping_add(37);
            }
            Ok(())
        }
    }

    struct DeadRng;

    impl Rng for DeadRng {
        fn fill(&mut self, _dest: &mut [u8]) -> Result<(), Error> {
            Err(Error::ResourceUnavailable)
        }
    }

    /// The core of RFC 7252 §4.2: four retransmissions with a doubling timeout, then the
    /// endpoint is unreachable. Cumulative deadlines are T, 3T, 7T, 15T, give up at 31T.
    #[test]
    fn a_confirmable_retransmits_four_times_then_gives_up() {
        let mut rng = StepRng(0);
        let mut tx: Retransmitter<4> = Retransmitter::new();
        tx.track(0x1234, 0, &mut rng).unwrap();

        let t = tx.wake_at().unwrap();
        assert!(
            (ACK_TIMEOUT_MS..ACK_TIMEOUT_MS * 3 / 2).contains(&t),
            "initial timeout {t} outside [2000, 3000)"
        );

        for attempt in 1..=MAX_RETRANSMIT {
            let now = tx.wake_at().unwrap();
            assert_eq!(
                tx.poll(now),
                Some(Retransmit::Send(0x1234)),
                "retransmission {attempt}"
            );
            let next = tx.wake_at().unwrap();
            assert_eq!(
                next - now,
                t * (1 << attempt),
                "timeout must double on retransmission {attempt}"
            );
        }

        // Cumulative: T + 2T + 4T + 8T + 16T = 31T.
        let now = tx.wake_at().unwrap();
        assert_eq!(now, 31 * t);
        assert_eq!(tx.poll(now), Some(Retransmit::GiveUp(0x1234)));
        assert!(tx.is_empty(), "giving up releases the slot");
        assert_eq!(tx.poll(now), None);
    }

    #[test]
    fn nothing_is_due_before_the_timer_expires() {
        let mut rng = StepRng(1);
        let mut tx: Retransmitter<2> = Retransmitter::new();
        tx.track(1, 0, &mut rng).unwrap();
        let due = tx.wake_at().unwrap();
        assert_eq!(tx.poll(due - 1), None);
        assert_eq!(tx.poll(due), Some(Retransmit::Send(1)));
    }

    #[test]
    fn an_ack_cancels_the_pending_retransmission() {
        let mut rng = StepRng(2);
        let mut tx: Retransmitter<2> = Retransmitter::new();
        tx.track(7, 0, &mut rng).unwrap();
        assert!(tx.ack(7));
        assert!(tx.is_empty());
        assert_eq!(tx.wake_at(), None);
        assert_eq!(tx.poll(1_000_000), None);
        assert!(!tx.ack(7), "a second ACK for the same ID is a stray");
        assert!(!tx.ack(999), "an ACK for something untracked is a stray");
    }

    /// A NON is never retransmitted, which in a sans-I/O design means the caller simply
    /// does not track it. Proving the tracker stays silent is the whole assertion.
    #[test]
    fn an_untracked_message_is_never_retransmitted() {
        let mut tx: Retransmitter<2> = Retransmitter::new();
        assert_eq!(tx.poll(1_000_000), None);
        assert_eq!(tx.wake_at(), None);
    }

    #[test]
    fn several_confirmables_are_worked_off_in_timer_order() {
        let mut rng = StepRng(3);
        let mut tx: Retransmitter<3> = Retransmitter::new();
        tx.track(10, 0, &mut rng).unwrap();
        tx.track(20, 100, &mut rng).unwrap();
        tx.track(30, 200, &mut rng).unwrap();
        assert_eq!(tx.len(), 3);

        // Far past every deadline: all three are due, earliest first.
        let mut order = [0u16; 3];
        for slot in order.iter_mut() {
            match tx.poll(10_000) {
                Some(Retransmit::Send(id)) => *slot = id,
                other => panic!("expected a retransmission, got {other:?}"),
            }
        }
        assert_eq!(order, [10, 20, 30], "earliest deadline first");
    }

    #[test]
    fn a_full_table_is_reported_rather_than_dropping_a_message() {
        let mut rng = StepRng(4);
        let mut tx: Retransmitter<2> = Retransmitter::new();
        tx.track(1, 0, &mut rng).unwrap();
        tx.track(2, 0, &mut rng).unwrap();
        assert_eq!(tx.track(3, 0, &mut rng), Err(Error::CapacityExceeded));
        tx.ack(1);
        assert!(tx.track(3, 0, &mut rng).is_ok(), "the slot is reusable");
    }

    /// Entropy really can be unavailable at boot on an MCU. A predictable backoff is a
    /// smaller problem than a DTLS nonce, but silently substituting one is still wrong.
    #[test]
    fn tracking_fails_when_entropy_is_unavailable() {
        let mut tx: Retransmitter<1> = Retransmitter::new();
        assert_eq!(
            tx.track(1, 0, &mut DeadRng),
            Err(Error::ResourceUnavailable)
        );
        assert!(tx.is_empty());
    }

    #[test]
    fn initial_timeouts_vary_across_draws() {
        let mut rng = StepRng(0);
        let mut seen = [0 as Millis; 8];
        for slot in seen.iter_mut() {
            *slot = initial_timeout(&mut rng).unwrap();
            assert!((ACK_TIMEOUT_MS..ACK_TIMEOUT_MS * 3 / 2).contains(slot));
        }
        assert!(
            seen.iter().any(|t| *t != seen[0]),
            "every draw identical: the jitter is not being applied"
        );
    }

    // -----------------------------------------------------------------------
    // Deduplication
    // -----------------------------------------------------------------------

    #[test]
    fn a_duplicate_is_answered_from_the_cache_rather_than_re_executed() {
        let mut cache: Dedup<4> = Dedup::new();
        assert_eq!(cache.check(0x2222, 0), Seen::Fresh);
        assert!(cache.replied(0x2222, codes::CREATED));

        // The retransmission arrives. It must not reach the data model again.
        assert_eq!(
            cache.check(0x2222, 500),
            Seen::Duplicate(Some(codes::CREATED)),
            "a repeated Create must not create twice"
        );
        assert_eq!(cache.check(0x3333, 500), Seen::Fresh);
    }

    /// A duplicate arriving before the response was sent is still a duplicate — the
    /// request is in flight, and processing it twice is exactly what must not happen.
    #[test]
    fn a_duplicate_with_no_reply_yet_is_still_a_duplicate() {
        let mut cache: Dedup<4> = Dedup::new();
        assert_eq!(cache.check(1, 0), Seen::Fresh);
        assert_eq!(cache.check(1, 10), Seen::Duplicate(None));
        assert!(cache.replied(1, codes::CHANGED));
        assert_eq!(cache.check(1, 20), Seen::Duplicate(Some(codes::CHANGED)));
    }

    #[test]
    fn entries_expire_at_exchange_lifetime() {
        let mut cache: Dedup<4> = Dedup::new();
        cache.check(5, 1_000);
        assert_eq!(
            cache.check(5, 1_000 + EXCHANGE_LIFETIME_MS - 1),
            Seen::Duplicate(None),
            "still within the lifetime"
        );
        assert_eq!(
            cache.check(5, 1_000 + EXCHANGE_LIFETIME_MS),
            Seen::Fresh,
            "the lifetime has passed, the ID may be reused"
        );
        assert_eq!(cache.len(), 1, "the expired entry was reclaimed, not kept");
    }

    /// A full cache must keep accepting requests. Refusing them would turn a memory
    /// bound into a denial of service, so the oldest entry goes — it is nearest expiry.
    #[test]
    fn a_full_cache_evicts_the_oldest_rather_than_refusing() {
        let mut cache: Dedup<2> = Dedup::new();
        cache.check(1, 0);
        cache.check(2, 100);
        assert_eq!(cache.len(), 2);

        assert_eq!(cache.check(3, 200), Seen::Fresh);
        assert_eq!(cache.len(), 2, "capacity is respected");
        assert_eq!(cache.check(2, 300), Seen::Duplicate(None), "2 survived");
        assert_eq!(cache.check(3, 300), Seen::Duplicate(None), "3 is cached");
        assert_eq!(
            cache.check(1, 300),
            Seen::Fresh,
            "1 was the oldest, evicted"
        );
    }

    #[test]
    fn replying_to_an_unknown_or_expired_id_is_reported() {
        let mut cache: Dedup<2> = Dedup::new();
        assert!(!cache.replied(42, codes::CONTENT), "never seen");
        cache.check(42, 0);
        assert!(cache.replied(42, codes::CONTENT));
        // Let it expire, then try again.
        cache.check(43, EXCHANGE_LIFETIME_MS);
        assert!(
            !cache.replied(42, codes::CONTENT),
            "the entry expired before the reply was recorded"
        );
    }
}
