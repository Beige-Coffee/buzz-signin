//! Recognising a credential this server gave out (DESIGN.md section 14).
//!
//! An address that has used up its allowance of failed credential checks
//! gets no more database reads for made-up tokens. But an office shares one
//! address, and a session or an agent grant that this server gave out must
//! not be refused for somebody else's wrong ones. So a doubted credential is
//! looked up here first. One task looks up all that are waiting in one read,
//! and pauses after it: however many made-up tokens arrive, they cost one
//! connection and at most fifty small reads a second, and a right one waits
//! for two of them at most.
//!
//! When the database is slow, or more come at once than can wait, the
//! address's limit holds for everybody there. No credential is held up here
//! for longer than a second.

use crate::app::{hash, GRANT_PREFIX, SESSION_PREFIX};
use sqlx::PgPool;
use std::collections::HashSet;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

/// Between two lookups.
const PAUSE: Duration = Duration::from_millis(20);
/// The most that can wait for the next lookup, which takes them all. Each of
/// them holds a connection of its own, so it takes as many to fill this, and
/// Postgres finds that many hashes in some milliseconds.
const WAITING: usize = 5000;
/// The longest that one of them waits for its answer.
const PATIENCE: Duration = Duration::from_secs(1);
/// The longest that a lookup may take. A lookup that is given up keeps its
/// connection until Postgres has answered it, and a new one takes another. So
/// this is far longer than anybody waits, and is there for a connection that
/// never answers again.
const LIMIT: Duration = Duration::from_secs(10);

/// A credential's hash, and where the answer goes.
type Doubted = (Vec<u8>, oneshot::Sender<bool>);

pub struct Recogniser {
    ask: mpsc::Sender<Doubted>,
}

impl Recogniser {
    /// Starts the task, which ends with the last use of this.
    pub fn new(pool: PgPool) -> Recogniser {
        Recogniser::by(move |hashes| {
            let pool = pool.clone();
            async move { look_up(&pool, &hashes).await }
        })
    }

    /// `known` gives those of the hashes that are a credential's.
    fn by<F>(known: impl Fn(Vec<Vec<u8>>) -> F + Send + 'static) -> Recogniser
    where
        F: std::future::Future<Output = Result<HashSet<Vec<u8>>, sqlx::Error>> + Send,
    {
        let (ask, mut waiting) = mpsc::channel::<Doubted>(WAITING);
        tokio::spawn(async move {
            let mut asked = Vec::new();
            while waiting.recv_many(&mut asked, WAITING).await > 0 {
                // Nobody listens any more where the client has gone or has
                // waited too long.
                asked.retain(|(_, answer)| !answer.is_closed());
                if asked.is_empty() {
                    continue;
                }
                let hashes = asked.iter().map(|(h, _)| h.clone()).collect();
                let began = Instant::now();
                match tokio::time::timeout(LIMIT, known(hashes)).await {
                    Ok(Ok(found)) => {
                        for (h, answer) in asked.drain(..) {
                            let _ = answer.send(found.contains(&h));
                        }
                    }
                    // Without an answer nobody is recognised.
                    Ok(Err(e)) => tracing::warn!(error = %e, "looking up doubted credentials failed"),
                    Err(_) => {}
                }
                if began.elapsed() > PATIENCE {
                    tracing::warn!(seconds = began.elapsed().as_secs(), "looking up doubted credentials took too long");
                }
                asked.clear();
                tokio::time::sleep(PAUSE).await;
            }
        });
        Recogniser { ask }
    }

    /// Whether this server gave out `credential`, as a session or as an
    /// agent grant. It may have ended since: its route judges that. The
    /// answer is no, too, when that can't be found out in time.
    pub async fn gave_out(&self, credential: &str) -> bool {
        // Nothing in another form is worth a read.
        if !credential.starts_with(SESSION_PREFIX) && !credential.starts_with(GRANT_PREFIX) {
            return false;
        }
        let (answer, answered) = oneshot::channel();
        self.ask.try_send((hash(credential), answer)).is_ok()
            && matches!(tokio::time::timeout(PATIENCE, answered).await, Ok(Ok(true)))
    }
}

async fn look_up(pool: &PgPool, hashes: &[Vec<u8>]) -> Result<HashSet<Vec<u8>>, sqlx::Error> {
    let found: Vec<Vec<u8>> = sqlx::query_scalar(
        "select session_hash from sessions where session_hash = any($1)
         union all select grant_hash from agent_grants where grant_hash = any($1)",
    )
    .bind(hashes)
    .fetch_all(pool)
    .await?;
    Ok(found.into_iter().collect())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::Semaphore;
    use tokio::task::JoinHandle;

    /// One that knows these credentials and no others, and the count of its
    /// lookups.
    pub fn knowing(credentials: &[&str]) -> (Recogniser, Arc<AtomicUsize>) {
        let known: HashSet<Vec<u8>> = credentials.iter().map(|c| hash(c)).collect();
        let lookups = Arc::new(AtomicUsize::new(0));
        let count = lookups.clone();
        let by = Recogniser::by(move |hashes| {
            count.fetch_add(1, Ordering::SeqCst);
            let found = hashes.into_iter().filter(|h| known.contains(h)).collect();
            async move { Ok(found) }
        });
        (by, lookups)
    }

    /// One that knows every credential, but whose database answers a lookup
    /// only when it is let through, and the number of hashes in each lookup.
    fn held() -> (Arc<Recogniser>, Arc<Semaphore>, Arc<Mutex<Vec<usize>>>) {
        let (through, lookups) = (Arc::new(Semaphore::new(0)), Arc::new(Mutex::new(vec![])));
        let (gate, sizes) = (through.clone(), lookups.clone());
        let by = Recogniser::by(move |hashes| {
            sizes.lock().unwrap().push(hashes.len());
            let gate = gate.clone();
            async move {
                gate.acquire().await.unwrap().forget();
                Ok(hashes.into_iter().collect())
            }
        });
        (Arc::new(by), through, lookups)
    }

    fn ask(r: &Arc<Recogniser>, credential: impl Into<String>) -> JoinHandle<bool> {
        let (r, c) = (r.clone(), credential.into());
        tokio::spawn(async move { r.gave_out(&c).await })
    }

    fn crowd(r: &Arc<Recogniser>, n: usize) -> Vec<JoinHandle<bool>> {
        (0..n).map(|i| ask(r, format!("bsi_s_{i}"))).collect()
    }

    /// Time passes here only when everybody waits, so after this everybody
    /// who asked is in line.
    async fn in_line() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_longer_than_a_second_for_a_database_that_hangs() {
        let (r, through, lookups) = held();
        let began = Instant::now();
        for t in crowd(&r, 3000) {
            assert!(!t.await.unwrap());
        }
        assert_eq!(began.elapsed(), PATIENCE);
        assert!(!r.gave_out("bsi_s_next").await);
        assert_eq!(began.elapsed(), PATIENCE * 2);
        assert_eq!(lookups.lock().unwrap().len(), 1, "one lookup, and so one connection, for all this time");
        // The database answers again. Those who gave up cost no lookup.
        through.add_permits(2);
        in_line().await;
        assert!(r.gave_out("bsi_s_right").await);
        assert_eq!(lookups.lock().unwrap()[1..], [1]);
    }

    #[tokio::test(start_paused = true)]
    async fn when_no_more_can_wait_the_next_one_is_refused_at_once() {
        let (r, through, lookups) = held();
        let first = ask(&r, "bsi_s_first");
        in_line().await;
        let waiting = crowd(&r, WAITING);
        in_line().await;
        let began = Instant::now();
        assert!(!r.gave_out("bsi_s_one-too-many").await);
        assert_eq!(began.elapsed(), Duration::ZERO);
        through.add_permits(2);
        for t in std::iter::once(first).chain(waiting) {
            assert!(t.await.unwrap());
        }
        assert_eq!(*lookups.lock().unwrap(), [1, WAITING], "the next lookup takes all who wait");
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_has_gone_is_not_looked_up() {
        let (r, through, lookups) = held();
        let come_and_go = async |n: usize| {
            let gone = crowd(&r, n);
            in_line().await;
            gone.iter().for_each(|t| t.abort());
        };
        let first = ask(&r, "bsi_s_first");
        in_line().await;
        come_and_go(3000).await;
        let right = ask(&r, "bsi_s_right");
        in_line().await;
        through.add_permits(2);
        assert!(first.await.unwrap() && right.await.unwrap());
        assert_eq!(*lookups.lock().unwrap(), [1, 1]);
        // With nobody else in line there is no lookup at all.
        come_and_go(3000).await;
        tokio::time::sleep(PATIENCE).await;
        assert_eq!(lookups.lock().unwrap().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_shares_few_lookups_and_the_right_one_is_found_in_it() {
        let (r, lookups) = knowing(&["bsi_s_right", "bsi_g_right"]);
        let r = Arc::new(r);
        let began = Instant::now();
        let flood = crowd(&r, 500);
        let right = [ask(&r, "bsi_s_right"), ask(&r, "bsi_g_right")];
        for t in flood {
            assert!(!t.await.unwrap());
        }
        for t in right {
            assert!(t.await.unwrap());
        }
        assert!(lookups.load(Ordering::SeqCst) <= 2, "{} lookups", lookups.load(Ordering::SeqCst));
        assert!(began.elapsed() <= PAUSE * 2, "{:?}", began.elapsed());
        // Another form than this server's costs no lookup at all.
        let before = lookups.load(Ordering::SeqCst);
        assert!(!r.gave_out("made-up").await);
        assert_eq!(lookups.load(Ordering::SeqCst), before);
    }

    #[tokio::test(start_paused = true)]
    async fn one_after_the_other_they_are_at_most_fifty_a_second() {
        let (r, lookups) = knowing(&[]);
        let began = Instant::now();
        for i in 0..101 {
            assert!(!r.gave_out(&format!("bsi_s_{i}")).await);
        }
        assert_eq!(lookups.load(Ordering::SeqCst), 101);
        assert!(began.elapsed() >= Duration::from_secs(2), "{:?}", began.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_that_fails_or_hangs_recognises_nobody_and_the_next_one_runs() {
        let tries = Arc::new(AtomicUsize::new(0));
        let n = tries.clone();
        let r = Recogniser::by(move |hashes| {
            let i = n.fetch_add(1, Ordering::SeqCst);
            async move {
                match i {
                    0 => Err(sqlx::Error::PoolTimedOut),
                    1 => std::future::pending().await,
                    _ => Ok(hashes.into_iter().collect()),
                }
            }
        });
        assert!(!r.gave_out("bsi_s_a").await, "the read failed");
        assert!(!r.gave_out("bsi_s_a").await, "the read never ends");
        tokio::time::sleep(LIMIT).await;
        assert!(r.gave_out("bsi_s_a").await);
        assert_eq!(tries.load(Ordering::SeqCst), 3);
    }
}
