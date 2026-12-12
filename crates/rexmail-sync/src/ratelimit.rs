//! Keeps a job under its message and byte rates, so a big import doesn't
//! hit the other provider's limits or fill this server's disk bandwidth.

use std::time::Duration;
use tokio::time::Instant;

/// A token bucket: `rate` tokens per second, holding at most `burst`.
#[derive(Debug)]
pub struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    /// `None` when the rate is zero, meaning no limit.
    pub fn new(per_second: f64, burst: f64) -> Option<Self> {
        (per_second > 0.0).then(|| Bucket {
            rate: per_second,
            burst: burst.max(1.0),
            tokens: burst.max(1.0),
            last: Instant::now(),
        })
    }

    fn refill(&mut self) {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
    }

    /// How long to wait before `n` tokens may be taken; takes them.
    pub fn take(&mut self, n: f64) -> Duration {
        self.refill();
        self.tokens -= n;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

/// A job's limits: messages per minute and kilobytes per second.
#[derive(Debug)]
pub struct Limits {
    messages: Option<Bucket>,
    bytes: Option<Bucket>,
}

impl Limits {
    pub fn new(messages_per_minute: u32, kbytes_per_second: u32) -> Self {
        let mps = messages_per_minute as f64 / 60.0;
        let bps = kbytes_per_second as f64 * 1024.0;
        Limits {
            // Bursts of a few seconds' worth keep the pace smooth.
            messages: Bucket::new(mps, (mps * 5.0).max(1.0)),
            bytes: Bucket::new(bps, (bps * 2.0).max(64.0 * 1024.0)),
        }
    }

    /// Waits as needed before one message of `size` bytes.
    pub async fn before(&mut self, size: u64) {
        let mut wait = Duration::ZERO;
        if let Some(b) = &mut self.messages {
            wait = wait.max(b.take(1.0));
        }
        if let Some(b) = &mut self.bytes {
            wait = wait.max(b.take(size as f64));
        }
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn limits_pace() {
        let mut l = Limits::new(60, 0);
        let start = Instant::now();
        for _ in 0..15 {
            l.before(100).await;
        }
        // 5 in the burst, then one a second.
        let took = start.elapsed().as_secs_f64();
        assert!((9.0..11.5).contains(&took), "{took}");
        let mut none = Limits::new(0, 0);
        let start = Instant::now();
        for _ in 0..1000 {
            none.before(1 << 20).await;
        }
        assert!(start.elapsed() < Duration::from_millis(5));
        let mut bytes = Limits::new(0, 100);
        let start = Instant::now();
        bytes.before(200 * 1024).await;
        bytes.before(200 * 1024).await;
        let took = start.elapsed().as_secs_f64();
        assert!((1.5..4.5).contains(&took), "{took}");
    }
}
