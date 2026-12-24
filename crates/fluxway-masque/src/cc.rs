//! Packet-clock adapter for Quinn. Rates are bytes/sec, times are microseconds.
//! Public Quinn reports ACK send times and aggregate loss, without retirement IDs.
//! Keep distinct sends with the same timestamp and reconcile against bytes in flight.

use bbr::v3::{Bbr, CongestionState, CwndEvent, DeliveryRate, LossSample, RateSample, Transport};
use quinn_proto::{
    congestion::{Controller, ControllerFactory, ControllerMetrics},
    RttEstimator,
};
use std::{
    any::Any,
    collections::BTreeMap,
    num::{NonZeroU32, NonZeroU64},
    sync::Arc,
    time::Instant,
};

#[derive(Default, Clone)]
struct Link {
    mtu: u32,
    cwnd: u32,
    flight: u32,
    delivered: u64,
    now: u64,
    rate: u64,
    srtt: Option<u32>,
    min: Option<u32>,
    limited: u64,
    cwnd_limited: bool,
    seed: u32,
    state: CongestionState,
}
impl Transport for Link {
    fn now_us(&self) -> u64 {
        self.now
    }
    fn delivered(&self) -> u64 {
        self.delivered
    }
    fn packets_in_flight(&self) -> u32 {
        self.flight
    }
    fn cwnd(&self) -> u32 {
        self.cwnd
    }
    fn set_cwnd(&mut self, n: u32) {
        self.cwnd = n.clamp(4, 65536)
    }
    fn mss(&self) -> u32 {
        self.mtu
    }
    fn pacing_rate(&self) -> u64 {
        self.rate
    }
    fn set_pacing_rate(&mut self, n: u64) {
        self.rate = n
    }
    fn max_pacing_rate(&self) -> u64 {
        u64::MAX
    }
    fn is_cwnd_limited(&self) -> bool {
        self.cwnd_limited
    }
    fn random_below(&mut self, n: u32) -> u32 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 17;
        self.seed ^= self.seed << 5;
        ((self.seed as u64 * n as u64) >> 32) as u32
    }
    fn srtt_us(&self) -> Option<u32> {
        self.srtt
    }
    fn min_rtt_us(&self) -> Option<u32> {
        self.min
    }
    fn congestion_state(&self) -> CongestionState {
        self.state
    }
    fn is_app_limited(&self) -> bool {
        self.limited > 0 && self.delivered <= self.limited
    }
    fn mark_app_limited_until(&mut self, n: u64) {
        self.limited = n
    }
}

pub struct Factory;
impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Adapter::new(now, mtu))
    }
}
#[derive(Clone, Copy)]
struct Snapshot {
    pn: u64,
    bytes: u64,
    delivered: u64,
    lost: u64,
    flight: u32,
    ack_time: u64,
    send_span: u64,
    limited: bool,
}
#[derive(Clone)]
struct Adapter {
    model: Bbr,
    link: Link,
    origin: Instant,
    serial: u64,
    sent: BTreeMap<(Instant, u64), Snapshot>,
    retired: BTreeMap<(Instant, u64), Snapshot>,
    tracked_bytes: u64,
    last_delivery: u64,
    losses: u64,
    pending: u32,
    first_sent: u64,
    recovery_until: Option<Instant>,
}
impl Adapter {
    fn new(now: Instant, mtu: u16) -> Self {
        let mut link = Link {
            mtu: u32::from(mtu.max(1200)),
            cwnd: 10,
            seed: 0x92b79f35,
            ..Default::default()
        };
        let mut model = Bbr::new();
        model.init(&mut link);
        Self {
            model,
            link,
            origin: now,
            serial: 0,
            sent: BTreeMap::new(),
            retired: BTreeMap::new(),
            tracked_bytes: 0,
            last_delivery: 0,
            losses: 0,
            pending: 0,
            first_sent: 0,
            recovery_until: None,
        }
    }
    fn clock(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.origin).as_micros() as u64
    }
    fn remove(&mut self, key: (Instant, u64)) -> Option<Snapshot> {
        let sample = self.sent.remove(&key)?;
        self.tracked_bytes = self.tracked_bytes.saturating_sub(sample.bytes);
        self.link.flight = self.link.flight.saturating_sub(1);
        Some(sample)
    }
    fn take_exact(&mut self, sent: Instant, bytes: u64) -> Option<Snapshot> {
        let find = |map: &BTreeMap<(Instant, u64), Snapshot>| {
            map.range((sent, 0)..=(sent, u64::MAX))
                .find(|(_, s)| s.bytes == bytes)
                .map(|(&key, _)| key)
        };
        find(&self.retired)
            .and_then(|key| self.retired.remove(&key))
            .or_else(|| find(&self.sent).and_then(|key| self.remove(key)))
    }
    fn ack(&mut self, now: Instant, sent: Instant, bytes: u64, srtt: u32, min_rtt: u32) {
        let snapshot = self.take_exact(sent, bytes);
        let now_us = self.clock(now);
        let send_us = self.clock(sent);
        let t = &mut self.link;
        t.now = now_us;
        t.srtt = Some(srtt.max(1));
        t.min = Some(min_rtt.max(1));
        let us = now_us.saturating_sub(send_us).clamp(1, u64::from(u32::MAX)) as u32;
        t.delivered += 1;
        // MTU probes can yield an ACK without a matching on_sent.
        // Report the delivery without inventing a rate observation.
        let delivery = snapshot.and_then(|s| {
            let interval = now_us.saturating_sub(s.ack_time).max(s.send_span);
            Some(DeliveryRate {
                delivered: (t.delivered - s.delivered) as _,
                prior_delivered: s.delivered,
                interval_us: NonZeroU64::new(interval)?,
            })
        });
        self.first_sent = self.first_sent.max(send_us);
        self.last_delivery = now_us;
        let sample = RateSample {
            delivery,
            rtt_us: Some(us),
            newly_acked: 1,
            newly_lost: std::mem::take(&mut self.pending),
            lost: snapshot.map_or(0, |s| (self.losses - s.lost) as u32),
            prior_in_flight: t.flight.saturating_add(1),
            tx_in_flight: snapshot.map_or(0, |s| s.flight),
            // Quinn's current queue can already be empty by the time the ACK
            // arrives. The sample belongs to the original send interval.
            is_app_limited: snapshot.is_none_or(|s| s.limited),
            ..Default::default()
        };
        // Recovery ends only when data sent after the loss has been acknowledged.
        if self.recovery_until.is_some_and(|end| sent > end) {
            self.model.set_state(t, CongestionState::Open);
            t.state = CongestionState::Open;
            self.recovery_until = None;
        }
        self.model.update(t, &sample);
    }
}
impl Controller for Adapter {
    fn on_sent(&mut self, now: Instant, bytes: u64, pn: u64) {
        if bytes == 0 {
            return;
        }
        let now_us = self.clock(now);
        let t = &mut self.link;
        t.now = now_us;
        if t.flight == 0 {
            let idle = t.now.saturating_sub(self.last_delivery);
            if t.delivered != 0 && idle >= u64::from(t.srtt.unwrap_or(100_000)) {
                t.mark_app_limited_until(t.delivered + 1);
            }
            self.last_delivery = t.now;
            self.first_sent = t.now;
            self.model.cwnd_event(t, CwndEvent::TxStart);
        }
        t.flight = t.flight.saturating_add(1);
        self.serial = self.serial.wrapping_add(1);
        self.tracked_bytes = self.tracked_bytes.saturating_add(bytes);
        if self.tracked_bytes >= u64::from(t.cwnd.max(4)) * u64::from(t.mtu) || t.flight >= t.cwnd {
            t.cwnd_limited = true;
        }
        self.sent.insert(
            (now, self.serial),
            Snapshot {
                pn,
                bytes,
                delivered: t.delivered,
                lost: self.losses,
                flight: t.flight,
                ack_time: self.last_delivery,
                send_span: t.now.saturating_sub(self.first_sent),
                limited: t.is_app_limited(),
            },
        );
    }
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, _: bool, rtt: &RttEstimator) {
        if bytes > 0 {
            self.ack(
                now,
                sent,
                bytes,
                rtt.get().as_micros() as u32,
                rtt.min().as_micros() as u32,
            )
        }
    }
    fn on_end_acks(&mut self, _: Instant, bytes: u64, limited: bool, largest: Option<u64>) {
        // Pure ACK sends and discarded packet spaces do not yield on_ack.
        while self.tracked_bytes > bytes {
            let Some((&key, &s)) = self.sent.first_key_value() else {
                break;
            };
            if self.tracked_bytes - s.bytes < bytes {
                break;
            }
            self.remove(key);
            if bytes != 0 {
                self.retired.insert(key, s);
            }
        }
        // Subtracting excess bytes cannot identify pure ACKs. Preserve the
        // send snapshots through Quinn's three-packet reordering window.
        while let Some((_, s)) = self.retired.first_key_value() {
            if bytes != 0
                && self.retired.len() <= 4096
                && largest.is_none_or(|pn| pn.saturating_sub(s.pn) < 3)
            {
                break;
            }
            self.retired.pop_first();
        }
        // Quinn reports the queue state at ACK time. Mark future sends once
        // per batch, never the packets that produced this sample.
        let win = self.window();
        self.link.cwnd_limited = !limited || bytes >= win;
        if limited && bytes < win {
            self.link.limited = self.link.delivered + u64::from(self.link.flight.max(1))
        }
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        self.link.now = self.clock(now);
        if lost > 0 {
            // The last lost send time is known. Earlier packets in the same
            // loss event can only be estimated from the aggregate byte count.
            // Prefer a single exact loss over consuming unrelated sends with
            // the same timestamp (such as a smaller ACK-only datagram).
            let mut latest = self.take_exact(sent, lost);
            let mut remaining = if latest.is_some() { 0 } else { lost };
            let mut count = u32::from(latest.is_some());
            while remaining > 0 {
                let Some((&key, s)) = self.sent.range(..=(sent, u64::MAX)).next_back() else {
                    break;
                };
                if s.bytes > remaining {
                    break;
                }
                remaining = remaining.saturating_sub(s.bytes);
                let sample = self.remove(key);
                latest = latest.or(sample);
                count += 1;
            }
            let count = count
                .saturating_add(
                    remaining
                        .div_ceil(u64::from(self.link.mtu))
                        .min(u64::from(u32::MAX)) as u32,
                )
                .max(1);
            self.losses = self.losses.saturating_add(u64::from(count));
            self.pending = self.pending.saturating_add(count);
            let loss = latest.map(|s| LossSample {
                tx_in_flight: s.flight,
                lost: (self.losses - s.lost) as u32,
                packet_count: NonZeroU32::new(count).unwrap_or(NonZeroU32::MIN),
                is_app_limited: s.limited,
            });
            self.model.on_packet_lost(&mut self.link, loss);
        }
        if !persistent && self.recovery_until.is_some_and(|end| sent <= end) {
            return;
        }
        self.link.now = self.clock(now);
        let state = if persistent {
            CongestionState::Loss
        } else if lost == 0 {
            CongestionState::Cwr
        } else {
            CongestionState::Recovery
        };
        self.model.set_state(&mut self.link, state);
        self.link.state = state;
        self.recovery_until = Some(now);
        if persistent {
            self.link.set_cwnd(4)
        }
    }
    fn window(&self) -> u64 {
        u64::from(self.link.cwnd.max(4)) * u64::from(self.link.mtu)
    }
    fn initial_window(&self) -> u64 {
        10 * u64::from(self.link.mtu)
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.link.mtu = u32::from(mtu.max(1200))
    }
    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        // Informational only. Stock Quinn paces from its window and RTT.
        if let Some(rtt) = self.link.srtt {
            let floor = 4_000_000 * u64::from(self.link.mtu) / u64::from(rtt.max(1));
            metrics.pacing_rate = Some(self.link.rate.max(floor).saturating_mul(8));
        }
        metrics
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn same_timestamp_ack_probe_and_loss_match_by_size() {
        let start = Instant::now();
        let mut a = Adapter::new(start, 1350);
        for (pn, size) in [90, 134, 45].into_iter().enumerate() {
            a.on_sent(start, size, pn as u64);
        }
        let now = start + Duration::from_millis(25);
        // Quinn's MTU probes may share a timestamp but lack an on_sent callback.
        a.ack(now, start, 1401, 25_000, 25_000);
        assert_eq!(a.tracked_bytes, 269);
        a.ack(now, start, 134, 25_000, 25_000);
        assert_eq!(a.tracked_bytes, 135);
        a.on_congestion_event(now, start, false, 90);
        assert_eq!(a.tracked_bytes, 45);
        assert_eq!(a.losses, 1);
        assert_eq!(a.pending, 1);
        assert_eq!(a.link.delivered, 2);
    }

    #[test]
    fn ack_only_traffic_does_not_discard_an_older_delivery() {
        let start = Instant::now();
        let mut a = Adapter::new(start, 1350);
        a.on_sent(start, 90, 11);
        a.on_sent(start + Duration::from_millis(1), 45, 12);
        a.on_sent(start + Duration::from_millis(2), 45, 13);
        // A delayed ACK for packet 10 reports only the 90-byte datagram in flight.
        a.on_end_acks(start + Duration::from_millis(3), 90, false, Some(10));
        assert_eq!(a.retired[&(start, 1)].bytes, 90);
        a.ack(start + Duration::from_millis(25), start, 90, 25_000, 25_000);
        assert!(a.retired.is_empty());
        a.on_end_acks(start + Duration::from_millis(25), 0, false, Some(11));
        assert_eq!(a.link.delivered, 1);
        assert!(a.link.rate > 0);
        assert!(a.sent.is_empty());
        assert!(a.retired.is_empty());
    }
    #[test]
    fn busy_window_does_not_extend_idle_marker() {
        let start = Instant::now();
        let mut a = Adapter::new(start, 1350);
        a.on_end_acks(start, 0, true, None);
        assert!(a.link.is_app_limited());
        for pn in 0..12 {
            a.on_sent(start, 1350, pn);
        }
        let now = start + Duration::from_millis(25);
        a.ack(now, start, 1350, 25_000, 25_000);
        a.ack(now, start, 1350, 25_000, 25_000);
        a.on_end_acks(now, a.window(), true, Some(1));
        assert!(!a.link.is_app_limited());
    }

    #[test]
    fn single_startup_loss_does_not_cap_a_busy_path() {
        let start = Instant::now();
        let mut a = Adapter::new(start, 1350);
        a.on_sent(start, 90, 0);
        a.on_congestion_event(start + Duration::from_millis(25), start, false, 90);
        a.on_end_acks(start + Duration::from_millis(25), 0, true, None);
        let mut time = start + Duration::from_millis(100);
        let mut pn = 0;
        for _ in 0..20 {
            let count = a.link.cwnd.min(256);
            for _ in 0..count {
                pn += 1;
                a.on_sent(time, 1350, pn);
            }
            let sent = time;
            time += Duration::from_millis(25);
            for _ in 0..count {
                a.ack(time, sent, 1350, 25_000, 25_000);
            }
            a.on_end_acks(time, 0, false, Some(pn));
        }
        assert_eq!(a.losses, 1);
        assert_eq!(a.link.state, CongestionState::Open);
        assert!(!a.link.is_app_limited());
        // 22 Mbit/s at 25 ms has a bandwidth-delay product of 68,750 bytes.
        assert!(a.window() > 68_750, "cwnd {}", a.window());
    }

    #[test]
    fn batch_loss_idle_and_burst() {
        let start = Instant::now();
        let mut a = Adapter::new(start, 1350);
        for pn in 0..4 {
            a.on_sent(start, 92, pn)
        }
        assert_eq!(a.sent.len(), 4);
        a.on_congestion_event(start + Duration::from_millis(50), start, true, 92);
        assert_eq!(a.window(), 5400);
        for n in 2..=4 {
            a.ack(start + Duration::from_millis(60), start, 92, 60_000, 60_000);
            a.on_end_acks(start, (4 - n) * 92, true, None);
            assert_eq!(u64::from(a.link.flight), 4 - n);
        }
        assert_eq!(a.link.delivered, 3);
        assert!(a.sent.is_empty());
        let mut time = start + Duration::from_secs(8);
        for round in 0..500 {
            let burst = if round == 0 { 1 } else { a.link.cwnd.min(32) };
            for pn in 0..burst {
                a.on_sent(time, 1350, pn.into());
            }
            let sent = time;
            time += Duration::from_millis(60);
            for _ in 0..burst {
                a.ack(time, sent, 1350, 60_000, 60_000);
            }
            a.on_end_acks(time, 0, false, None);
            assert!(a.window() >= 5400);
            assert_eq!(a.link.flight, 0);
            assert!(a.metrics().pacing_rate.unwrap() >= 720_000);
        }
        assert_eq!(a.link.state, CongestionState::Open);
    }
    #[test]
    fn sparse_samples_remain_app_limited_after_idle() {
        let start = Instant::now();
        let mut a = Adapter::new(start, 1350);
        for pn in 0..10 {
            a.on_sent(start, 1350, pn);
        }
        let mut now = start + Duration::from_millis(25);
        for _ in 1..=10 {
            a.ack(now, start, 1350, 25_000, 25_000);
        }
        let baseline = a.link.rate;
        assert!(baseline > 0);
        for gap in [15, 9, 9, 9, 30, 60] {
            now += Duration::from_secs(gap);
            a.on_sent(now, 85, 0);
            assert!(a.sent[&(now, a.serial)].limited);
            a.ack(now + Duration::from_millis(28), now, 85, 26_000, 25_000);
            a.on_end_acks(now + Duration::from_millis(28), 0, true, None);
            assert!(a.link.rate > 0);
            assert!(a.sent.is_empty());
        }
    }
    #[test]
    fn safe_limits_after_mtu_change() {
        let mut a = Adapter::new(Instant::now(), 1200);
        a.link.cwnd = 0;
        a.link.srtt = Some(100_000);
        a.link.rate = 1;
        a.on_mtu_update(1500);
        assert!(a.initial_window() >= 6000);
        assert!(a.window() >= 6000);
        assert!(a.metrics().pacing_rate.unwrap() >= 480_000);
    }

    #[test]
    fn extreme_bbrv3_loss_reorder_mtu_and_idle_chaos() {
        let start = Instant::now();
        let mut a = Adapter::new(start, 1350);
        let mut t = start;
        let mut pn = 0u64;

        // 1. Heavy 50% packet loss bursts + MTU drops + out-of-order ACKs.
        for round in 0..40u64 {
            let mtu = match round % 4 {
                0 => 1350,
                1 => 1200,
                2 => 900,
                _ => 1450,
            };
            a.on_mtu_update(mtu);
            let mut batch = Vec::new();
            for _ in 0..32 {
                pn += 1;
                a.on_sent(t, u64::from(mtu), pn);
                batch.push((t, u64::from(mtu)));
            }
            // Zero-byte send must be safely ignored.
            a.on_sent(t, 0, pn + 1);
            t += Duration::from_millis(30);
            // Lose half the packets and ACK the other half in reverse (reordered) order.
            for (idx, &(sent, bytes)) in batch.iter().enumerate().rev() {
                if idx % 2 == 0 {
                    a.on_congestion_event(t, sent, idx % 6 == 0, bytes);
                } else {
                    a.ack(t, sent, bytes, 30_000, 20_000);
                }
            }
            a.on_end_acks(t, 0, round % 3 == 0, Some(pn));
            assert!(a.window() >= 4 * u64::from(a.link.mtu));
        }

        // 2. Multi-hour idle gap followed by clean recovery burst.
        t += Duration::from_secs(7200);
        a.on_mtu_update(1350);
        for _ in 0..25 {
            let count = a.link.cwnd.min(128);
            let sent = t;
            for _ in 0..count {
                pn += 1;
                a.on_sent(sent, 1350, pn);
            }
            t += Duration::from_millis(25);
            for _ in 0..count {
                a.ack(t, sent, 1350, 25_000, 20_000);
            }
            a.on_end_acks(t, 0, false, Some(pn));
        }
        assert_eq!(a.link.state, CongestionState::Open);
        assert!(a.window() > 50_000, "BBRv3 failed to recover cwnd after chaos: {}", a.window());
    }
}
