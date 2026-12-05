//! Adaptive audio jitter buffer with volume scaling, soft-clipping limiter, and lip-sync offset.

use std::collections::VecDeque;
use crate::AudioBufferPreset;

pub const DEFAULT_SAMPLE_RATE: u32 = 48000;
pub const STEREO_CHANNELS: usize = 2;
pub const MIN_LIP_SYNC_OFFSET_MS: i32 = -250;
pub const MAX_LIP_SYNC_OFFSET_MS: i32 = 250;

/// Adaptive audio ring buffer designed for low-latency WASAPI rendering.
pub struct AdaptiveAudioBuffer {
    queue: VecDeque<i16>,
    preset: AudioBufferPreset,
    sample_rate: u32,
    channels: usize,
    volume_percent: u32,
    lip_sync_offset_ms: i32,
    underrun_count: u64,
    overrun_drop_count: u64,
    last_sample_left: i16,
    last_sample_right: i16,
}

impl AdaptiveAudioBuffer {
    /// Initialize a new audio buffer with the given latency preset.
    pub fn new(preset: AudioBufferPreset) -> Self {
        Self {
            queue: VecDeque::with_capacity(48000),
            preset,
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: STEREO_CHANNELS,
            volume_percent: 100,
            lip_sync_offset_ms: 0,
            underrun_count: 0,
            overrun_drop_count: 0,
            last_sample_left: 0,
            last_sample_right: 0,
        }
    }

    /// Set latency preset (Low: 30ms, Normal: 60ms, High: 120ms).
    pub fn set_preset(&mut self, preset: AudioBufferPreset) {
        self.preset = preset;
    }

    pub fn preset(&self) -> AudioBufferPreset {
        self.preset
    }

    /// Set volume scaling percentage (0% to 200%).
    pub fn set_volume(&mut self, percent: u32) {
        self.volume_percent = percent.min(200);
    }

    pub fn volume(&self) -> u32 {
        self.volume_percent
    }

    /// Set lip-sync offset in milliseconds (clamped to [-250, +250]).
    pub fn set_lip_sync_offset_ms(&mut self, offset_ms: i32) {
        self.lip_sync_offset_ms = offset_ms.clamp(MIN_LIP_SYNC_OFFSET_MS, MAX_LIP_SYNC_OFFSET_MS);
    }

    pub fn lip_sync_offset_ms(&self) -> i32 {
        self.lip_sync_offset_ms
    }

    /// Target buffer capacity in samples (frames * channels) based on preset and lip-sync offset.
    pub fn target_samples(&self) -> usize {
        let base_ms = self.preset.latency_ms() as i32;
        let effective_ms = (base_ms + self.lip_sync_offset_ms).max(10) as u32;
        let frames = (self.sample_rate * effective_ms) / 1000;
        (frames as usize) * self.channels
    }

    /// Maximum capacity before dropping overrun frames (3x target or at least 200ms).
    pub fn max_capacity_samples(&self) -> usize {
        let min_max_frames = (self.sample_rate * 200) / 1000;
        let min_max_samples = (min_max_frames as usize) * self.channels;
        (self.target_samples() * 3).max(min_max_samples)
    }

    /// Push newly decoded PCM samples into the buffer.
    /// Handles overrun protection by dropping oldest samples if limit exceeded.
    pub fn push_samples(&mut self, samples: &[i16]) {
        if samples.is_empty() {
            return;
        }

        let max_cap = self.max_capacity_samples();
        let ch = self.channels.max(1);
        if samples.len() >= max_cap {
            let dropped = self.queue.len() + (samples.len() - max_cap);
            self.queue.clear();
            let keep_len = (max_cap / ch) * ch;
            let start = samples.len() - keep_len;
            self.queue.extend(samples[start..].iter().copied());
            self.overrun_drop_count += (dropped / ch) as u64;
            return;
        }

        let new_total = self.queue.len().saturating_add(samples.len());
        if new_total > max_cap {
            let drop_count = new_total - max_cap;
            let aligned_drop = ((drop_count + ch - 1) / ch) * ch;
            let actual_drop = aligned_drop.min(self.queue.len());
            if actual_drop > 0 {
                self.queue.drain(..actual_drop);
                self.overrun_drop_count += (actual_drop / ch) as u64;
            }
        }

        self.queue.extend(samples.iter().copied());
        if self.queue.len() > max_cap {
            let excess = self.queue.len() - max_cap;
            self.queue.drain(..excess);
        }
    }

    /// Pull audio samples into a caller-reusable buffer using contiguous slice copies,
    /// applying volume gain, soft-clipping limiter, and exact-length underrun comfort silence.
    pub fn pull_samples_into(&mut self, requested_count: usize, out: &mut Vec<i16>) {
        out.clear();
        if requested_count == 0 {
            return;
        }
        if out.capacity() < requested_count {
            out.reserve(requested_count - out.len());
        }

        let available = self.queue.len();
        let take = available.min(requested_count);
        if take > 0 {
            let (s1, s2) = self.queue.as_slices();
            let take1 = take.min(s1.len());
            let take2 = take - take1;
            if self.volume_percent == 100 {
                out.extend_from_slice(&s1[..take1]);
                if take2 > 0 {
                    out.extend_from_slice(&s2[..take2]);
                }
            } else if self.volume_percent == 0 {
                out.resize(take, 0);
            } else {
                for &s in &s1[..take1] {
                    out.push(self.apply_gain_and_limiter(s));
                }
                for &s in &s2[..take2] {
                    out.push(self.apply_gain_and_limiter(s));
                }
            }
            self.queue.drain(..take);
        }

        if available >= requested_count {
            if out.len() >= 2 {
                self.last_sample_left = out[out.len() - 2];
                self.last_sample_right = out[out.len() - 1];
            } else if out.len() == 1 {
                self.last_sample_left = out[0];
            }
        } else {
            self.underrun_count += 1;
            let missing = requested_count - take;
            let fade_pairs = (16.min(missing)) / 2;
            let cur_l = self.last_sample_left as f32;
            let cur_r = self.last_sample_right as f32;

            for k in 1..=fade_pairs {
                let factor = 1.0 - (k as f32 / fade_pairs as f32);
                out.push((cur_l * factor) as i16);
                out.push((cur_r * factor) as i16);
            }
            if out.len() < requested_count {
                out.resize(requested_count, 0);
            }

            self.last_sample_left = 0;
            self.last_sample_right = 0;
        }
    }

    /// Pull audio samples for WASAPI rendering, applying volume gain, soft-clipping limiter,
    /// and underrun comfort silence with fade-out.
    pub fn pull_samples(&mut self, requested_count: usize) -> Vec<i16> {
        let mut out = Vec::with_capacity(requested_count);
        self.pull_samples_into(requested_count, &mut out);
        out
    }

    /// Apply linear volume scaling or hyperbolic tangent soft-clipping limiter above 100%.
    fn apply_gain_and_limiter(&self, sample: i16) -> i16 {
        if self.volume_percent == 0 {
            return 0;
        }

        let gain = self.volume_percent as f32 / 100.0;
        let val = sample as f32 * gain;

        if self.volume_percent <= 100 {
            val.clamp(-32768.0, 32767.0) as i16
        } else {
            // Soft-clipping saturation function to prevent digital harsh distortion
            let norm = val / 32768.0;
            let sat = norm / (1.0 + norm.abs());
            (sat * 32767.0).clamp(-32768.0, 32767.0) as i16
        }
    }

    /// Number of samples currently queued in buffer.
    pub fn available_samples(&self) -> usize {
        self.queue.len()
    }

    /// Total count of buffer underrun occurrences.
    pub fn underrun_count(&self) -> u64 {
        self.underrun_count
    }

    /// Total count of frames dropped due to buffer overrun.
    pub fn overrun_drop_count(&self) -> u64 {
        self.overrun_drop_count
    }

    /// Clear all audio samples and reset underrun/overrun metrics.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.underrun_count = 0;
        self.overrun_drop_count = 0;
        self.last_sample_left = 0;
        self.last_sample_right = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_push_and_pull_basic() {
        let mut buf = AdaptiveAudioBuffer::new(AudioBufferPreset::Normal);
        let samples = vec![1000, -1000, 2000, -2000];
        buf.push_samples(&samples);
        assert_eq!(buf.available_samples(), 4);

        let pulled = buf.pull_samples(4);
        assert_eq!(pulled, samples);
        assert_eq!(buf.available_samples(), 0);
        assert_eq!(buf.underrun_count(), 0);
    }

    #[test]
    fn test_volume_scaling_and_limiter() {
        let mut buf = AdaptiveAudioBuffer::new(AudioBufferPreset::Low);

        // Mute (0%)
        buf.set_volume(0);
        buf.push_samples(&[10000, -10000]);
        let pulled = buf.pull_samples(2);
        assert_eq!(pulled, vec![0, 0]);

        // Normal (100%)
        buf.set_volume(100);
        buf.push_samples(&[10000, -10000]);
        let pulled = buf.pull_samples(2);
        assert_eq!(pulled, vec![10000, -10000]);

        // Boost (150%) with soft-clipping limiter (should not overflow i16 range)
        buf.set_volume(150);
        buf.push_samples(&[30000, -30000]);
        let pulled = buf.pull_samples(2);
        assert!(pulled[0] > 0 && pulled[0] < 32767);
        assert!(pulled[1] < 0 && pulled[1] > -32768);
    }

    #[test]
    fn test_underrun_handling_and_comfort_silence() {
        let mut buf = AdaptiveAudioBuffer::new(AudioBufferPreset::Low);
        buf.push_samples(&[500, -500]);

        // Request 6 samples when only 2 are available
        let pulled = buf.pull_samples(6);
        assert_eq!(pulled.len(), 6);
        assert_eq!(buf.underrun_count(), 1);
        // The last samples should fade to silence / 0
        assert_eq!(pulled[pulled.len() - 1], 0);
    }

    #[test]
    fn test_lip_sync_offset_clamp() {
        let mut buf = AdaptiveAudioBuffer::new(AudioBufferPreset::Normal);
        buf.set_lip_sync_offset_ms(500);
        assert_eq!(buf.lip_sync_offset_ms(), MAX_LIP_SYNC_OFFSET_MS);

        buf.set_lip_sync_offset_ms(-400);
        assert_eq!(buf.lip_sync_offset_ms(), MIN_LIP_SYNC_OFFSET_MS);
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn usize_in(&mut self, lo: usize, hi: usize) -> usize {
            lo + (self.next_u64() as usize) % (hi - lo + 1)
        }
        fn i16_val(&mut self) -> i16 {
            self.next_u64() as i16
        }
    }

    /// Property A1 (Counterexample #1): pull_samples(n) ALWAYS returns exact length `n`
    /// for all odd/even/zero/underrun/overrun counts, never panics, and matches `pull_samples_into`.
    #[test]
    fn prop_audio_pull_exact_length_and_into_parity() {
        let mut rng = SplitMix64(0xA1D1_0001_2026_0001);
        let presets = [
            AudioBufferPreset::Low,
            AudioBufferPreset::Normal,
            AudioBufferPreset::High,
        ];
        for case in 0..500 {
            let preset = presets[case % presets.len()];
            let mut a = AdaptiveAudioBuffer::new(preset);
            let mut b = AdaptiveAudioBuffer::new(preset);
            let vol = if (rng.next_u64() & 3) == 0 {
                0
            } else {
                (rng.next_u64() % 201) as u32
            };
            a.set_volume(vol);
            b.set_volume(vol);

            let push_len = match case % 7 {
                0 => 0,
                1 => 1,
                2 => 3,
                3 => rng.usize_in(0, 64),
                _ => rng.usize_in(0, 4096),
            };
            let mut input = Vec::with_capacity(push_len);
            for _ in 0..push_len {
                input.push(rng.i16_val());
            }
            a.push_samples(&input);
            b.push_samples(&input);

            let req = match case % 6 {
                0 => 0,
                1 => 1,
                2 => 3,
                3 => 5,
                _ => rng.usize_in(0, 2048),
            };
            let out_a = a.pull_samples(req);
            let mut out_b = Vec::new();
            b.pull_samples_into(req, &mut out_b);
            assert_eq!(out_a.len(), req, "case={case} push={push_len} req={req}");
            assert_eq!(out_a, out_b, "pull_samples vs pull_samples_into mismatch at case={case}");
            if vol == 0 {
                assert!(out_a.iter().all(|&s| s == 0), "zero-vol leaked non-zero sample");
            }
        }
    }

    /// Property A2 (Counterexample #2): push_samples NEVER panics on oversized bursts (> max_capacity)
    /// and ALWAYS maintains `available_samples() <= max_capacity_samples`.
    #[test]
    fn prop_audio_push_overrun_capacity_invariant() {
        let mut rng = SplitMix64(0xA1D1_0002_2026_0002);
        let presets = [
            AudioBufferPreset::Low,
            AudioBufferPreset::Normal,
            AudioBufferPreset::High,
        ];
        for case in 0..300 {
            let preset = presets[case % presets.len()];
            let mut buf = AdaptiveAudioBuffer::new(preset);
            let max_cap = buf.max_capacity_samples();
            // Push up to 2.5x max_capacity in a single burst and across multiple bursts
            let burst_len = if case % 3 == 0 {
                max_cap + rng.usize_in(1, max_cap + 7)
            } else {
                rng.usize_in(0, max_cap / 2 + 13)
            };
            let samples: Vec<i16> = (0..burst_len).map(|_| rng.i16_val()).collect();
            buf.push_samples(&samples);
            assert!(
                buf.available_samples() <= max_cap,
                "case={case} available={} > max_cap={max_cap}",
                buf.available_samples()
            );
            // Second burst to stress incremental eviction
            let burst2: Vec<i16> = (0..rng.usize_in(1, 5000)).map(|_| rng.i16_val()).collect();
            buf.push_samples(&burst2);
            assert!(buf.available_samples() <= max_cap);
        }
    }

    /// Property A3 (Bug #14): Soft-clipping limiter keeps all samples strictly bounded and monotonic in sign.
    #[test]
    fn prop_audio_limiter_boundedness() {
        let mut rng = SplitMix64(0xA1D1_0003_2026_0003);
        let mut buf = AdaptiveAudioBuffer::new(AudioBufferPreset::Low);
        for case in 0..400 {
            buf.clear();
            let vol = (rng.next_u64() % 201) as u32;
            buf.set_volume(vol);
            let samples: Vec<i16> = (0..64).map(|_| rng.i16_val()).collect();
            buf.push_samples(&samples);
            let pulled = buf.pull_samples(64);
            assert_eq!(pulled.len(), 64);
            for (&orig, &out) in samples.iter().zip(pulled.iter()) {
                assert!(
                    out >= -32767,
                    "case={case} vol={vol} orig={orig} out={out} exceeded safe range"
                );
                if vol > 0 && orig > 0 {
                    assert!(out >= 0, "sign flip on positive sample: orig={orig} out={out}");
                } else if vol > 0 && orig < 0 {
                    assert!(out <= 0, "sign flip on negative sample: orig={orig} out={out}");
                }
            }
        }
    }

    #[test]
    #[ignore]
    fn bench_jitter_buffer_pull_slice_vs_pop_front() {
        use std::hint::black_box;
        use std::time::Instant;

        const CHUNK: usize = 960; // 10ms stereo 48kHz
        const ITERS: usize = 20_000;
        let payload: Vec<i16> = (0..CHUNK).map(|i| ((i * 37) % 10000) as i16).collect();

        // Baseline: pop_front + fresh Vec per pull (old implementation)
        let mut q_old: VecDeque<i16> = VecDeque::with_capacity(CHUNK * 4);
        let t0 = Instant::now();
        let mut acc_old: i64 = 0;
        for _ in 0..ITERS {
            q_old.extend(payload.iter().copied());
            let mut out = Vec::with_capacity(CHUNK);
            for _ in 0..CHUNK {
                out.push(q_old.pop_front().unwrap_or(0));
            }
            acc_old = acc_old.wrapping_add(black_box(out[0]) as i64);
        }
        let old_ns = t0.elapsed().as_nanos();

        // Optimized: AdaptiveAudioBuffer::pull_samples_into (slice copy + drain + buffer reuse)
        let mut buf = AdaptiveAudioBuffer::new(AudioBufferPreset::Normal);
        let mut scratch = Vec::with_capacity(CHUNK);
        let t1 = Instant::now();
        let mut acc_new: i64 = 0;
        for _ in 0..ITERS {
            buf.push_samples(&payload);
            buf.pull_samples_into(CHUNK, &mut scratch);
            acc_new = acc_new.wrapping_add(black_box(scratch[0]) as i64);
        }
        let new_ns = t1.elapsed().as_nanos();
        assert_eq!(acc_old, acc_new);
        println!(
            "BENCH jitter_buffer_pull ({ITERS} x {CHUNK} samples): old={:.2}ms new={:.2}ms speedup={:.2}x",
            old_ns as f64 / 1e6,
            new_ns as f64 / 1e6,
            old_ns as f64 / new_ns.max(1) as f64
        );
    }
}
