//! RFC 6238 code-only operation. No clock override crosses the local API.
use crate::{Error, Item, Result, Secret};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy)]
pub(crate) struct Window {
    pub start: u64,
    pub end: u64,
}

impl Window {
    pub(crate) fn valid_now(self) -> Result<()> {
        self.valid_at(wall_seconds(SystemTime::now())?)
    }

    fn valid_at(self, secs: u64) -> Result<()> {
        if secs >= self.start && secs < self.end { Ok(()) } else { Err(Error::TooLate) }
    }
}

fn wall_seconds(now: SystemTime) -> Result<u64> {
    now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).map_err(|_| Error::Clock)
}

fn truncate(mac: &[u8]) -> u32 {
    let offset = (mac[mac.len()-1] & 0x0f) as usize;
    u32::from_be_bytes(mac[offset..offset+4].try_into().unwrap()) & 0x7fff_ffff
}

// No heap-backed plaintext key allocation. The decoder writes into
// zeroizing storage, including on errors. Hash state, digest output and
// digest-backed block buffers have zeroize enabled. This is not a promise that
// all upstream HMAC temporaries, compiler spills or registers can be scrubbed.
fn generate(item: &Item, seconds: u64) -> Result<(Secret, Window)> {
    item.validate()?;
    let Item::Totp { secret_base32, algorithm, digits, period, .. } = item else {
        return Err(Error::Unavailable);
    };
    let mut key = Zeroizing::new([0u8; 128]);
    let size = BASE32_NOPAD.decode_len(secret_base32.len()).map_err(|_| Error::Invalid)?;
    if !(10..=128).contains(&size) { return Err(Error::Invalid); }
    let written = BASE32_NOPAD.decode_mut(secret_base32.as_bytes(), &mut key[..size])
        .map_err(|_| Error::Invalid)?;
    if written != size { return Err(Error::Invalid); }
    let period = u64::from(*period);
    let counter = seconds / period;
    let start = counter * period;
    let end = start.checked_add(period).ok_or(Error::Clock)?;
    let input = counter.to_be_bytes();
    macro_rules! compute {
        ($hash:ty) => {{
            let mut mac = <Hmac<$hash> as KeyInit>::new_from_slice(&key[..size])
                .map_err(|_| Error::Invalid)?;
            mac.update(&input);
            // Borrow the MAC result; digest's zeroize-enabled CtOutput
            // wipes it on drop, without another full digest copy.
            let output = mac.finalize();
            truncate(output.as_bytes())
        }};
    }
    let mut number = match algorithm.as_str() {
        "SHA1" => compute!(Sha1),
        "SHA256" => compute!(Sha256),
        "SHA512" => compute!(Sha512),
        _ => return Err(Error::Invalid),
    } % 10u32.pow(u32::from(*digits));

    // Fixed header: Unix start/end (u64 LE), digit count, ASCII code.
    // No metadata, seed, derived key or full digest escapes this operation.
    let mut result = Zeroizing::new(vec![0; 17 + usize::from(*digits)]);
    result[..8].copy_from_slice(&start.to_le_bytes());
    result[8..16].copy_from_slice(&end.to_le_bytes());
    result[16] = *digits;
    for digit in result[17..].iter_mut().rev() {
        *digit = b'0' + (number % 10) as u8;
        number /= 10;
    }
    number.zeroize();
    Ok((result, Window { start, end }))
}

pub(crate) fn current(item: &Item) -> Result<(Secret, Window)> {
    let now = wall_seconds(SystemTime::now())?;
    if let Item::Login { totp: Some(raw), .. } = item {
        return generate(&crate::portable_local::setup(raw)?, now);
    }
    generate(item, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn fixture(key: &str, algorithm: &str, digits: u8) -> Item {
        Item::Totp {title:"fixture".into(), issuer:"RFC 6238".into(),
            account:"synthetic".into(), secret_base32: BASE32_NOPAD.encode(key.as_bytes()),
            algorithm:algorithm.into(), digits, period:30}
    }
    #[test]
    fn appendix_b_all_18_vectors() {
        let tests = [
            (59, ["94287082","46119246","90693936"]),
            (1111111109, ["07081804","68084774","25091201"]),
            (1111111111, ["14050471","67062674","99943326"]),
            (1234567890, ["89005924","91819424","93441116"]),
            (2000000000, ["69279037","90698825","38618901"]),
            (20000000000, ["65353130","77737706","47863826"]),
        ];
        let items = [
            fixture("12345678901234567890","SHA1",8),
            fixture("12345678901234567890123456789012","SHA256",8),
            fixture("1234567890123456789012345678901234567890123456789012345678901234","SHA512",8),
        ];
        for (time, expected) in tests {
            for (item, code) in items.iter().zip(expected) {
                let (reply, window) = generate(item,time).unwrap();
                assert_eq!(&reply[17..],code.as_bytes());
                assert_eq!(reply[16],8);
                assert!(window.start <= time && time < window.end);
                assert_eq!(window.end-window.start,30);
            }
        }
    }
    #[test]
    fn rollover_six_digits_and_pre_epoch() {
        let item = fixture("12345678901234567890","SHA1",6);
        let (a, aw) = generate(&item,59).unwrap();
        let (b, bw) = generate(&item,60).unwrap();
        assert_eq!(&a[17..],b"287082");
        assert_ne!(&a[17..],&b[17..]);
        assert_eq!(aw.end,bw.start);
        assert_eq!(aw.valid_at(59),Ok(()));
        assert_eq!(aw.valid_at(60),Err(Error::TooLate));
        assert_eq!(aw.valid_at(29),Err(Error::TooLate));
        assert_eq!(bw.valid_at(60),Ok(()));
        assert_eq!(wall_seconds(UNIX_EPOCH-Duration::from_secs(1)),Err(Error::Clock));
        assert!(matches!(generate(&item,u64::MAX),Err(Error::Clock)));
    }
}
