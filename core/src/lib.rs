//! MyPass local review5. Trusted private application only.
mod crypto;
mod storage;
mod model;
mod history;
mod engine;
mod wire;
mod actor;
mod totp;
mod supplemental;
pub mod mypass_local_v2;

use model::Item;
use zeroize::Zeroizing;
type Id = [u8; 16];
type Secret = Zeroizing<Vec<u8>>;
type Result<T> = std::result::Result<T, Error>;

#[repr(i32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Error {
    Invalid = -1, Authentication = -2, Unavailable = -3, Io = -4,
    TooLarge = -5, Conflict = -6, Uncertain = -7, Random = -8,
    Locked = -9, Missing = -10, Clock = -11, Resource = -12,
    Canceled = -13, Busy = -14, Closed = -15, TooLate = -16, StaleItem = -17,
}

fn token() -> Result<Id> {
    let id = crypto::random::<16>()?;
    if id == [0;16] { Err(Error::Random) } else { Ok(id) }
}

#[cfg(feature = "centeral")]
mod sync;
#[cfg(feature = "centeral")]
pub use sync::{sync_stdio,mobile_stdio};
#[cfg(all(feature = "centeral", target_os = "linux"))]
pub use sync::remote_vault;
