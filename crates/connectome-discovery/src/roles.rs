//! Role bits (spec §8.1): capability declarations in the announce.

/// Outbound-only node (behind NAT, on battery).
pub const ROLE_CLIENT: u8 = 1;
/// Accepts connections, forwards for others.
pub const ROLE_RELAY: u8 = 2;
/// Runs the discovery-server protocol.
pub const ROLE_DSRV: u8 = 4;

/// The valid bit mask: anything outside is a decode error (spec §7.2).
pub const ROLE_MASK: u8 = ROLE_CLIENT | ROLE_RELAY | ROLE_DSRV;

/// Announce role bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Roles(pub u8);

impl Roles {
    pub fn client() -> Self {
        Self(ROLE_CLIENT)
    }
    pub fn relay() -> Self {
        Self(ROLE_RELAY)
    }
    pub fn dsrv() -> Self {
        Self(ROLE_DSRV)
    }
    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
    /// Decode-time validation: undefined bits are a hard error.
    pub fn from_bits(b: u8) -> Option<Self> {
        if b & !ROLE_MASK != 0 {
            None
        } else {
            Some(Self(b))
        }
    }
}

impl core::ops::BitOr for Roles {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}
