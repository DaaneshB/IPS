//! Whether a match may lead to a block. A pure function of what is known
//! about the packet, so the rules of engagement can be read, and tested, in
//! one place. The threshold is applied by the caller to `Count` alone:
//! nothing else may advance it.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Logged and sent to the SIEM, never blocked, never counted.
    Allowlisted,
    /// Alert mode, a packet that is not TCP with ACK, or only alert-only rules.
    AlertOnly,
    /// One tick of the threshold for this source; blocked when it is reached.
    Count,
}

pub fn decide(block_mode: bool, allowlisted: bool, countable: bool, may_block: bool) -> Decision {
    if allowlisted {
        Decision::Allowlisted
    } else if block_mode && countable && may_block {
        Decision::Count
    } else {
        Decision::AlertOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_whole_table() {
        for n in 0..16u8 {
            let [mode, allowed, proven, rule] = [n & 1, n & 2, n & 4, n & 8].map(|b| b != 0);
            let want = match (mode, allowed, proven, rule) {
                (_, true, _, _) => Decision::Allowlisted,
                (true, false, true, true) => Decision::Count,
                _ => Decision::AlertOnly,
            };
            assert_eq!(decide(mode, allowed, proven, rule), want, "{n:04b}");
        }
    }
}
