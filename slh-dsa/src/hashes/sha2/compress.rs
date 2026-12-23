//! The SHA-256 compression function, on the RISC Zero SHA-256 accelerator inside its zkVM.

/// A 64-byte SHA-256 message block.
#[repr(C, align(4))]
pub(super) struct Block(pub(super) [u8; 64]);

/// SHA-256 chaining value.
///
/// Inside the RISC Zero zkVM each word holds the big-endian bytes of the FIPS 180-4 word, as the
/// accelerator reads and writes them; elsewhere it holds the word itself.
#[derive(Clone, Copy, Debug)]
pub(super) struct State([u32; 8]);

/// SHA-256 initial hash value (FIPS 180-4, section 5.3.3).
const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[cfg(all(target_os = "zkvm", target_vendor = "risc0"))]
impl State {
    pub(super) const IV: Self = {
        let mut words = IV;
        let mut i = 0;
        while i < 8 {
            words[i] = u32::from_ne_bytes(words[i].to_be_bytes());
            i += 1;
        }
        Self(words)
    };

    pub(super) fn compress(&mut self, block: &Block) {
        let state = core::ptr::addr_of_mut!(self.0);
        let block = core::ptr::from_ref(block).cast::<[u32; 8]>();
        // SAFETY: `State` and `Block` are 4-byte aligned, `block` spans two 32-byte halves, and
        // the accelerator allows the input and output states to alias.
        unsafe {
            risc0_zkvm_platform::syscall::sys_sha_compress(state, state, block, block.add(1));
        }
    }

    pub(super) fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.0) {
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        out
    }
}

#[cfg(not(all(target_os = "zkvm", target_vendor = "risc0")))]
impl State {
    pub(super) const IV: Self = Self(IV);

    pub(super) fn compress(&mut self, block: &Block) {
        sha2::block_api::compress256(&mut self.0, &[block.0]);
    }

    pub(super) fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.0) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// SHA-256 over a message whose first 64-byte block is already compressed into a midstate.
pub(super) struct Hasher {
    state: State,
    block: Block,
    buffered: usize,
    len: u64,
}

impl Hasher {
    /// Continues from `midstate`, the chaining value after one 64-byte block.
    pub(super) fn from_midstate(midstate: State) -> Self {
        Self {
            state: midstate,
            block: Block([0; 64]),
            buffered: 0,
            len: 64,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.len += data.len() as u64;
        while !data.is_empty() {
            let take = data.len().min(64 - self.buffered);
            self.block.0[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                self.state.compress(&self.block);
                self.buffered = 0;
            }
        }
    }

    pub(super) fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.len * 8;
        self.block.0[self.buffered] = 0x80;
        self.block.0[self.buffered + 1..].fill(0);
        if self.buffered >= 56 {
            self.state.compress(&self.block);
            self.block.0 = [0; 64];
        }
        self.block.0[56..].copy_from_slice(&bit_len.to_be_bytes());
        self.state.compress(&self.block);
        self.state.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::{Block, Hasher, State};
    use sha2::{Digest, Sha256};

    #[test]
    fn hasher_matches_sha256_after_a_midstate() {
        let prefix = [0xa5u8; 64];
        let mut midstate = State::IV;
        midstate.compress(&Block(prefix));
        let data: [u8; 200] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        for len in 0..=data.len() {
            let mut hasher = Hasher::from_midstate(midstate);
            let (a, b) = data[..len].split_at(len / 3);
            hasher.update(a);
            hasher.update(b);
            let expected = Sha256::new()
                .chain_update(prefix)
                .chain_update(&data[..len])
                .finalize();
            assert_eq!(hasher.finalize(), expected[..], "length {len}");
        }
    }
}
