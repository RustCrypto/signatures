use sha2::{Digest, Sha256, Sha512};
use shake::{
    Shake128, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroize;

use crate::error::{Error, XmssResult};
use crate::hash_address::set_key_and_mask;
use crate::params::{XMSS_SHA2, XMSS_SHAKE128, XMSS_SHAKE256, XmssParams};
use crate::utils::ull_to_bytes;

const XMSS_HASH_PADDING_F: u64 = 0;
const XMSS_HASH_PADDING_H: u64 = 1;
const XMSS_HASH_PADDING_HASH: u64 = 2;
const XMSS_HASH_PADDING_PRF: u64 = 3;
const XMSS_HASH_PADDING_PRF_KEYGEN: u64 = 4;

pub(crate) fn addr_to_bytes(bytes: &mut [u8], addr: &[u32; 8]) {
    for i in 0..8 {
        ull_to_bytes(&mut bytes[i * 4..i * 4 + 4], addr[i] as u64);
    }
}

/// SHA-256 initial hash value (FIPS 180-4, section 5.3.3).
const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// The public seed `PUB_SEED`, along with any precomputation over it used by the
/// tree hash functions.
pub(crate) struct PubSeed<'a> {
    bytes: &'a [u8],
    /// For SHA-256 with n = 32, the SHA-256 chaining value after compressing the
    /// first block `toByte(3, 32) || PUB_SEED` of every `PRF(PUB_SEED, ADRS)` call
    /// made by `thash_f` and `thash_h`.
    sha256_prf_midstate: Option<[u32; 8]>,
}

impl<'a> PubSeed<'a> {
    pub(crate) fn new(params: &XmssParams, bytes: &'a [u8]) -> Self {
        let sha256_prf_midstate =
            (params.func == XMSS_SHA2 && params.n == 32 && params.padding_len == 32).then(|| {
                let mut block = [0u8; 64];
                ull_to_bytes(&mut block[..32], XMSS_HASH_PADDING_PRF);
                block[32..].copy_from_slice(&bytes[..32]);
                let mut state = SHA256_IV;
                sha2::block_api::compress256(&mut state, &[block]);
                state
            });
        Self {
            bytes,
            sha256_prf_midstate,
        }
    }

    pub(crate) fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// Writes the SHA-256 output for chaining value `state` into `out[..32]`.
fn sha256_state_to_bytes(out: &mut [u8], state: &[u32; 8]) {
    let (chunks, _) = out[..32].as_chunks_mut::<4>();
    for (chunk, word) in chunks.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
}

/// Computes `PRF(PUB_SEED, ADRS)` for SHA-256 with n = 32, given `midstate` from
/// [`PubSeed`]. The 32-byte address plus the SHA-256 padding for the 96-byte
/// message fills the second block, which is compressed directly.
fn sha256_prf_pub(midstate: &[u32; 8], addr: &[u32; 8]) -> [u32; 8] {
    // Message: toByte(3, 32) || PUB_SEED || ADRS
    const MSG_BITS: u64 = 96 * 8;
    let mut block = [0u8; 64];
    addr_to_bytes(&mut block[..32], addr);
    block[32] = 0x80;
    block[56..].copy_from_slice(&MSG_BITS.to_be_bytes());

    let mut state = *midstate;
    sha2::block_api::compress256(&mut state, &[block]);
    state
}

/// `thash_h` for SHA-256 with n = 32, invoking the compression function directly.
fn sha256_thash_h(midstate: &[u32; 8], out: &mut [u8], input: &[u8], addr: &mut [u32; 8]) {
    // Message: toByte(1, 32) || KEY || ((LEFT || RIGHT) XOR (BM_0 || BM_1))
    const MSG_BITS: u64 = 128 * 8;
    let mut blocks = [[0u8; 64]; 3];

    set_key_and_mask(addr, 0);
    let key = sha256_prf_pub(midstate, addr);
    set_key_and_mask(addr, 1);
    let bm_0 = sha256_prf_pub(midstate, addr);
    set_key_and_mask(addr, 2);
    let bm_1 = sha256_prf_pub(midstate, addr);

    ull_to_bytes(&mut blocks[0][..32], XMSS_HASH_PADDING_H);
    sha256_state_to_bytes(&mut blocks[0][32..], &key);

    let mut bitmask = [0u8; 64];
    sha256_state_to_bytes(&mut bitmask[..32], &bm_0);
    sha256_state_to_bytes(&mut bitmask[32..], &bm_1);
    for ((b, i), m) in blocks[1].iter_mut().zip(&input[..64]).zip(&bitmask) {
        *b = i ^ m;
    }

    blocks[2][0] = 0x80;
    blocks[2][56..].copy_from_slice(&MSG_BITS.to_be_bytes());

    let mut state = SHA256_IV;
    sha2::block_api::compress256(&mut state, &blocks);
    sha256_state_to_bytes(out, &state);
}

/// `thash_f` for SHA-256 with n = 32, invoking the compression function directly.
fn sha256_thash_f(midstate: &[u32; 8], out: &mut [u8], input: &[u8], addr: &mut [u32; 8]) {
    // Message: toByte(0, 32) || KEY || (M XOR BM)
    const MSG_BITS: u64 = 96 * 8;
    let mut blocks = [[0u8; 64]; 2];

    set_key_and_mask(addr, 0);
    let key = sha256_prf_pub(midstate, addr);
    set_key_and_mask(addr, 1);
    let bm = sha256_prf_pub(midstate, addr);

    ull_to_bytes(&mut blocks[0][..32], XMSS_HASH_PADDING_F);
    sha256_state_to_bytes(&mut blocks[0][32..], &key);

    let mut bitmask = [0u8; 32];
    sha256_state_to_bytes(&mut bitmask, &bm);
    for ((b, i), m) in blocks[1][..32].iter_mut().zip(&input[..32]).zip(&bitmask) {
        *b = i ^ m;
    }
    blocks[1][32] = 0x80;
    blocks[1][56..].copy_from_slice(&MSG_BITS.to_be_bytes());

    let mut state = SHA256_IV;
    sha2::block_api::compress256(&mut state, &blocks);
    sha256_state_to_bytes(out, &state);
}

fn core_hash(params: &XmssParams, out: &mut [u8], input: &[u8]) -> XmssResult<()> {
    if params.n == 24 && params.func == XMSS_SHA2 {
        let result = Sha256::digest(input);
        out[..24].copy_from_slice(&result[..24]);
    } else if params.n == 24 && params.func == XMSS_SHAKE256 {
        let mut hasher = Shake256::default();
        hasher.update(input);
        let mut reader = hasher.finalize_xof();
        reader.read(&mut out[..24]);
    } else if params.n == 32 && params.func == XMSS_SHA2 {
        let result = Sha256::digest(input);
        out[..32].copy_from_slice(&result);
    } else if params.n == 32 && params.func == XMSS_SHAKE128 {
        let mut hasher = Shake128::default();
        hasher.update(input);
        let mut reader = hasher.finalize_xof();
        reader.read(&mut out[..32]);
    } else if params.n == 32 && params.func == XMSS_SHAKE256 {
        let mut hasher = Shake256::default();
        hasher.update(input);
        let mut reader = hasher.finalize_xof();
        reader.read(&mut out[..32]);
    } else if params.n == 64 && params.func == XMSS_SHA2 {
        let result = Sha512::digest(input);
        out[..64].copy_from_slice(&result);
    } else if params.n == 64 && params.func == XMSS_SHAKE256 {
        let mut hasher = Shake256::default();
        hasher.update(input);
        let mut reader = hasher.finalize_xof();
        reader.read(&mut out[..64]);
    } else {
        return Err(Error::Hash {
            n: params.n,
            func: params.func,
        });
    }
    Ok(())
}

/// Computes PRF(key, in), for a key of params.n bytes, and a 32-byte input.
pub(crate) fn prf(
    params: &XmssParams,
    out: &mut [u8],
    input: &[u8; 32],
    key: &[u8],
) -> XmssResult<()> {
    let n = params.n as usize;
    let padding_len = params.padding_len as usize;
    let buf_len = padding_len + n + 32;
    let mut buf = vec![0u8; buf_len];

    ull_to_bytes(&mut buf[..padding_len], XMSS_HASH_PADDING_PRF);
    buf[padding_len..padding_len + n].copy_from_slice(&key[..n]);
    buf[padding_len + n..padding_len + n + 32].copy_from_slice(input);

    let result = core_hash(params, out, &buf);
    buf.zeroize();
    result
}

/// Computes PRF_keygen(key, in), for a key of params.n bytes,
/// and an input of 32 + params.n bytes.
pub(crate) fn prf_keygen(
    params: &XmssParams,
    out: &mut [u8],
    input: &[u8],
    key: &[u8],
) -> XmssResult<()> {
    let n = params.n as usize;
    let padding_len = params.padding_len as usize;
    let buf_len = padding_len + 2 * n + 32;
    let mut buf = vec![0u8; buf_len];

    ull_to_bytes(&mut buf[..padding_len], XMSS_HASH_PADDING_PRF_KEYGEN);
    buf[padding_len..padding_len + n].copy_from_slice(&key[..n]);
    buf[padding_len + n..padding_len + n + n + 32].copy_from_slice(&input[..n + 32]);

    let result = core_hash(params, out, &buf);
    buf.zeroize();
    result
}

/// Computes the message hash using R, the public root, the index of the leaf
/// node, and the message.
pub(crate) fn hash_message(
    params: &XmssParams,
    out: &mut [u8],
    r: &[u8],
    root: &[u8],
    idx: u64,
    m_with_prefix: &mut [u8],
    mlen: u64,
) -> XmssResult<()> {
    let n = params.n as usize;
    let padding_len = params.padding_len as usize;

    ull_to_bytes(&mut m_with_prefix[..padding_len], XMSS_HASH_PADDING_HASH);
    m_with_prefix[padding_len..padding_len + n].copy_from_slice(&r[..n]);
    m_with_prefix[padding_len + n..padding_len + 2 * n].copy_from_slice(&root[..n]);
    ull_to_bytes(
        &mut m_with_prefix[padding_len + 2 * n..padding_len + 3 * n],
        idx,
    );

    #[allow(clippy::cast_possible_truncation)]
    let total_len = mlen as usize + padding_len + 3 * n;
    core_hash(params, out, &m_with_prefix[..total_len])
}

/// Tree hash function for internal nodes (two n-byte inputs).
pub(crate) fn thash_h(
    params: &XmssParams,
    out: &mut [u8],
    input: &[u8],
    pub_seed: &PubSeed<'_>,
    addr: &mut [u32; 8],
) -> XmssResult<()> {
    if let Some(midstate) = &pub_seed.sha256_prf_midstate {
        sha256_thash_h(midstate, out, input, addr);
        return Ok(());
    }

    let pub_seed = pub_seed.as_bytes();
    let n = params.n as usize;
    let padding_len = params.padding_len as usize;
    let buf_len = padding_len + 3 * n;
    let mut buf = vec![0u8; buf_len];
    let mut bitmask = vec![0u8; 2 * n];
    let mut addr_as_bytes = [0u8; 32];

    ull_to_bytes(&mut buf[..padding_len], XMSS_HASH_PADDING_H);

    set_key_and_mask(addr, 0);
    addr_to_bytes(&mut addr_as_bytes, addr);
    prf(
        params,
        &mut buf[padding_len..padding_len + n],
        &addr_as_bytes,
        pub_seed,
    )?;

    set_key_and_mask(addr, 1);
    addr_to_bytes(&mut addr_as_bytes, addr);
    prf(params, &mut bitmask[..n], &addr_as_bytes, pub_seed)?;

    set_key_and_mask(addr, 2);
    addr_to_bytes(&mut addr_as_bytes, addr);
    prf(params, &mut bitmask[n..2 * n], &addr_as_bytes, pub_seed)?;

    for i in 0..2 * n {
        buf[padding_len + n + i] = input[i] ^ bitmask[i];
    }

    core_hash(params, out, &buf)
}

/// Tree hash function for WOTS chains (single n-byte input).
pub(crate) fn thash_f(
    params: &XmssParams,
    out: &mut [u8],
    input: &[u8],
    pub_seed: &PubSeed<'_>,
    addr: &mut [u32; 8],
) -> XmssResult<()> {
    if let Some(midstate) = &pub_seed.sha256_prf_midstate {
        sha256_thash_f(midstate, out, input, addr);
        return Ok(());
    }

    let pub_seed = pub_seed.as_bytes();
    let n = params.n as usize;
    let padding_len = params.padding_len as usize;
    let buf_len = padding_len + 2 * n;
    let mut buf = vec![0u8; buf_len];
    let mut bitmask = vec![0u8; n];
    let mut addr_as_bytes = [0u8; 32];

    ull_to_bytes(&mut buf[..padding_len], XMSS_HASH_PADDING_F);

    set_key_and_mask(addr, 0);
    addr_to_bytes(&mut addr_as_bytes, addr);
    prf(
        params,
        &mut buf[padding_len..padding_len + n],
        &addr_as_bytes,
        pub_seed,
    )?;

    set_key_and_mask(addr, 1);
    addr_to_bytes(&mut addr_as_bytes, addr);
    prf(params, &mut bitmask, &addr_as_bytes, pub_seed)?;

    for i in 0..n {
        buf[padding_len + n + i] = input[i] ^ bitmask[i];
    }

    core_hash(params, out, &buf)
}
