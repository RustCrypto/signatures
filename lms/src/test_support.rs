use core::convert::Infallible;
use signature::rand_core::{TryCryptoRng, TryRng};

pub(crate) const fn bytes_from_hex<const N: usize>(value: &str) -> [u8; N] {
    let value = value.as_bytes();
    let mut result = [0; N];
    let mut digits = 0;
    let mut i = 0;
    while i < value.len() {
        let nibble = match value[i] {
            b'0'..=b'9' => value[i] - b'0',
            b'a'..=b'f' => value[i] - b'a' + 10,
            b'\n' | b'\r' => {
                i += 1;
                continue;
            }
            _ => panic!("invalid hexadecimal test-vector byte"),
        };
        result[digits / 2] = (result[digits / 2] << 4) | nibble;
        digits += 1;
        i += 1;
    }
    assert!(digits == N * 2);
    result
}

pub(crate) struct TestRng<'a> {
    bytes: &'a [u8],
    pub(crate) requested: usize,
}

impl<'a> TestRng<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            requested: 0,
        }
    }
}

impl TryRng for TestRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        for (byte, source) in bytes.iter_mut().zip(
            self.bytes
                .iter()
                .cycle()
                .skip(self.requested % self.bytes.len()),
        ) {
            *byte = *source;
        }
        self.requested += bytes.len();
        Ok(())
    }
}

impl TryCryptoRng for TestRng<'_> {}
