//! Data structures for the threshold signing protocol.

use std::collections::BTreeMap;

use crate::ml_dsa::algebra::Vector;
use crate::ml_dsa::MlDsaParams;
use crate::thml_dsa::fvec::FVec;
use serde::ser::SerializeStruct;

/// Signing session parameters.
pub struct SigningParams {
    /// Message to be signed.
    pub message: Vec<u8>,
    /// Optional context (max 255 bytes).
    pub context: Vec<u8>,
    /// Bitmask of participating signers.
    pub active_signers: u8,
}

/// Round 1 broadcast: commitment hash.
#[derive(Clone)]
pub struct Round1BroadcastData {
    /// Sender party ID.
    pub sender: u8,
    /// Commitment hash: H(tr || id || w_packed).
    pub commitment_hash: [u8; 32],
}

impl Round1BroadcastData {
    /// Serialize to bytes using postcard (network-friendly binary).
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserialize from postcard bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl serde::Serialize for Round1BroadcastData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let is_human_readable = serializer.is_human_readable();
        let mut state = serializer.serialize_struct("Round1BroadcastData", 2)?;
        state.serialize_field("sender", &self.sender)?;

        if is_human_readable {
            state.serialize_field("commitment_hash", &hex::encode(self.commitment_hash))?;
        } else {
            state.serialize_field("commitment_hash", &self.commitment_hash)?;
        }
        state.end()
    }
}

impl<'de> serde::Deserialize<'de> for Round1BroadcastData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor {
            human_readable: bool,
        }

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Round1BroadcastData;

            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("struct Round1BroadcastData")
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::SeqAccess<'de>,
            {
                let sender = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;

                let commitment_hash = if self.human_readable {
                    let hex_str: String = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                    let bytes = hex::decode(&hex_str)
                        .map_err(|_| serde::de::Error::custom("invalid hex for commitment_hash"))?;
                    let arr: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| serde::de::Error::custom("invalid commitment_hash length"))?;
                    arr
                } else {
                    seq.next_element::<[u8; 32]>()?
                        .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?
                };

                Ok(Round1BroadcastData {
                    sender,
                    commitment_hash,
                })
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::MapAccess<'de>,
            {
                let mut sender = None;
                let mut commitment_hash = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "sender" => sender = Some(map.next_value()?),
                        "commitment_hash" => {
                            if self.human_readable {
                                let hex_str: String = map.next_value()?;
                                let bytes = hex::decode(&hex_str).map_err(|_| {
                                    serde::de::Error::custom("invalid hex for commitment_hash")
                                })?;
                                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                                    serde::de::Error::custom("invalid commitment_hash length")
                                })?;
                                commitment_hash = Some(arr);
                            } else {
                                commitment_hash = Some(map.next_value::<[u8; 32]>()?);
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(Round1BroadcastData {
                    sender: sender.ok_or_else(|| serde::de::Error::missing_field("sender"))?,
                    commitment_hash: commitment_hash
                        .ok_or_else(|| serde::de::Error::missing_field("commitment_hash"))?,
                })
            }
        }

        let human_readable = deserializer.is_human_readable();
        deserializer.deserialize_struct(
            "Round1BroadcastData",
            &["sender", "commitment_hash"],
            Visitor { human_readable },
        )
    }
}

/// Round 1 secret state (kept locally).
pub struct Round1State<P: MlDsaParams> {
    /// K commitment vectors.
    pub w: Vec<Vector<P::K>>,
    /// Packed commitments for hashing.
    pub w_packed: Vec<u8>,
    /// (r, e) for each K iteration.
    pub fvec_states: Vec<FVec<P>>,
}

/// Round 2 broadcast: revealed commitments.
#[derive(Clone)]
pub struct Round2BroadcastData {
    /// Sender party ID.
    pub sender: u8,
    /// Packed commitments: SingleCommitmentSize * K bytes.
    pub w_packed: Vec<u8>,
}

impl Round2BroadcastData {
    /// Serialize to bytes using postcard (network-friendly binary).
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserialize from postcard bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl serde::Serialize for Round2BroadcastData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let is_human_readable = serializer.is_human_readable();
        let mut state = serializer.serialize_struct("Round2BroadcastData", 2)?;
        state.serialize_field("sender", &self.sender)?;

        if is_human_readable {
            state.serialize_field("w_packed", &hex::encode(&self.w_packed))?;
        } else {
            state.serialize_field("w_packed", &self.w_packed)?;
        }
        state.end()
    }
}

impl<'de> serde::Deserialize<'de> for Round2BroadcastData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor {
            human_readable: bool,
        }

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Round2BroadcastData;

            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("struct Round2BroadcastData")
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::SeqAccess<'de>,
            {
                let sender = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;

                let w_packed = if self.human_readable {
                    let hex_str: String = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                    hex::decode(&hex_str)
                        .map_err(|_| serde::de::Error::custom("invalid hex for w_packed"))?
                } else {
                    seq.next_element::<Vec<u8>>()?
                        .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?
                };

                Ok(Round2BroadcastData { sender, w_packed })
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::MapAccess<'de>,
            {
                let mut sender = None;
                let mut w_packed = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "sender" => sender = Some(map.next_value()?),
                        "w_packed" => {
                            if self.human_readable {
                                let hex_str: String = map.next_value()?;
                                let bytes = hex::decode(&hex_str).map_err(|_| {
                                    serde::de::Error::custom("invalid hex for w_packed")
                                })?;
                                w_packed = Some(bytes);
                            } else {
                                w_packed = Some(map.next_value::<Vec<u8>>()?);
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(Round2BroadcastData {
                    sender: sender.ok_or_else(|| serde::de::Error::missing_field("sender"))?,
                    w_packed: w_packed
                        .ok_or_else(|| serde::de::Error::missing_field("w_packed"))?,
                })
            }
        }

        let human_readable = deserializer.is_human_readable();
        deserializer.deserialize_struct(
            "Round2BroadcastData",
            &["sender", "w_packed"],
            Visitor { human_readable },
        )
    }
}

/// Round 2 state.
pub struct Round2State {
    /// Round 1 commitment hashes keyed by sender (for Round 3 opening checks).
    pub commitment_hashes: BTreeMap<u8, [u8; 32]>,
}

/// Round 3 broadcast: responses.
#[derive(Clone)]
pub struct Round3BroadcastData {
    /// Sender party ID.
    pub sender: u8,
    /// Packed responses: SingleResponseSize * K bytes.
    pub responses: Vec<u8>,
}

impl Round3BroadcastData {
    /// Serialize to bytes using postcard (network-friendly binary).
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserialize from postcard bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl serde::Serialize for Round3BroadcastData {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let is_human_readable = serializer.is_human_readable();
        let mut state = serializer.serialize_struct("Round3BroadcastData", 2)?;
        state.serialize_field("sender", &self.sender)?;

        if is_human_readable {
            state.serialize_field("responses", &hex::encode(&self.responses))?;
        } else {
            state.serialize_field("responses", &self.responses)?;
        }
        state.end()
    }
}

impl<'de> serde::Deserialize<'de> for Round3BroadcastData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor {
            human_readable: bool,
        }

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Round3BroadcastData;

            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("struct Round3BroadcastData")
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::SeqAccess<'de>,
            {
                let sender = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;

                let responses = if self.human_readable {
                    let hex_str: String = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                    hex::decode(&hex_str)
                        .map_err(|_| serde::de::Error::custom("invalid hex for responses"))?
                } else {
                    seq.next_element::<Vec<u8>>()?
                        .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?
                };

                Ok(Round3BroadcastData { sender, responses })
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::MapAccess<'de>,
            {
                let mut sender = None;
                let mut responses = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "sender" => sender = Some(map.next_value()?),
                        "responses" => {
                            if self.human_readable {
                                let hex_str: String = map.next_value()?;
                                let bytes = hex::decode(&hex_str).map_err(|_| {
                                    serde::de::Error::custom("invalid hex for responses")
                                })?;
                                responses = Some(bytes);
                            } else {
                                responses = Some(map.next_value::<Vec<u8>>()?);
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(Round3BroadcastData {
                    sender: sender.ok_or_else(|| serde::de::Error::missing_field("sender"))?,
                    responses: responses
                        .ok_or_else(|| serde::de::Error::missing_field("responses"))?,
                })
            }
        }

        let human_readable = deserializer.is_human_readable();
        deserializer.deserialize_struct(
            "Round3BroadcastData",
            &["sender", "responses"],
            Visitor { human_readable },
        )
    }
}

/// Final signature output.
pub struct SigningOutput {
    /// Signature bytes (SignatureSize bytes).
    pub signature: Vec<u8>,
}

impl SigningOutput {
    /// Serialize to bytes using postcard (network-friendly binary).
    pub fn to_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserialize from postcard bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

impl serde::Serialize for SigningOutput {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let is_human_readable = serializer.is_human_readable();
        let mut state = serializer.serialize_struct("SigningOutput", 1)?;

        if is_human_readable {
            state.serialize_field("signature", &hex::encode(&self.signature))?;
        } else {
            state.serialize_field("signature", &self.signature)?;
        }
        state.end()
    }
}

impl<'de> serde::Deserialize<'de> for SigningOutput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor {
            human_readable: bool,
        }

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = SigningOutput;

            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("struct SigningOutput")
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::SeqAccess<'de>,
            {
                let signature = if self.human_readable {
                    let hex_str: String = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                    hex::decode(&hex_str)
                        .map_err(|_| serde::de::Error::custom("invalid hex for signature"))?
                } else {
                    seq.next_element::<Vec<u8>>()?
                        .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?
                };

                Ok(SigningOutput { signature })
            }

            fn visit_map<V>(self, mut map: V) -> Result<Self::Value, V::Error>
            where
                V: serde::de::MapAccess<'de>,
            {
                let mut signature = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "signature" => {
                            if self.human_readable {
                                let hex_str: String = map.next_value()?;
                                let bytes = hex::decode(&hex_str).map_err(|_| {
                                    serde::de::Error::custom("invalid hex for signature")
                                })?;
                                signature = Some(bytes);
                            } else {
                                signature = Some(map.next_value::<Vec<u8>>()?);
                            }
                        }
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                Ok(SigningOutput {
                    signature: signature
                        .ok_or_else(|| serde::de::Error::missing_field("signature"))?,
                })
            }
        }

        let human_readable = deserializer.is_human_readable();
        deserializer.deserialize_struct("SigningOutput", &["signature"], Visitor { human_readable })
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn round1_broadcast_postcard_roundtrip() {
        let original = Round1BroadcastData {
            sender: 7,
            commitment_hash: [0xab; 32],
        };

        let bytes = original.to_bytes().unwrap();
        let deserialized = Round1BroadcastData::from_bytes(&bytes).unwrap();
        assert_eq!(original.sender, deserialized.sender);
        assert_eq!(original.commitment_hash, deserialized.commitment_hash);
    }

    #[test]
    fn round1_broadcast_serde_json_hex() {
        let original = Round1BroadcastData {
            sender: 7,
            commitment_hash: [0xab; 32],
        };

        let expected_hex = hex::encode(original.commitment_hash);
        let json = serde_json::to_string(&original).unwrap();
        assert!(json.contains(&expected_hex));

        let deserialized: Round1BroadcastData = serde_json::from_str(&json).unwrap();
        assert_eq!(original.sender, deserialized.sender);
        assert_eq!(original.commitment_hash, deserialized.commitment_hash);
    }

    #[test]
    fn round2_broadcast_postcard_roundtrip() {
        let original = Round2BroadcastData {
            sender: 3,
            w_packed: vec![0x77, 0x10, 0x20, 0x33],
        };

        let bytes = original.to_bytes().unwrap();
        let deserialized = Round2BroadcastData::from_bytes(&bytes).unwrap();
        assert_eq!(original.sender, deserialized.sender);
        assert_eq!(original.w_packed, deserialized.w_packed);
    }

    #[test]
    fn round2_broadcast_serde_json_hex() {
        let original = Round2BroadcastData {
            sender: 3,
            w_packed: vec![0x77, 0x10, 0x20, 0x33],
        };

        let expected_hex = hex::encode(&original.w_packed);
        let json = serde_json::to_string(&original).unwrap();
        assert!(json.contains(&expected_hex));

        let deserialized: Round2BroadcastData = serde_json::from_str(&json).unwrap();
        assert_eq!(original.sender, deserialized.sender);
        assert_eq!(original.w_packed, deserialized.w_packed);
    }

    #[test]
    fn round3_broadcast_postcard_roundtrip() {
        let original = Round3BroadcastData {
            sender: 2,
            responses: vec![0x01, 0x02, 0x03, 0x04, 0xff],
        };

        let bytes = original.to_bytes().unwrap();
        let deserialized = Round3BroadcastData::from_bytes(&bytes).unwrap();
        assert_eq!(original.sender, deserialized.sender);
        assert_eq!(original.responses, deserialized.responses);
    }

    #[test]
    fn round3_broadcast_serde_json_hex() {
        let original = Round3BroadcastData {
            sender: 2,
            responses: vec![0x01, 0x02, 0x03, 0x04, 0xff],
        };

        let expected_hex = hex::encode(&original.responses);
        let json = serde_json::to_string(&original).unwrap();
        assert!(json.contains(&expected_hex));

        let deserialized: Round3BroadcastData = serde_json::from_str(&json).unwrap();
        assert_eq!(original.sender, deserialized.sender);
        assert_eq!(original.responses, deserialized.responses);
    }

    #[test]
    fn signing_output_postcard_roundtrip() {
        let original = SigningOutput {
            signature: vec![0xaa, 0xbb, 0xcc],
        };

        let bytes = original.to_bytes().unwrap();
        let deserialized = SigningOutput::from_bytes(&bytes).unwrap();
        assert_eq!(original.signature, deserialized.signature);
    }

    #[test]
    fn signing_output_serde_json_hex() {
        let original = SigningOutput {
            signature: vec![0xaa, 0xbb, 0xcc],
        };

        let expected_hex = hex::encode(&original.signature);
        let json = serde_json::to_string(&original).unwrap();
        assert!(json.contains(&expected_hex));

        let deserialized: SigningOutput = serde_json::from_str(&json).unwrap();
        assert_eq!(original.signature, deserialized.signature);
    }
}
