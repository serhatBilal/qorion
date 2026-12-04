#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

#[derive(Debug, PartialEq)]
struct Sample {
    a: u16,
    flag: bool,
    data: BoundedBytes<8>,
    opt: Option<u64>,
    list: Vec<[u8; 2]>,
}

impl Encode for Sample {
    fn encode(&self, w: &mut Writer) -> Result<(), CodecError> {
        self.a.encode(w)?;
        self.flag.encode(w)?;
        self.data.encode(w)?;
        self.opt.encode(w)?;
        encode_seq(w, &self.list, 3)
    }
}

impl Decode for Sample {
    fn decode(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            a: Decode::decode(r)?,
            flag: Decode::decode(r)?,
            data: Decode::decode(r)?,
            opt: Decode::decode(r)?,
            list: decode_seq(r, 3)?,
        })
    }
}

fn sample() -> Sample {
    Sample {
        a: 0x0102,
        flag: true,
        data: BoundedBytes::new(vec![9, 8, 7]).unwrap(),
        opt: Some(5),
        list: vec![[1, 2], [3, 4]],
    }
}

#[test]
fn known_encoding() {
    let b = encode_to_vec(&sample()).unwrap();
    let expected: Vec<u8> = [
        &[0x01, 0x02][..],               // a
        &[0x01],                         // flag
        &[0, 0, 0, 3, 9, 8, 7],          // data
        &[0x01, 0, 0, 0, 0, 0, 0, 0, 5], // opt
        &[0, 0, 0, 2, 1, 2, 3, 4],       // list
    ]
    .concat();
    assert_eq!(b, expected);
    assert_eq!(decode_exact::<Sample>(&b).unwrap(), sample());
}

#[test]
fn integers_are_big_endian_fixed_width() {
    assert_eq!(encode_to_vec(&0x0102_0304u32).unwrap(), [1, 2, 3, 4]);
    assert_eq!(encode_to_vec(&1u128).unwrap().len(), 16);
    assert_eq!(decode_exact::<u64>(&[0, 0, 0, 0, 0, 0, 1, 0]).unwrap(), 256);
}

#[test]
fn rejects_non_canonical_and_malformed() {
    assert_eq!(
        decode_exact::<bool>(&[2]),
        Err(CodecError::InvalidValue("bool"))
    );
    assert_eq!(
        decode_exact::<Option<u8>>(&[2, 0]),
        Err(CodecError::InvalidValue("option tag"))
    );
    assert_eq!(decode_exact::<u16>(&[1]), Err(CodecError::Truncated));
    assert_eq!(decode_exact::<u8>(&[1, 2]), Err(CodecError::TrailingBytes));
    // length above the bound: rejected before reading (or allocating) the content
    assert_eq!(
        decode_exact::<BoundedBytes<8>>(&[0, 0, 0, 9]),
        Err(CodecError::LengthOutOfBounds { max: 8, found: 9 })
    );
    assert_eq!(
        decode_exact::<BoundedBytes<8>>(&[0xff, 0xff, 0xff, 0xff]),
        Err(CodecError::LengthOutOfBounds {
            max: 8,
            found: u32::MAX as usize
        })
    );
    assert_eq!(
        decode_exact::<BoundedBytes<8>>(&[0, 0, 0, 2, 1]),
        Err(CodecError::Truncated)
    );
    let mut r = Reader::new(&[0, 0, 0, 4, 1, 2]);
    assert_eq!(
        decode_seq::<[u8; 2]>(&mut r, 3),
        Err(CodecError::LengthOutOfBounds { max: 3, found: 4 })
    );
}

#[test]
fn encoding_refuses_out_of_bound_values() {
    assert!(BoundedBytes::<2>::new(vec![0; 3]).is_err());
    let mut w = Writer::new();
    assert_eq!(
        encode_seq(&mut w, &[1u8, 2, 3, 4], 3),
        Err(CodecError::LengthOutOfBounds { max: 3, found: 4 })
    );
}

#[test]
fn huge_count_does_not_allocate_ahead_of_input() {
    // count within bound but far beyond the input: fails with Truncated, after allocating at
    // most `remaining` slots
    let mut r = Reader::new(&[0, 0x10, 0, 0, 1]);
    assert_eq!(
        decode_seq::<u8>(&mut r, usize::MAX),
        Err(CodecError::Truncated)
    );
}

#[test]
fn canonicality_under_random_and_mutated_inputs() {
    let seeds = vec![
        encode_to_vec(&sample()).unwrap(),
        encode_to_vec(&Sample {
            a: 0,
            flag: false,
            data: BoundedBytes::default(),
            opt: None,
            list: vec![],
        })
        .unwrap(),
    ];
    let accepted = fuzzing::run::<Sample>(1, &seeds, 20_000, 40, 20_000);
    // some mutations (e.g. flipping a bit of `a`) are valid encodings of other values; that
    // is expected, and each was checked to re-encode identically
    assert!(accepted > 0);
}
