use super::*;

const SPEED: NonZeroU32 = NonZeroU32::new(1_000_000).expect("nonzero");

fn kind(segments: &mut [SpiSegment<'_>]) -> Result<usize, ErrorKind> {
    describe(segments, SPEED).map(|(_, total)| total).map_err(|error| error.kind())
}

#[test]
fn records_name_each_buffer_and_boundary() {
    let (send, mut short, mut long) = ([1_u8; 3], [0_u8; 3], [0_u8; 5]);
    let at = |pointer: usize| u64::try_from(pointer).expect("address");
    let output = at(send.as_ptr().addr());
    let received = [at(short.as_ptr().addr()), at(long.as_ptr().addr())];
    let mut segments = [
        SpiSegment { data: SpiData::Write(&send), delay_micros: 7, then: SpiSelect::Pulse },
        SpiData::Exchange { send: &send, receive: &mut short }.into(),
        SpiData::Read(&mut long).into(),
    ];
    let (transfers, total) = describe(&mut segments, SPEED).expect("valid");
    let base = Transfer { len: 3, speed: 1_000_000, word_bits: 8, ..Transfer::default() };
    assert_eq!(total, 11);
    assert_eq!(
        transfers,
        [
            Transfer { send: output, delay_micros: 7, pulse: 1, ..base },
            Transfer { send: output, receive: received[0], ..base },
            Transfer { receive: received[1], len: 5, ..base },
        ]
    );
}

#[test]
fn malformed_transactions_are_refused() {
    let refused = Err(ErrorKind::InvalidInput);
    assert_eq!(kind(&mut []), refused);
    assert_eq!(kind(&mut [SpiData::Write(&[]).into()]), refused);
    assert_eq!(kind(&mut [SpiData::Read(&mut []).into()]), refused);
    let mut receive = [0; 2];
    let unequal = SpiData::Exchange { send: &[1], receive: &mut receive };
    assert_eq!(kind(&mut [unequal.into()]), refused);
    let pulse = SpiSegment { data: SpiData::Write(&[1]), delay_micros: 0, then: SpiSelect::Pulse };
    assert_eq!(kind(&mut [pulse]), refused);
    let many = |count| (0..count).map(|_| SpiData::Write(&[1]).into()).collect::<Vec<_>>();
    assert_eq!(kind(&mut many(MAX_SEGMENTS)), Ok(MAX_SEGMENTS));
    assert_eq!(kind(&mut many(MAX_SEGMENTS + 1)), refused);
}

#[test]
fn the_mode_keeps_what_the_board_decides() {
    let config = SpiConfig {
        mode: SpiMode::Mode3,
        bit_order: SpiBitOrder::LsbFirst,
        input: SpiInput::Device,
        max_speed: SPEED,
    };
    // An active-high chip select stays and an old loopback goes.
    assert_eq!(mode_bits(config, 0x04 | LOOPBACK), 0x04 | 0x03 | LSB_FIRST);
    let config = SpiConfig {
        mode: SpiMode::Mode0,
        bit_order: SpiBitOrder::MsbFirst,
        input: SpiInput::Loopback,
        ..config
    };
    assert_eq!(mode_bits(config, 0x07 | LSB_FIRST), 0x04 | LOOPBACK);
}
