// SPDX-License-Identifier: GPL-2.0-or-later
//! The program that asks an interface when it received each frame.
#![no_std]
#![cfg(target_os = "linux")]

use charon::net::{XdpInstruction, XdpProgram};

/// The program for [`XdpSocket::open_stamped`](charon::net::XdpSocket::open_stamped).
///
/// It redirects the frames of its queue with 8 bytes of metadata before each: the time
/// stamp of the interface, or 0 if the interface gives none. It passes all other frames on
/// as they are.
pub const PROGRAM: XdpProgram<'static> =
    XdpProgram { instructions: &INSTRUCTIONS, license: c"GPL" };

const fn op(code: u8, to: u8, from: u8, offset: i16, immediate: i32) -> XdpInstruction {
    XdpInstruction::new(code, to, from, offset, immediate)
}

/// The map, as the first argument of a call.
const MAP: [XdpInstruction; 2] = XdpInstruction::load_map(1);

const XDP_PASS: i32 = 2;
/// `BPF_FUNC_map_lookup_elem`, `BPF_FUNC_redirect_map`, `BPF_FUNC_xdp_adjust_meta`.
const LOOK_UP: i32 = 1;
const REDIRECT_MAP: i32 = 51;
const ADJUST_META: i32 = 54;

static INSTRUCTIONS: [XdpInstruction; 35] = [
    // r6 = context, r8 = queue = context->rx_queue_index
    op(0xbf, 6, 1, 0, 0),
    op(0x61, 8, 6, 16, 0),
    // if (!lookup(map, &queue)) goto pass, so that other queues' frames stay as they are
    op(0x63, 10, 8, -12, 0),
    MAP[0],
    MAP[1],
    op(0xbf, 2, 10, 0, 0),
    op(0x07, 2, 0, 0, -12),
    op(0x85, 0, 0, 0, LOOK_UP),
    op(0x15, 0, 0, 24, 0),
    // if (adjust_meta(context, -8)) goto pass
    op(0xbf, 1, 6, 0, 0),
    op(0xb7, 2, 0, 0, -8),
    op(0x85, 0, 0, 0, ADJUST_META),
    op(0x55, 0, 0, 20, 0),
    // stamp = 0
    op(0x7a, 10, 0, -8, 0),
    // r7 = rx_timestamp(context, &stamp) ? 0 : stamp
    op(0xbf, 1, 6, 0, 0),
    op(0xbf, 2, 10, 0, 0),
    op(0x07, 2, 0, 0, -8),
    XdpInstruction::call_timestamp(),
    op(0xb7, 7, 0, 0, 0),
    op(0x56, 0, 0, 1, 0),
    op(0x79, 7, 10, -8, 0),
    // r1 = context->data_meta; if (r1 + 8 > context->data) goto pass
    op(0x61, 1, 6, 8, 0),
    op(0x61, 2, 6, 0, 0),
    op(0xbf, 3, 1, 0, 0),
    op(0x07, 3, 0, 0, 8),
    op(0x2d, 3, 2, 7, 0),
    // *r1 = r7
    op(0x7b, 1, 7, 0, 0),
    // return redirect_map(map, queue, XDP_PASS)
    MAP[0],
    MAP[1],
    op(0xbf, 2, 8, 0, 0),
    op(0xb7, 3, 0, 0, XDP_PASS),
    op(0x85, 0, 0, 0, REDIRECT_MAP),
    op(0x95, 0, 0, 0, 0),
    // pass: return XDP_PASS
    op(0xb7, 0, 0, 0, XDP_PASS),
    op(0x95, 0, 0, 0, 0),
];
