// SPDX-License-Identifier: Apache-2.0

//! Convert local viewer events to display-relative Linux input codes.
//! No host window IDs, clipboard contents or keymap files cross the channel.

use super::super::wire::InputEvent;
use super::sdl::Event;

pub(super) fn route(
    event: Event,
    surface: u32,
    focused: bool,
    window: (i32, i32),
    frame: (u32, u32),
) -> [Option<InputEvent>; 2] {
    let mut out = [None, None];
    if !focused {
        return out;
    }
    let position = |x, y| {
        Some(InputEvent::Motion {
            surface,
            x: scale(x, window.0, frame.0)?,
            y: scale(y, window.1, frame.1)?,
        })
    };
    match event {
        Event::Key { scan, down, .. } => {
            out[0] = evdev_key(scan).map(|code| InputEvent::Key {
                surface,
                code,
                down,
            })
        }
        Event::Motion { x, y, .. } => out[0] = position(x, y),
        Event::Button {
            x, y, button, down, ..
        } => {
            let code = match button {
                1 => 0x110,
                2 => 0x112,
                3 => 0x111,
                4 => 0x113,
                5 => 0x114,
                _ => return out,
            };
            let point = position(x, y);
            if point.is_some() || !down {
                out = [
                    point,
                    Some(InputEvent::Button {
                        surface,
                        button: code,
                        down,
                    }),
                ];
            }
        }
        Event::Scroll { dy, .. } if dy != 0 => {
            out[0] = Some(InputEvent::Scroll {
                surface,
                dy: dy.clamp(-120, 120),
            })
        }
        _ => {}
    }
    out
}

fn scale(pos: i32, extent: i32, pixels: u32) -> Option<u32> {
    if !(0..extent).contains(&pos) || pixels == 0 {
        return None;
    }
    Some((pos as u64 * pixels as u64 / extent as u64) as u32)
}

// SDL2 exposes USB keyboard usage IDs. Map only ordinary physical keys,
// including both sides of each modifier. The private server owns its keymap.
fn evdev_key(scan: u32) -> Option<u32> {
    const LETTERS: [u32; 26] = [
        30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17,
        45, 21, 44,
    ];
    Some(match scan {
        4..=29 => LETTERS[(scan - 4) as usize],
        30..=39 => scan - 28,
        40 => 28,
        41 => 1,
        42 => 14,
        43 => 15,
        44 => 57,
        45 => 12,
        46 => 13,
        47 => 26,
        48 => 27,
        49 | 50 => 43,
        51 => 39,
        52 => 40,
        53 => 41,
        54 => 51,
        55 => 52,
        56 => 53,
        57 => 58,
        58..=67 => scan + 1,
        68 => 87,
        69 => 88,
        70 => 99,
        71 => 70,
        72 => 119,
        73 => 110,
        74 => 102,
        75 => 104,
        76 => 111,
        77 => 107,
        78 => 109,
        79 => 106,
        80 => 105,
        81 => 108,
        82 => 103,
        83 => 69,
        84 => 98,
        85 => 55,
        86 => 74,
        87 => 78,
        88 => 96,
        89..=91 => scan - 10,
        92..=94 => scan - 17,
        95..=97 => scan - 24,
        98 => 82,
        99 => 83,
        100 => 86,
        101 => 127,
        224 => 29,
        225 => 42,
        226 => 56,
        227 => 125,
        228 => 97,
        229 => 54,
        230 => 100,
        231 => 126,
        _ => return None,
    })
}
