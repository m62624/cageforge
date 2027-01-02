// SPDX-License-Identifier: Apache-2.0

//! The UI thread and private stream are deliberately unavailable to callers.
//! The compositor-driven test needs a disposable Wayland test server.

use super::super::wire::{DisplayEvent, InputEvent, read_input, write_display};
use super::super::wire::{MAX_RETAINED, MAX_WINDOWS};
use super::{Event, Viewer, ViewerExit, check_budget, input};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

#[test]
fn input_is_local_to_the_focused_surface() {
    let key = Event::Key {
        window: 333,
        scan: 40,
        down: true,
    };
    let click = Event::Button {
        window: 333,
        x: 16,
        y: 20,
        button: 1,
        down: true,
    };
    let test = |event, focused| input::route(event, 7, focused, (50, 50), (100, 25));
    assert_eq!(test(key, false), [None, None]);
    assert_eq!(test(click, false), [None, None]);
    assert_eq!(
        test(
            Event::Scroll {
                window: 333,
                dy: -1
            },
            false
        ),
        [None, None]
    );
    assert_eq!(
        test(
            Event::Motion {
                window: 333,
                x: 50,
                y: 0
            },
            true
        ),
        [None, None]
    );
    assert_eq!(
        test(
            Event::Motion {
                window: 333,
                x: -1,
                y: 1
            },
            true
        ),
        [None, None]
    );
    assert_eq!(
        test(key, true),
        [
            Some(InputEvent::Key {
                surface: 7,
                code: 28,
                down: true
            }),
            None
        ]
    );
    assert_eq!(
        test(click, true),
        [
            Some(InputEvent::Motion {
                surface: 7,
                x: 32,
                y: 10
            }),
            Some(InputEvent::Button {
                surface: 7,
                button: 0x110,
                down: true
            })
        ]
    );
}

#[test]
fn retained_memory_and_surface_count_have_independent_limits() {
    check_budget(MAX_WINDOWS, MAX_RETAINED - 4, 4).unwrap();
    assert!(check_budget(MAX_WINDOWS + 1, 0, 4).is_err());
    assert!(check_budget(1, MAX_RETAINED, 4).is_err());
    assert!(check_budget(1, usize::MAX, 4).is_err());
}

#[test]
#[ignore = "run with a disposable Wayland compositor which sends Return to a mapped test window"]
fn viewer_accepts_input_and_waits_for_explicit_completion() {
    assert_eq!(std::env::var("SDL_VIDEODRIVER").as_deref(), Ok("wayland"));
    assert_eq!(std::env::var("WAYLAND_DISPLAY").as_deref(), Ok("test-0"));
    let (viewer, service) = UnixStream::pair().unwrap();
    service
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let worker = thread::spawn(move || {
        assert_eq!(read_input(&service).unwrap(), InputEvent::Ready);
        let frame = DisplayEvent::Frame {
            surface: 37,
            width: 400,
            height: 180,
            pixels: [0x24, 0x6b, 0xe1, 0xff].repeat(400 * 180),
        };
        write_display(&service, &frame).unwrap();
        let mut down = false;
        loop {
            if let InputEvent::Key {
                surface: 37,
                code: 28,
                down: pressed,
            } = read_input(&service).unwrap()
            {
                if !pressed {
                    assert!(down);
                    break;
                }
                down = true;
            }
        }
        write_display(&service, &DisplayEvent::Gone(37)).unwrap();
        write_display(&service, &DisplayEvent::Finished).unwrap();
    });
    assert_eq!(
        Viewer::open().unwrap().run(viewer).unwrap(),
        ViewerExit::Finished
    );
    worker.join().unwrap();
}
