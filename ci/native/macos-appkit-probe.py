# SPDX-License-Identifier: Apache-2.0
"""Observe AppKit availability without granting access to desktop services."""

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

SOURCE = r"""
#import <AppKit/AppKit.h>
#include <stdio.h>

@interface TestView : NSView
@property(nonatomic) BOOL painted;
@end

@implementation TestView
- (void)drawRect:(NSRect)rect {
    [[NSColor blueColor] setFill];
    NSRectFill(rect);
    self.painted = YES;
}
@end

int main(void) {
    puts("started");
    fflush(stdout);
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        NSRect frame = NSMakeRect(100, 100, 96, 64);
        NSWindow *window = [[NSWindow alloc] initWithContentRect:frame
            styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
        window.releasedWhenClosed = NO;
        TestView *view = [[TestView alloc] initWithFrame:frame];
        window.contentView = view;
        [window orderFrontRegardless];
        [window display];
        BOOL painted = window.isVisible && window.windowNumber > 0 && view.painted;
        [window close];
        if (!painted) return 1;
        puts("painted");
    }
    return 0;
}
"""


def observe(label, command, root):
    result = subprocess.run(command, cwd=root, capture_output=True, text=True,
                            errors="replace", stdin=subprocess.DEVNULL, timeout=20)
    markers = result.stdout.splitlines()
    if "started" not in markers:
        raise RuntimeError(f"{label}: AppKit fixture failed to launch: {result.stderr[-1500:]}")
    if result.returncode == 0 and "painted" in markers:
        print(f"{label}: AppKit drew a window")
        return True
    # GUI access is not a macOS backend guarantee. Keep the failure visible
    # without treating an unavailable window server as a successful draw.
    print(f"::warning::{label}: no confirmed AppKit window (exit {result.returncode})")
    print(result.stderr[-1500:])
    return False


def main(cli):
    if sys.platform != "darwin":
        raise SystemExit("This probe requires macOS")
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve(strict=True)
        app = root / "window"
        subprocess.run(["/usr/bin/clang", "-x", "objective-c", "-fobjc-arc", "-framework",
                        "AppKit", "-", "-o", app], text=True, input=SOURCE, check=True, timeout=45)
        if not observe("Host", [app], root):
            print("No host control. Skipping the Seatbelt comparison.")
            return
        run = [cli, "run", "--timeout-ms", "8000", "--read", app]
        observe("Offline", [*run, "--", app], root)
        observe("Proxy", [*run, "--net", "example.com:443", "--", app], root)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
