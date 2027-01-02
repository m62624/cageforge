# Third-Party Notices

The workspace contains a separately identified Bubblewrap source component.
This file is a release gate and must be updated before additional
source-derived code or bundled binaries are distributed.

At minimum, the first source-derived release must account for:

- OpenAI Codex source-derived portions under the applicable Apache-2.0 terms;
- `crates/cageforge-bwrap/vendor/bubblewrap/` and binaries built from it under
  LGPL-2.1-or-later;
- all other bundled or vendored dependencies and their license texts.

Full third-party license texts should be stored under `licenses/` when they
are not already included with the corresponding source component.

The current repository includes the original LGPL-2.1 text at
`licenses/bubblewrap-COPYING`, and the source component retains its own
`COPYING`, `LICENSE`, copyright headers, README, and provenance record.

Bubblewrap upstream:
<https://github.com/containers/bubblewrap/tree/v0.13.1>

## Native launch resources

Cageforge publishes its native launchers in the platform crates and standalone
helper archives. Linux packages that carry Bubblewrap use the executable and
checksum from `cageforge-bwrap`. The corresponding source and license are
available in that crate and in the same release's source archive under
`crates/cageforge-bwrap/vendor/bubblewrap/`. Preserve this notice, the
[LGPL text](https://github.com/m62624/cageforge/blob/main/licenses/bubblewrap-COPYING) and the corresponding source when
redistributing the component.

## Linux private displays

The Linux helper includes [Wayland](https://crates.io/crates/wayland-server)
and [x11rb](https://crates.io/crates/x11rb) code. Xvfb is a separate system
program. `gethostname` uses Apache-2.0. The Rust packages and protocol
definitions below share two sets of permission terms. The Linux crate
[carries these notices](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/licenses/private-display-MIT)
with the helper.

Wayland Rust crates (wayland-backend, wayland-protocols, wayland-scanner,
wayland-server and wayland-sys), x11rb, x11rb-protocol, downcast-rs and
the build dependency quick-xml

    Copyright (c) 2015 Elinor Berger
    Copyright (c) 2016 Johann Tuffe
    Copyright 2019 x11rb Contributers
    Copyright (c) 2020 Ashish Myles and contributors

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
    THE SOFTWARE.

Wayland core and stable extension protocol definitions

    Copyright © 2008-2013 Kristian Høgsberg
    Copyright © 2010-2013 Intel Corporation
    Copyright © 2013      Rafael Antognolli
    Copyright © 2013      Jasper St. Pierre
    Copyright © 2014      Jonas Ådahl
    Copyright © 2014      Jason Ekstrand
    Copyright © 2014-2015 Collabora, Ltd.
    Copyright © 2015      Red Hat Inc.
    Copyright © 2008-2011 Kristian Høgsberg
    Copyright © 2010-2011 Intel Corporation
    Copyright © 2012-2013 Collabora, Ltd.
    Copyright © 2014, 2015 Collabora, Ltd.
    Copyright © 2013-2014 Collabora, Ltd.
    Copyright 2014 © Stephen "Lyude" Chandler Paul
    Copyright 2015-2024 © Red Hat, Inc.
    Copyright © 2013-2016 Collabora, Ltd.
    Copyright © 2015-2017 Samsung Electronics Co., Ltd
    Copyright © 2015-2017 Red Hat Inc.

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of this software and associated documentation files (the "Software"),
    to deal in the Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, sublicense,
    and/or sell copies of the Software, and to permit persons to whom the
    Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice (including the next
    paragraph) shall be included in all copies or substantial portions of the
    Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
    THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
    FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.

## Windows ACL storage

The Windows backend and setup helper include [SQLite](https://sqlite.org/copyright.html),
which its authors have dedicated to the public domain. The Rust interface
and bindings, `rusqlite` and `libsqlite3-sys`, share the
[rusqlite MIT license](https://github.com/m62624/cageforge/blob/main/licenses/rusqlite-MIT). The binary record codec
`postcard` is available under Apache-2.0 or MIT.

## Windows process isolation

Windows builds link [Microsoft MXC SDK 1.3.0](https://crates.io/crates/mxc-sdk/1.3.0).
Include the [MXC license](https://github.com/m62624/cageforge/blob/main/licenses/mxc-MIT) when you distribute these binaries.

    MIT License

    Copyright (c) Microsoft Corporation.

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE
