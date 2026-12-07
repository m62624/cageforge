#!/usr/bin/env python3
import os,sys
if '--test' in sys.argv and '--crate-name' in sys.argv and sys.argv[sys.argv.index('--crate-name')+1] in ('windows_backend','config_examples'):
    os.environ['CARGO_MANIFEST_DIR']=r'C:\CageforgePR56Native\src\crates\cageforge-windows'
    for key in list(os.environ):
        if key.startswith('CARGO_BIN_EXE_cageforge-windows-'):
            os.environ[key]=r'C:\CageforgePR56Native\bin'+'\\'+key[len('CARGO_BIN_EXE_'):]+'.exe'
os.execv(sys.argv[1],sys.argv[1:])
