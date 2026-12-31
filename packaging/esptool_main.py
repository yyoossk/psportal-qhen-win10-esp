# -*- coding: utf-8 -*-
"""PyInstaller launcher for the bundled esptool.exe.

The distribution package ships esptool as a single-file exe under
app/tools/ so the ESP install page can write firmware to the board
without asking the end user to install a toolchain (app/app.py
esptool_cmd looks for tools/esptool.exe next to the app).

The esptool version is pinned to 4.8.1: the build installs
esptool==4.8.1 before PyInstaller-ing this launcher, and 4.8.1's
write_flash command line is the form the app invokes
(--chip <chip> --port <port> --baud 460800 write_flash 0x0 <fw>).

This file only forwards to esptool's own console entry point
(esptool._main - the same call esptool/__main__.py makes).
"""

import esptool

if __name__ == "__main__":
    esptool._main()
