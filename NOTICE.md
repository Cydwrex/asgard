# Third-party notices

Asgard is MIT-licensed (see `LICENSE`). It uses or ships the following work.
Packaged builds include these libraries as separate, dynamically loaded files.

| Component | License | Use |
| --- | --- | --- |
| Qt 6 / PySide6, Shiboken6 | LGPL-3.0 (also GPL / commercial) | GUI. Linked dynamically; the Qt and PySide6 libraries in a packaged build can be replaced by the user. Source: https://code.qt.io/ |
| reportlab | BSD-3-Clause | PDF reports |
| pefile | MIT | PE analysis |
| cryptography | Apache-2.0 or BSD-3-Clause (bundles OpenSSL, Apache-2.0) | Signature verification |
| asn1crypto | MIT | ASN.1 parsing for signatures |
| mscerts | MPL-2.0 | Microsoft trusted root list |
| platformdirs | MIT | Per-user folders |
| puremagic | MIT | File-type detection |
| yara-python / YARA (optional) | Apache-2.0 / BSD-3-Clause | YARA scanning |
| Inter font | SIL OFL 1.1 (`resources/fonts/Inter-OFL.txt`) | UI and PDF text |
| JetBrains Mono font | SIL OFL 1.1 (`resources/fonts/JetBrainsMono-OFL.txt`) | Hashes and paths |

Test-only dependencies (signify, pytest and others) are not shipped.
