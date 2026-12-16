---
c: Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.
SPDX-License-Identifier: curl
Long: ftp-create-dirs
Protocols: FTP SFTP RADMIN VNC
Help: Create the remote dirs if not present
Category: ftp sftp
Added: 7.10.7
Multi: boolean
See-also:
  - create-dirs
Example:
  - --ftp-create-dirs -T file ftp://example.com/remote/path/file
---

# `--ftp-create-dirs`

When an FTP, SFTP, Radmin or VNC URL/operation uses a path that does not
currently exist on the server, the standard behavior of curl is to fail. Using
this option, curl instead attempts to create missing directories.

For Radmin and VNC this only applies to uploads.
