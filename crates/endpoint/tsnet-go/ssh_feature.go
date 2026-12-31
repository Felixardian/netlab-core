//go:build ((linux && !android) || (darwin && !ios) || freebsd || openbsd) && !ts_omit_ssh

package main

import _ "tailscale.com/feature/ssh"
