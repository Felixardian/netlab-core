# endpoint-config (experiment)

Pure-logic validation/normalization of a Tailscale endpoint configuration
(sing-box/reF1nd field semantics): defaults, hostname/control_url checks,
exit-node mode mapping, advertise routes/tags validation, full error
collection. No network, no registration, auth material is only a presence
flag and is never inspected or printed. Not wired into the endpoint yet.
