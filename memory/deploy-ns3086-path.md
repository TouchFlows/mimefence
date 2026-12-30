# Deploy path for ns3086

MIMEFence now deploys through Touchflows deploy (`deploy.touchflows.com`).
The project is `mimefence` (id 32, type `go_systemd`), repository
`TouchFlows/mimefence`, branch `main`, deploy on push ON. Its server row is
`NS3086` (`145.239.70.86:52152` as `touchflows`), deploy path
`/srv/touchflows.com/mimefence`. A GitHub push webhook pointed at
`https://deploy.touchflows.com/webhooks/github` was registered automatically.

Touchflows deploy gained `projects:setup-go-systemd` and
`GoSystemdHookPreset` (commit `caef7f73`). It registers a native systemd Go
service with three hooks:
- `Build mimefence binary` after Clone: caches Go 1.27.5 and ONNX Runtime
  1.30.0 headers in `<deploy-path>/shared/toolchain`, then runs
  `CGO_ENABLED=1 go build -tags onnx -trimpath -o ./mimefence ./cmd/mimefence`.
- `Install mimefence binary` after Activate: backs up `/usr/local/bin/mimefence`,
  installs the release binary atomically and restarts `mimefence-milter.service`.
- `Verify mimefence service` after Activate: checks the unit is active, compares
  the installed binary and `/proc/<pid>/exe` hashes with the release binary, and
  runs `mimefence health`.

The deploy user also needs passwordless sudo for the install and restart. The
deploy path must exist and be owned by the deploy user (created as
`touchflows:touchflows`, mode `0775`).

The first deployment (id 16912) ran by magic URL with the full SHA `d125095`
(currently live binary from the multilingual branch) and finished green in 23 s.
The host running binary, installed binary and release binary matched, and health
passed. Future pushes to `main` deploy the branch head.

`docs/deploy-ns3086.sh` remains a manual fallback. Note that it builds from a
git worktree and needs Go on the machine that runs it.

## Reload and the systemd unit

The repo unit `packaging/systemd/mimefence-milter.service` has
`ExecReload=/bin/kill -HUP $MAINPID`. On ns3086 the installed unit at
`/etc/systemd/system/mimefence-milter.service` was older and lacked this line,
so `systemctl reload mimefence-milter.service` failed (`CanReload=no`). On
2026-12-29 the line was added to the installed unit (backup kept as
`/etc/systemd/system/mimefence-milter.service.bak-<timestamp>`) and
`systemctl daemon-reload` ran. The service reloads its config, classifier,
trap and audit log on SIGHUP without a restart, so counters stay intact. Use
`sudo systemctl reload mimefence-milter.service` after config changes.
