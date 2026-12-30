# Profile Card: Privileged Control Planes & Compositional Chains

Use this profile for update agents, device-management daemons, admin dashboards,
backup/restore services, container supervisors, and plugin runners where RCE
arises by **composing** application routes, subprocess argument positions, IPC
authority switches, persistent writes, and OS lifecycle triggers as one graph.

## Compositional Attack-Graph Mapping

Read the production control-plane files in bounded chunks (`map record`) and correlate the seven layers in `notebook` + `queue`:

```sh
scripts/krineon --compact --campaign "$C" map status --source "$RO_SRC"
```

Track these seven compositional layers in `store/krineon.db`:

1. **Network / IPC ingress & auth surface:** HTTP routes, Unix sockets, D-Bus methods, and nearby auth guards.
2. **Service & deployment authority:** systemd units (`User=`, `AmbientCapabilities=`, `EnvironmentFile=`, `ExecStart*=`, `ReadWritePaths=`, `ListenStream=`), reverse-proxy rules, D-Bus `system.d/*.conf`, polkit `.rules`, and container compose specs.
3. **Subprocess argument-position analysis (not just `shell=True`):** inspects list-based `subprocess.run`/`Popen`, Rust `Command::new`, Go `exec.Command`, and Node `spawn`/`execFile` for attacker-controlled values in option-sensitive positions (leading `-`, missing `--` separator, destination/config/bus flags).
4. **Tool capability & IPC authority switch:** maps invoked binaries (`busctl`, `dbus-send`, `gdbus`, `systemctl`, `systemd-run`, `docker`, `podman`, `ssh`, `rsync`, `git`, `curl`, `tar`, `find`, `openssl`, `nginx`, `env`, `sudo`, `mount`) to reachable higher-authority buses, services, config loaders, or lifecycle methods.
5. **Persistent content writer:** endpoints or operations writing attacker-controlled files, drop-ins, or environment configs. A writer counts only when a call path from a route reaches it. Others are listed in `unreachedWriters`.
6. **Privileged consumer / interpreter:** root or capability-bearing services/scripts reading those paths (`EnvironmentFile=`, shell `source`, unit configs, plugin loaders).
7. **Lifecycle activation:** `systemctl restart`/`reload`, D-Bus `RestartUnit`/`ReloadUnit`, SIGHUP, timers, or path units that activate the written artifact.

## Incremental Validation & Matched Controls

Validate candidate chains incrementally and retain exact transcripts:

1. Prove authentication failure and success separately (`authFailAndPass`).
2. Prove the benign request stays on the intended boundary (`benignBoundaryStay`).
3. Prove the manipulated request crosses the boundary (`manipulatedBoundaryCross`).
4. Prove the writable artifact alone does not execute (`inertWriteOnly`).
5. Prove the lifecycle transition activates it (`lifecycleActivates`).
6. Use a harmless numeric privilege oracle via `native-command-exec` (`childUid`/`childEuid` in verifier canary receipt; optionally enforce `metadata.boundary.expectedUid: 0` or `requirePrivilegeGain: true`).
7. Prove the whole chain, with every link removed in turn: `chain verify --chain FILE --hypothesis HYP-CHAIN-...`
   ([chains](chains.md)). This is what settles a complete `compose` chain.

## Promotion & Fact-vs-Assumption Discipline

- Reject any chain missing a link between untrusted input and a security-relevant terminal (record incomplete chains with `record-lead` + `--fact` + `--assumption` + `--control`).
- Always separate **demonstrated facts** from **deployment assumptions** (unverified reverse-proxy exposure, implicit `User=root` system-unit installation, dev vs. production config).
- Mandatory rejections still apply: reject dev-server-only paths and untrusted-code clone/download findings unconditionally.
