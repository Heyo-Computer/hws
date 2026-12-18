---
name: sandbox
description: Run code, builds, tests or untrusted commands in a Heyo sandbox, an isolated Linux microVM with a persistent /workspace disk. Use when the user wants a sandbox, a clean machine, a remote VM to run something in, or to run work off their own computer on Heyo.
---

# Heyo sandboxes

A sandbox is a Firecracker microVM. Use the `heyo` connector's `sandbox_*`
tools. If they are missing or answer 401, ask the user to connect Heyo first.

## The loop

1. `sandbox_create {name}` waits until the VM is ready and returns its id. The
   default image is `heyo/debian:latest`.
2. Run commands:
   - `sandbox_exec` for anything under about 30 seconds.
   - `sandbox_exec_start`, then `sandbox_exec_status` with the returned
     operation id, for anything longer: installs, builds, test suites. Several
     can run at once. Page the output with `offset` / `next_offset`.
3. Move files:
   - `sandbox_write_file` / `sandbox_read_file` for small text files.
   - `sandbox_upload` / `sandbox_download` for archives and anything large.
     Each returns a one-time URL to `curl`. The URL is a credential: do not
     print it into logs or commit it.
4. `sandbox_stop` when pausing, `sandbox_kill` when finished.

## What to know

- **Only `/workspace` survives a stop.** Put the repo, caches and results
  there. The rest of the filesystem is the image again after `sandbox_start`.
- **`sandbox_exec` holds the VM's one console.** A long command run through it
  times out on your side, keeps running in the guest, and blocks every later
  `sandbox_exec`. Use `sandbox_exec_start` when in doubt.
- A sandbox stops itself when idle (`idle_secs`, default 600) unless an
  operation is running. `sandbox_start` resumes it with `/workspace` intact.
- `sandbox_kill` deletes the VM and its disk. Download what the user needs
  first, and confirm before killing a sandbox you did not create in this task.
- `heyo_capacity` shows what the host has left when a create is refused.

Kill sandboxes you created once the task is done, so they do not hold host
capacity and disk.
