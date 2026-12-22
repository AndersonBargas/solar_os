+++
id = "sshd"
title = "SSH server (sshd)"
section = "network"
summary = "Install and run the sshd package: encrypted remote shells and SFTP/scp file transfer"
aliases = ["ssh-server", "sftp-server"]
keywords = "sshd ssh server daemon remote shell sftp scp file transfer authorized_keys host key password package pkg job"
packages_any = ["service_native_modules"]
+++
# SSH server (sshd)

`sshd` is an installable package that lets a standard SSH client open SolarOS
shells and transfer files over an encrypted connection. It is two native
modules: the `sshd` job, and the `sshd-core` library that the job depends on.

## Quick reference

```text
pkg install sshd
job start sshd [port...] [--password password]
job status sshd
job stop sshd
```

From another computer:

```sh
ssh user@DEVICE
sftp user@DEVICE
scp notes.txt user@DEVICE:/notes.txt
scp -r user@DEVICE:/projects ./projects
```

## Install

The server is not part of the firmware image. `pkg install sshd` installs
the job and its library from the active native-module repository; see
[Native ELF modules](native-modules.md). The package needs a firmware built
with native modules and the TCP byte-stream service, which the `full` flavor
includes, and a board with PSRAM.

To build the package yourself and serve it from your own repository:

```sh
modules/sshd/tools/make_repository.py --solaros . --output /path/to/repository
```

The command builds both modules, writes a signed catalog for the SolarOS
version of the source tree, and prints the location of the public key. Serve
the directory over HTTP(S), copy `public.pem` to the device, and select the
repository:

```text
pkg source http://HOST/ --key /sdcard/public.pem
pkg install sshd
```

Without `--key`, the builder creates a development signing key next to the
output directory and reuses it afterwards.

## Start the server

```text
job start sshd
job start sshd 2222
job start sshd 22 2222 2223
job start sshd --password local-secret
```

The default port is `22`. Up to three ports can be given; see
[Clients at the same time](#clients-at-the-same-time). The first start creates the server's host keys and
keeps them in `.ssh/sshd_host_key` on the default volume, so clients see the
same identity after every restart. `job status sshd` prints the fingerprints
to compare with the ones a client shows on its first connection:

```text
port 22, clients 1/1, shells 1/3
login: public key (/.ssh/authorized_keys)
logins 4, failed attempts 0, last user user
host key ssh-ed25519 SHA256:...
host key ecdsa-sha2-nistp256 SHA256:...
```

## Who may log in

SolarOS has a single user, so the user name a client sends is not checked.
Access is decided by the key or the password:

- **Public keys.** A client is accepted when its public key is a line of
  `.ssh/authorized_keys` on the default volume, in the usual OpenSSH format.
  Ed25519, ECDSA P-256 and RSA keys are supported. The file is read at each
  login, so changes apply immediately.
- **Password.** Only when the job is started with `--password`. Without it,
  password logins are refused.

With neither a password nor an `authorized_keys` file, nobody can log in. To
add the first key, write the file from a local shell, copy it from removable
storage, or start the server once with a password and upload it:

```sh
scp ~/.ssh/id_ed25519.pub user@DEVICE:/.ssh/authorized_keys
```

Then restart the job without `--password`.

## Shells

Each interactive login is its own SolarOS port-shell session, as with
`telnetd`, with the client's terminal type and window size. Resizing the
client's window resizes the shell. Full-screen programs work.

Up to three shells are open at a time, in addition to the device's own.
Disconnecting closes the shell session and releases any foreground app it
owns. Remote sessions do not run `/.shell/startup`.

`ssh user@DEVICE command` is not supported: the server offers interactive
shells and file transfer, and refuses single-command requests.

## File transfer

`sftp`, `scp` and graphical SFTP clients work with the whole filesystem,
including mounted volumes such as `/sdcard`. Paths are SolarOS paths, and
relative paths start at the root of the default volume.

- Recent `scp` uses SFTP and works as is. The legacy protocol (`scp -O`) is
  not supported.
- Files have no owners, permissions or links. Requests to change them succeed
  without effect, so `scp -p` and `sftp` do not fail; modification times are
  not preserved.
- A transfer does not need a shell, so it is not limited by the three-shell
  bound.

## Clients at the same time

One connection carries several channels, for example two shells and a file
transfer together (`ControlMaster` in OpenSSH).

The server has places for three clients. A TCP port serves one client at a
time, and another client on the same port is not served until the first
disconnects. To serve several clients, start the job with several ports and
give each client its own:

```text
job start sshd 22 2222 2223
```

```sh
ssh -p 2222 user@DEVICE
```

On firmware whose TCP listeners can share a port, the places that are left
over all listen on the first port, so `job start sshd` alone serves three
clients on port 22. `job status sshd` shows the ports and the places in use,
for example `port 22 2222 2223, clients 1/3`.

## Security

- Protocol: SSH 2 only. Key exchange `curve25519-sha256` and
  `ecdh-sha2-nistp256`; ciphers `chacha20-poly1305@openssh.com`,
  `aes256-ctr` and `aes128-ctr` with HMAC-SHA-2; host keys Ed25519 and ECDSA
  P-256. Legacy algorithms such as SHA-1 and CBC ciphers are not offered.
- A failed login is answered after a delay, a connection gets a bounded
  number of attempts, and a client that has not logged in within the grace
  period is disconnected.
- Anyone who logs in has the full shell and every file, including
  `.ssh/sshd_host_key` and `authorized_keys`. There are no restricted
  accounts.
- A password given to `--password` stays in the local shell history, as with
  `telnetd`. Prefer keys.
- The host key file is the server's identity. If it is deleted, the next
  start creates a new one and clients warn that the host has changed.

## Memory and CPU

The server is written for small devices:

- About 9 KiB of internal RAM while running: one worker task serves every
  connection, file transfer and shell channel.
- About 9 KiB of PSRAM while no client is connected, and 18 KiB more for
  each connected client, most of it two 8 KiB packet buffers.
- 2.5 KiB per file-transfer session, and a 32 KiB block that exists only
  while a file is being uploaded.
- Each open shell is a normal SolarOS port-shell session with its own task,
  as for any other remote or serial shell.
- When no client is connected the worker wakes five times a second to look
  for one. During a session it follows the traffic and backs off as the
  link goes quiet.

`job stop sshd` closes every connection and returns all of it.
