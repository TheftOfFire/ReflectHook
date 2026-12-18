# Security policy

## Reporting a vulnerability in ReflectHook

Please report it privately through GitHub: **Security → Report a vulnerability** on this repository. Don't open a public issue for it.

In scope: bugs in ReflectHook itself that could harm the person running it, for example the recorded `.pcapng` or the local CA key being readable by other users, unsafe handling of data received from an injected process, or the update/release pipeline being abusable.

Out of scope: ReflectHook being able to read and change a process's traffic. That is what it is for, and it only works on the machine it runs on, with the same privileges as the user running it.

You'll get an acknowledgement within a week. This is a spare-time project, so fixes are best-effort.

## Handling what ReflectHook records

Recordings and exported `.pcapng` files contain **decrypted traffic, including passwords and tokens**. The live recording is deleted when the app closes; exports are yours to protect.
