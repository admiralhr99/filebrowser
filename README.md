> [!WARNING]
> 
> **The [original project](https://github.com/filebrowser/filebrowser) was archived on 2026-09-01.** This fork fixes the security issues that were known until its latest [release](https://github.com/admiralhr99/filebrowser/releases). See the [changelog](CHANGELOG.md) for what changes when you upgrade from version 2.63.23.

<p align="center">
  <img src="./branding/banner.png" width="550"/>
</p>

File Browser provides a file managing interface within a specified directory and it can be used to upload, delete, preview and edit your files. It is a **create-your-own-cloud**-kind of software where you can just install it on your server, direct it to a path and access your files through a nice web interface.

**Background:** [Goodbye File Browser, for Real This Time](https://hacdias.com/2026/07/28/filebrowser/), July 2026.

## Security

Published advisories are listed under [security advisories](https://github.com/filebrowser/filebrowser/security/advisories),
and reporting instructions are in [SECURITY.md](SECURITY.md). The last release of the original project
left two known issue classes unaddressed. This fork fixes the session and JWT handling. The other one
is mitigated:

- **Command execution, runner, and hooks.** This feature was subject to many published advisories, and is disabled by default. If you enable it with `--disableExec=false`, the commands of users are confined to their scope on Linux, within the [limits](docs/command-execution.md#interactive-shell) of what a sandbox for arbitrary programs can do. Hooks run with all privileges of the server. Background: [#5199](https://github.com/filebrowser/filebrowser/issues/5199).

If you keep running File Browser, treat it as unmaintained software:

- **Do not expose it directly to the internet.** Put it behind a reverse proxy that terminates TLS and performs its own authentication.
- **Keep the command runner disabled.** It is off by default, so leave it off. See [#5199](https://github.com/filebrowser/filebrowser/issues/5199) and [`docs/command-execution.md`](docs/command-execution.md).
- **Run it unprivileged, inside a container**, with only the directory you intend to serve mounted into it.

## Documentation

Documentation on how to install, configure, and build this project lives in [`docs`](docs) in this repository.

[CONTRIBUTING.md](CONTRIBUTING.md) documents how to build and develop the project, which remains useful to anyone forking it.

## License

[Apache License 2.0](LICENSE) © File Browser Contributors
