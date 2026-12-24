# Command Execution

> [!CAUTION]
>
> The **hook runner** and **interactive shell** functionalities have been disabled for all existent and new installations by default from version v2.33.8 and onwards, due to continuous and known security vulnerabilities. You should only use this feature if you are aware of all of the security risks involved. For more up to date information, consult issue [#5199](https://github.com/filebrowser/filebrowser/issues/5199).

## Hook Runner

The hook runner is a feature that enables you to execute any shell command you want before or after a certain event. Right now, these are the events:

* Copy
* Rename
* Upload
* Delete
* Save

Also, during the execution of the commands set for those hooks, there will be some environment variables available to help you perform your commands:

* `FILE` with the full absolute path to the changed file.
* `SCOPE` with the path to user's scope.
* `TRIGGER` with the name of the event.
* `USERNAME` with the user's username.
* `DESTINATION` with the absolute path to the destination. Only used for **copy** and **rename.**

The variables can also be used in the arguments of a command. Users choose the names of their files, so take care of where the values end up:

* A command that is not run by a shell gets each value as part of a single argument, e.g. `convert $FILE /thumbs/out.png`.
* A POSIX shell, either from the `shell` setting or as in `sh -c '…'`, reads the variables from its environment. Put them in double quotes, or names with spaces are split up: `sh -c 'cp "$FILE" /backup'`. Between single quotes inside of the script, they are not replaced.
* Any other shell, such as `cmd` and PowerShell, or one that is started by another program, as in `sudo sh -c '…'`, has the values inserted into its script. The hook fails if a value contains anything but letters, digits, spaces and `_-./:,+=@`. Pass it as an argument or read it from the environment to support every name, e.g. `powershell -Command "Copy-Item -LiteralPath $env:FILE D:\backup"`.
* Do not put them into the code of other interpreters or remote commands, e.g. `python -c` or `ssh`: these are not recognized, and a file name could run code there.

At this moment, you can edit the commands via the command line interface, using the following commands \(please check the flag `--help` to know more about them\):

```bash
filebrowser cmds add before_copy 'echo $FILE'
filebrowser cmds rm before_copy 0
filebrowser cmds ls
```

Or you can use the web interface to manage them via **Settings** → **Global Settings**.

## Interactive Shell

Within File Browser you can toggle the shell (`< >` icon at the top right) and this will open a shell command window at the bottom of the screen. This functionality can be turned on using the environment variable `FB_DISABLE_EXEC=false` or the flag `--disableExec=false`.

By default no commands are available as the command list is empty. To enable commands these need to either be done on a per-user basis (including for the Admin user).

Commands are run directly and never by the shell from the settings, which would let `echo; other-command` run a command that is not in the list. Hence pipes, redirections and variables are not available. A command ends, along with what it has started, when the page is closed.
Many programs can start others or access files besides those they are given. Therefore, each command runs in a sandbox, which also applies to whatever it starts:

* It can read and change the files in the scope of the user. Apart from that, it can only read the programs and libraries of the system, i.e. `/usr`, `/bin`, `/lib`, `/nix/store` and a few files in `/etc`. If the command itself is somewhere else, like in `/opt`, that file can be read as well.
* `HOME` and `TMPDIR` are set to a directory that is deleted once the command has finished. Of the other environment variables, only `PATH`, `LANG`, `LC_*`, `TZ` and `TERM` are passed on.
* It cannot use `sudo` or other means to get more privileges.
* It cannot use the network or services of the system, such as Docker. Programs like `curl` or `git pull` need the flag `--allowCommandNetwork` or the environment variable `FB_ALLOW_COMMAND_NETWORK=true`. Then, users with such a program can also reach services that are only meant to be available on the server or in its network, including File Browser itself. This matters if it trusts requests from the server, as with proxy authentication. Unix sockets remain unavailable.

This has its limits:

* The rules and the other permissions of the user do not apply to commands. A command can change all files in the scope.
* A command can find out whether a file exists, and change its times if the account that File Browser runs as can. Do not run File Browser as root.
* Before Linux 6.12, a command cannot send any signals, not even to processes that it has started itself.
* Extended attributes of files, including ACLs, cannot be changed by their path.
* All programs have to be made for the same architecture as File Browser. The 32-bit version cannot run 64-bit programs, and vice versa.
* Nothing limits the memory, processing time and disk space that a command takes up.

The sandbox requires Linux 6.2 or newer with Landlock, which most distributions enable by default. It also works in Docker. On other systems, commands fail. To run them without it, use the flag `--disableCommandSandbox` or the environment variable `FB_DISABLE_COMMAND_SANDBOX=true`. Then, being able to run commands amounts to having full access to the account File Browser runs as. Hooks are never confined, as only administrators can set them.

You can do this by adding them in Settings > User Management > (edit user) > Commands or to *apply to all new users created from that point forward* they can be set in Settings > Global Settings

> [!NOTE]
> 
> If using a proxy manager then remember to enable websockets support for the File Browser proxy

> [!NOTE]
> 
> If using Docker and you want to add a new command that is not in the base image then you will need to build a custom Docker image using `ghcr.io/admiralhr99/filebrowser:s6` as a base image. For example to add 7z:
> 
> ```docker
> FROM ghcr.io/admiralhr99/filebrowser:s6
> RUN apk --no-cache add 7zip
> ```
