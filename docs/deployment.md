## Self-Registration (Signup)

File Browser allows you to enable user self-registration (signup). This can be enabled via **Settings → Global Settings**, or with `filebrowser config set --signup`. Self-registered users inherit the configured **user defaults**, except for administrator and command execution rights.

If the default scope is the server's root, or `createUserDir` is enabled, each self-registered user gets a home directory of their own. If users are meant to share files, set the default scope to the directory they should share.

> [!WARNING]
>
> Up to version 2.63.23, users who registered while the default scope was the server's root
> and `createUserDir` was disabled got access to every file File Browser serves. They keep
> their scope when you upgrade. Run `filebrowser users ls` and change it where necessary.

## Brute Force Protection

File Browser limits the number of wrong passwords, for users as well as for shares. From an address on the internet, 10 are accepted for the same account, and then one every 30 seconds. All addresses together get 100 for the same account, and then one every 10 seconds. Beyond that, requests are answered with the status 429, even if the password is right. Those who are already logged in are not affected.

Behind a reverse proxy, this requires the `X-Forwarded-For` header, or only the second limit applies: anyone can then keep a user from logging in.

## Fail2ban

To block attackers entirely, we suggest using something like [fail2ban](https://github.com/fail2ban/fail2ban), which takes care of that by tracking the logs of your File Browser instance. For more information on how fail2ban works, please refer to their [wiki](https://github.com/fail2ban/fail2ban/wiki).

### Filter Configuration

An example filter configuration targeted at matching File Browser's logs.

```ini
[INCLUDES]
before = common.conf

[Definition]
datepattern = ^%%Y/%%m/%%d %%H:%%M:%%S
failregex   = ^\s*/api/login: (?:403|429) <HOST>\s
```

The address is that of the connection. If that is an internal one, as with a reverse proxy, it is taken from the `X-Forwarded-For` header, to which the proxy has to add the address of the client. If your proxy connects from a public address, enforce the ban there instead.

### Jail Configuration

An example jail configuration. You should fill it with the path of the logs of File Browser, as well as the port where it is running at.

```ini
[filebrowser]

enabled = true
port = [your_port]
filter = filebrowser
logpath = [your_log_path]
maxretry = 10
bantime = 10m
findtime = 10m
banaction = iptables-allports
banaction_allports = iptables-allports
```
