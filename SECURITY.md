# Security

## Report a vulnerability

Please do not open a public issue. [Report it privately on
GitHub](https://github.com/routedbits/axion/security/advisories/new): tab *Security*, *Report a
vulnerability*. Only the maintainers see the report.
If GitHub does not offer this, write to a maintainer directly.

It helps to know:

* the version, from `show system version`, and whether it is a machine or a container
* the smallest configuration that shows it, **without passwords, keys and tokens**
* what an attacker needs, such as a login or access to the network, and what they gain

axion is a hobby project. We answer as soon as we can, but cannot promise a time. We tell you
what we find, fix it before we publish details, and name you in the advisory if you like.

## Supported versions

There is no stable release yet. Fixes go to `main` and the next release, not to older ones.

## What counts

Anything that lets somebody do more than they should, for example:

* get into the router, or read secrets, without the rights for it
* become root from the daemon, which does not run as root
* make the router stop or restart with packets or routes from outside
* pass the firewall, or move between routing instances, against the configuration
* install an image that is not signed with a trusted key

Vulnerabilities in the software of others that we ship, such as BIRD or Linux, belong to those
projects. Tell us too if axion makes them worse, or does not ship the fix yet. A daily check
compares the packages and Go libraries that we ship with databases of known vulnerabilities; it
hardly covers the kernel, see [Maintenance](docs/maintenance.md#is-anything-vulnerable).
