# VpnCloud APT repository

Debian/Ubuntu packages for [VpnCloud](https://github.com/smeinecke/vpncloud), a high performance peer-to-peer mesh VPN over UDP.

Architectures: `amd64`, `i386`, `armel`, `armhf`, `arm64`
Distributions: Debian `stretch`, `buster`, `bullseye`, `bookworm`, `trixie` - Ubuntu `jammy`, `noble`

Note: the `stretch` packages ship the statically linked musl build (stretch's glibc 2.24 is too old for the regular binaries) and are available for `amd64`, `armel`, `armhf` and `arm64` only.

## Add Repo:

```sh
apt-get install gpg curl
curl -sL https://smeinecke.github.io/vpncloud/public.gpg | gpg --dearmor -o /usr/share/keyrings/vpncloud.gpg
echo "deb [signed-by=/usr/share/keyrings/vpncloud.gpg] https://smeinecke.github.io/vpncloud/repo bookworm main" > /etc/apt/sources.list.d/vpncloud.list
apt-get update
apt-get install vpncloud
```

Replace `bookworm` with the codename matching your distribution release.
