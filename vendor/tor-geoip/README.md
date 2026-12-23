Jiyu's own crate in the place of Arti's `tor-geoip`, with what the other `tor-*` crates ask of it: which country a relay's IPv4
address is in. The table is unpacked while a directory is read, and gone after.

`src/countries` is made by `make.py` of the `geoip` file of Tor's Expert Bundle, which is from the
[IPFire Location database](https://location.ipfire.org/), licensed under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); so is this one.
