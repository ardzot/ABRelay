# Third-party software

`relay.py`, the scripts and the tests use only the Python standard library.

The optional `shim/` add-on is built from these Go modules (versions in
`shim/go.mod` / `shim/go.sum`). Their licences are compatible with the
AGPL-3.0; their notices must be kept when you distribute a shim binary.

| Module | Licence |
|---|---|
| github.com/refraction-networking/utls | BSD-3-Clause |
| golang.org/x/crypto | BSD-3-Clause |
| golang.org/x/sys | BSD-3-Clause |
| github.com/klauspost/compress | BSD-3-Clause, Apache-2.0, MIT (per package) |
| github.com/andybalholm/brotli | MIT |
