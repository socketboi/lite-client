# Supporting lite-client

Donations help pay for test routers, VPS instances for compatibility tests, and
maintainer time.

## Donations

You can make a voluntary donation of any amount by transferring cryptocurrency
directly to a project wallet.

The first donation option is **Toncoin (TON) on TON mainnet**. The receiving
address is recorded in [the donation address list](donate.txt). Wait for the
project signature and verify it before sending funds.

Each entry in the signed list gives the asset, network and receiving address.
Use the listed asset and network when sending from a wallet or an exchange.

## Verify a published address

When donations open, the [official repository](https://github.com/socketboi/lite-client)
will publish `docs/donate.txt`, the detached signature `docs/donate.txt.sig`,
and the project's public verification key in `docs/donation-signers`. The
maintainer signs the address list so donors can verify that it came from the
project and that its contents are intact. From an official checkout, verify
the list with OpenSSH:

```sh
ssh-keygen -Y verify -f docs/donation-signers -I socketboi -n lite-client-donations \
  -s docs/donate.txt.sig < docs/donate.txt
```

Copy the address from the verified file. Address changes will be published in
the repository and announced in the release notes.

## Paid work

If your company runs lite-client and wants a specific feature or a port to a
particular router, open an issue. Payment for that is in crypto as well.

## Help with testing

Reports from additional router models are welcome. Open an
[issue](https://github.com/socketboi/lite-client/issues) with the router model,
OpenWrt version, LiteClient version and a throughput result.
