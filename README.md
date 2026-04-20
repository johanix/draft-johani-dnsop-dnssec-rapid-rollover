# draft-johani-dnsop-dnssec-rapid-rollover

IETF Internet-Draft:
**Rapid DNSSEC KSK Rollover with Pre-Published DS Records and
PQC-Safe Delegation Authorization**

## Summary

DNSSEC migration to post-quantum cryptography (PQC) faces two
distinct problems:

1. **Wire size** — PQC public keys and signatures do not fit
   comfortably within UDP.
2. **Shor's clock** — publication of a classical public key starts
   an exposure clock for the corresponding private key.

This draft describes an approach that avoids disruptive on-wire
DNSSEC changes:

* Keep existing ECDSA / Ed25519 on the wire for zone signing.
* Shorten the Shor's-exposure clock by rotating KSKs rapidly.
* Authorize each rotation with a SIG(0)-signed DDNS UPDATE to the
  parent, using a PQC-safe signature algorithm over TCP.
* Keep successor KSKs quantum-opaque by publishing them at the
  parent only as their DS hash (double-DS rollover), with a
  continuously-maintained sliding window of three DS records.

## Authors

* Johan Stenstam &lt;johan.stenstam@internetstiftelsen.se&gt;
* Erik Bergström &lt;erik.bergstrom@internetstiftelsen.se&gt;
* Leon Fernandez &lt;leon.fernandez@internetstiftelsen.se&gt;

(The Swedish Internet Foundation / Internetstiftelsen)

## Current version

[draft-johani-dnsop-dnssec-rapid-rollover-00.md](draft-johani-dnsop-dnssec-rapid-rollover-00.md)
— status: Internet-Draft, Informational, -00.

## Building the draft

The source is [kramdown-rfc](https://github.com/cabo/kramdown-rfc)
markdown. To produce text and HTML renderings:

```
make
```

(Requires `kramdown-rfc` and `xml2rfc` in `$PATH`.)

## Status

Working draft. Targeted for initial discussion at IETF 126 (Vienna,
July 2026). Feedback is welcome via GitHub issues or the
`dnsop@ietf.org` mailing list once the draft has been submitted to
the datatracker.

## License

This document is subject to the BCP 78 and the IETF Trust's Legal
Provisions Relating to IETF Documents
(https://trustee.ietf.org/license-info) in effect on the date of
publication of this document.
