---
title: "Rapid DNSSEC KSK Rollover with Pre-Published DS Records and PQC-Safe Delegation Authorization"
abbrev: "DNSSEC Rapid Rollover"
docname: draft-johani-dnsop-dnssec-rapid-rollover-00
category: info
ipr: trust200902
submissionType: IETF
area: Operations
workgroup: dnsop
stand_alone: yes
pi: [toc, sortrefs, symrefs]

author:
 -
    ins: J. Stenstam
    name: Johan Stenstam
    org: The Swedish Internet Foundation
    email: johan.stenstam@internetstiftelsen.se
 -
    ins: E. Bergstrom
    name: Erik Bergstrom
    org: The Swedish Internet Foundation
    email: erik.bergstrom@internetstiftelsen.se
 -
    ins: L. Fernandez
    name: Leon Fernandez
    org: The Swedish Internet Foundation
    email: leon.fernandez@internetstiftelsen.se

normative:
  RFC2119:
  RFC4034:
  RFC4509:
  RFC8174:
  RFC9859:
  I-D.ietf-dnsop-delegation-mgmt-via-ddns:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
    author:
      - org: "National Institute of Standards and Technology"
    date: 2024-08

informative:
  RFC2931:
  RFC6605:
  RFC6781:
  RFC8080:
  RFC9615:
  GIDNEY21:
    title: "How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits"
    author:
      - name: Craig Gidney
      - name: Martin Ekerå
    seriesinfo:
      Quantum: "5, 433"
    date: 2021
  HAENER20:
    title: "Improved Quantum Circuits for Elliptic Curve Discrete Logarithms"
    author:
      - name: Thomas Häner
      - name: Samuel Jaques
      - name: Michael Naehrig
      - name: Martin Roetteler
      - name: Mathias Soeken
    seriesinfo:
      PQCrypto: "2020, LNCS 12100"
    date: 2020
  SUNTZU:
    title: "The Art of War, Chapter III"
    author:
      - name: Sun Tzu
    date: "ca. 500 BCE"


--- abstract

Migration of DNSSEC to post-quantum cryptography (PQC) faces two
distinct problems: PQC signature and public key sizes do not fit
comfortably within UDP, and Shor's algorithm starts an exposure
clock the moment a public key is published.  This document
describes an approach that keeps existing DNSSEC signature
algorithms on the wire, confines PQC to the SIG(0) authorization
of DDNS-based DS updates at the parent, and uses a sliding window
of pre-published DS records ("double-DS" style rollover) so that
successor KSKs remain quantum-opaque until first use.  No change
to DNSSEC validation is required.


--- middle


# Introduction

NIST has standardized several post-quantum cryptography (PQC)
signature algorithms {{FIPS204}} and the DNSSEC community is
investigating how best to migrate.  Any proposal to replace the
current DNSSEC signature algorithms (principally ECDSA
{{RFC6605}} and Ed25519 {{RFC8080}}) on the wire confronts two
hard problems:

* **Wire size.**  PQC public keys and signatures are substantially
  larger than today's.  DNSSEC responses currently fit within
  common UDP limits; PQC-signed responses typically do not.
  Addressing this on the wire requires either TCP-dominant DNSSEC
  operation or a new signature construction, with corresponding
  complexity and deployment cost.

* **Shor's clock.**  Shor's algorithm, at scale, recovers the
  private key from the public key in polynomial time.
  Publication of the public key starts a clock: the private key
  must be considered potentially derivable from that moment on.

Sun Tzu observed that "the worst policy of all is to besiege
walled cities" {{SUNTZU}}.  This document takes the position that
the DNSSEC wire format is the walled city: if the PQC transition
can be managed by changing operational schedules rather than the
wire format, that path is preferable.  The remainder of the
document describes such a path.


## Requirements Language

{::boilerplate bcp14-tagged}


# The Two Problems

## Size

Current DNSSEC signature algorithms produce compact public keys
and signatures:

| Algorithm    | Public Key (B) | Signature (B) |
|:-------------|---------------:|--------------:|
| ECDSA-P256   |             64 |            64 |
| Ed25519      |             32 |            64 |
| Falcon-512   |            897 |           666 |
| ML-DSA-44    |          1,312 |         2,420 |
| ML-DSA-87    |          2,592 |         4,627 |

Except for Falcon-512, the PQC signature sizes exceed the
1232-byte EDNS buffer commonly used to avoid IP fragmentation,
and the PQC public keys push most responses containing a DNSKEY
RRset past the same threshold.


## Shor's Clock

Shor's algorithm takes a public key as input and produces the
corresponding private key after some amount of quantum compute.
The adversary's cost is therefore:

1. Acquire quantum compute capability.
2. Target a specific public key visible in the DNS.
3. Derive the private key before that key is retired.

The defender's response is to shrink the interval during which a
specific public key is visible.  That is, to accelerate key
rollover.


# Keeping DNSSEC on the Wire

If the rotation schedule is aggressive enough, Shor's algorithm
becomes economically irrational against DNSSEC: the attacker must
derive a private key faster than the rollover interval, against a
target whose value is DNS integrity during that short window,
while the same quantum compute could be spent on higher-value
targets (e.g., offline decryption of harvested ciphertext).

This approach keeps ECDSA or Ed25519 on the wire.  No DNSSEC
validator change is required; no enlargement of responses
delivered over UDP.

One concern remains.  The SIG(0) {{RFC2931}} public key used to
authorize DDNS updates to the parent's DS RRset is, in principle,
not required to be published in the DNS.  In practice, automatic
bootstrap of that key typically requires either a KEY record in a
DNSSEC-signed zone {{RFC9615}} or a multi-query convergence
procedure; either way the SIG(0) public key is discoverable.  The
SIG(0) key must therefore itself be PQC-safe.


## Optimization 1: PQC-Safe SIG(0)

Delegation updates from a child operator to its parent are
infrequent, carried over TCP, and negotiated via DSYNC {{RFC9859}}
and DDNS {{I-D.ietf-dnsop-delegation-mgmt-via-ddns}}.  Size is not
a wire constraint in this path.  The SIG(0) algorithm can
therefore be a PQC-safe algorithm (for example ML-DSA-44
{{FIPS204}}) without affecting user-visible DNS resolution.

This optimization confines PQC usage to one specific, infrequent,
TCP-only operation.


# The Rollover Schedule Matters

With rapid rollovers, the rollover schedule itself consumes a
sizeable fraction of each key's useful lifetime.  Under the
double-signature KSK rollover schedule {{RFC6781}}:

1. The child publishes the new KSK in its DNSKEY RRset alongside
   the old (the new public key is now visible).
2. The child waits for zone propagation and signs the DNSKEY
   RRset with both keys.
3. The child interacts with the parent to publish the new DS.
4. The parent waits a DS TTL before removing the old DS.
5. The old KSK is eventually removed from the child.

The new KSK's public key is visible from step 1 onward, well
before it is actually used to validate a signature.  If the
purpose of rapid rotation is to minimize the Shor's-clock
exposure window, a schedule that pre-exposes the successor for an
extended interval is counterproductive.


## Optimization 2: Double-DS Rollover

The double-DS rollover {{RFC6781}} inverts the order: the new DS
is committed at the parent first, and the new KSK's public key is
not published in the child's DNSKEY RRset until the moment it is
rotated into active use.

A DS record is a cryptographic hash of the DNSKEY RDATA
{{RFC4034}}.  Preimage resistance of SHA-256 or SHA-384
{{RFC4509}} is at least 128 bits even in the presence of
Grover's algorithm, which is comfortably outside feasibility.

A KSK represented at the parent solely as its DS record is
therefore **quantum-opaque**: Shor's algorithm does not apply,
because no public key is visible.


# Proposed Steady-State Schedule

The parent continuously publishes **three** DS records for the
child zone:

* `DS_n`: the commitment for the currently active KSK (`KSK_n`).
  `DNSKEY_n` is present in the child zone.  The public key of
  `KSK_n` is quantum-exposed.
* `DS_{n+1}`: the commitment for the immediate successor.  Its
  DNSKEY is **not** published in the child zone; its public key
  is not visible.  Quantum-opaque.
* `DS_{n+2}`: the commitment for the following successor.  Also
  quantum-opaque.

Only `KSK_n` is quantum-exposed at any given moment.


## Rotation Steps

A single rotation from `KSK_n` to `KSK_{n+1}` proceeds as
follows:

1. The child replaces `DNSKEY_n` with `DNSKEY_{n+1}` in the apex
   DNSKEY RRset, and re-signs the DNSKEY RRset using
   `KSK_{n+1}`.  The zone is re-published.

2. The child waits for `MAX(T_cache, T_parent)`, where `T_cache`
   is the maximum TTL of any RRset signed with `KSK_n`, and
   `T_parent` is one interval of the parent's DS publication
   cadence.

3. The child sends a SIG(0)-signed DNS UPDATE
   {{I-D.ietf-dnsop-delegation-mgmt-via-ddns}} to the parent
   that:

   * removes `DS_n` (now retired);
   * keeps `DS_{n+1}` and `DS_{n+2}`;
   * appends `DS_{n+3}` (a new pre-commitment).

   The SIG(0) signature uses a PQC-safe algorithm.

After this sequence, the parent's DS RRset for the child is once
again a sliding window of three DS records, with only one
corresponding DNSKEY exposed in the child zone.


## Operational Properties

* **The flip itself is a purely child-local operation.**
  `DS_{n+1}` and `DS_{n+2}` are already at the parent.

* **`DS_n` is removed promptly.**  A stale `DS_n` combined with a
  late-breaking Shor's success against `KSK_n` would permit an
  attacker to re-sign the zone with `KSK_n` and have the zone
  validated by resolvers holding a cached parent `DS_n`.

* **The SIG(0) UPDATE is paired 1:1 with the rotation.**  The
  PQC cost is therefore bounded by the rotation rate, not
  amortized across many rotations.

* **Minimum rotation interval is bounded below** by
  `MAX(T_cache, T_parent)`, not by the DNS protocol itself.  It
  is not arbitrarily small, but it is orders of magnitude shorter
  than today's typical KSK lifetimes.

* **Pool depth three** is sufficient: one committed successor is
  always available for immediate flip, and a second remains
  available if the UPDATE to the parent is transiently delayed.


# Limits of Applicability

The rotation-interval floor is not arbitrarily small.  Resolver
caching economics require DNSKEY and DS TTLs on the order of
hours to a day; rotation faster than the longest relevant TTL
requires a matching TTL reduction, with corresponding
query-load, cache-efficiency and auth-server impact.  A
realistic minimum rotation interval for deployed zones is
therefore on the order of 10 to 24 hours, not minutes.

Published resource estimates for Shor's algorithm against the
current DNSSEC elliptic-curve signature algorithms are on the
order of 10 hours using approximately 20 million physical qubits
with surface-code error correction
{{HAENER20}}{{GIDNEY21}}.  At those numbers, the direct
rotation-interval-versus-attack-time margin is narrow.

The scheme's security therefore rests on *economic* rather than
*temporal* grounds: a single successful Shor's attack against a
DNSSEC key consumes substantial quantum compute whose
alternative use (offline decryption of long-secrecy ciphertext)
is far more valuable to a capable adversary than DNS integrity
over one rotation interval.

The trajectory matters more than present figures.  Quantum
attack time is expected to shrink as error-correction and
gate-level improvements accumulate, while the DNS-side rotation
floor is essentially fixed by resolver caching.  The approach
described here should therefore be understood as a **bridge**:
applicable for as long as the attack time against current DNSSEC
signature algorithms exceeds the practical rotation floor,
buying the DNSSEC ecosystem time to migrate to a PQC-safe wire
format or to a successor mechanism.


# Security Considerations

The scheme relies on two distinct cryptographic assumptions:

* The DNSSEC signature algorithm in use (ECDSA or Ed25519)
  remains secure against a quantum-equipped adversary for
  durations shorter than the rotation interval.  This assumption
  hardens as the rotation interval decreases.

* The PQC algorithm used for the SIG(0) authorization is secure
  against both classical and quantum adversaries over its
  deployment lifetime.  This is the standard PQC assumption.

The scheme does not eliminate quantum risk for DNSSEC; it
confines that risk to the currently active key, over a bounded
interval.

Removal of `DS_n` from the parent at each rotation is MANDATORY,
not optional.  A stale `DS_n` plus a post-hoc Shor's success
against `KSK_n` enables zone-hijack against resolvers holding a
cached `DS_n`.

The public keys of queued successor KSKs MUST NOT be published in
the child's DNSKEY RRset, nor in any auxiliary publicly-reachable
location, until the corresponding KSK is rotated into active use.

The quantum-opaque property depends on the preimage resistance of
the DS digest algorithm.  SHA-256 or SHA-384 {{RFC4509}} DS
digests are adequate; SHA-1 DS digests are not.


# IANA Considerations

This document does not request any IANA actions.  If a new
DNSSEC algorithm code point is required for the PQC SIG(0)
algorithm, that assignment will be requested by a separate
document.


--- back


# Acknowledgments
{: numbered="false"}

The authors thank Ondrej Sury and others in the IETF DNSOP
community for their ongoing discussion of the post-quantum
transition for DNSSEC.
