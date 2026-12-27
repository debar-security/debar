> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Database certificates

What the certificates in a detached signature may state about their own use, and what follows from it for the database, in `debar update` and `debar-compiler` alike. Proved under a test's own root certificate, since the publisher's is fixed.

## A Database Whose Signature Rests On A Certificate Used Against A Limit It States Is Refused, Naming The Limit

- The refusal names the certificate's holder and the limit, whether the certificate is the signer's, one between, or the trusted root.
- A signer's key usage without digital signature or non-repudiation, or an authority's without certificate signing, is such a limit.
- So are a signer's or an authority's extended purposes without e-mail protection, the purpose of a signature over a message, even where they name any purpose, and a signer's Netscape type without e-mail or client.
- So are an authority with more authorities below it than its path length allows, and a certificate that signed another but does not state that it is an authority.
- A certificate with an extension marked critical that Debar does not know, or with one of these limits unreadable or stated twice, is refused.
- An authority that limits the names it may certify is refused whatever the names, and whether or not the limit is marked critical.
- `update.allow-expired-database-certificates` does not change this.

## A Database Whose Certificates Keep Every Limit They State Is Taken

- A signer without any extension is taken, and one whose key usage is non-repudiation alone.
- An authority issued in its own name does not count against the path length of those above it.
- A path length limits the authorities below, never the signer, whether or not the signer is an authority.
- An authority whose extension writes true as another number than DER asks, or has bytes behind its value, is one all the same.
- An extension Debar does not know that is not marked critical changes nothing, nor do critical ones that limit no use of the key: alternative names, revocation lists and certificate policies.
- Where the signature carries another chain that keeps its limits, one that does not is no reason to refuse.
