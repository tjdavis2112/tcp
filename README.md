# tcp
Lab for playing around with TCP

There are officially four versions of TCP 

v1 (1974): RFC 675, the Cerf/Dalal/Sunshine spec. It was a single protocol that handled both transport and routing.
v2 (1977): a revised spec.
v3 (1978): TCP and IP were split into separate layers.
v4 (1980–81): RFC 761, then RFC 793, which became the standard. It was deployed on ARPANET in the January 1983 cutover.

Since then, TCP has changed through extensions and updates rather than new version numbers:

RFC 9293 (2022) replaced RFC 793. It pulls 40 years of errata and updates into one document but is still TCP v4. https://www.rfc-editor.org/rfc/rfc9293.html
Options/extensions such as window scaling, SACK, timestamps, TCP Fast Open and Multipath TCP (MPTCP) are negotiated per connection.
Congestion control algorithms such as Tahoe, Reno, NewReno, CUBIC and BBR are often mistaken for TCP versions. They're interchangeable algorithms running on the same protocol.

The "4" in IPv4 comes from this same version line. When TCP and IP split in v3/v4, IP kept the number 4. IPv6 is a later IP version and has nothing to do with TCP versioning.

TLS sits next to TCP on the stack and is the encryption layer that runs on top of TLS (It put the S in HTTPS (badass))

Version	Year	Status
SSL 2.0 / 3.0	1995 / 1996	Netscape's predecessors, both broken (3.0 was killed by POODLE)
TLS 1.0	1999	Deprecated (RFC 8996, 2021)
TLS 1.1	2006	Deprecated (same RFC)
TLS 1.2	2008	Still widely used and acceptable if configured well
TLS 1.3	2018	Current: faster handshake (1-RTT, optional 0-RTT), legacy ciphers removed, forward secrecy mandatory

RTT = Round-Trip Time (time it takes for a packet to go from client to server and back)
"1-RTT handshake" means the TLS handshake costs one round trip before data can flow; TLS 1.2 needed two.

Forward Secrecy:
In TLS 1.3, session keys come from an ephemeral (EC)DHE key exchange. Both sides make a fresh key pair for each session, derive the shared secret, then throw the pair away.
The server's long-term private key only signs the handshake to prove identity. It never encrypts or derives the session key.
So if that private key leaks later, recorded traffic can't be decrypted, because the ephemeral keys are gone.

Currently everyone uses TCPv4, but we drop the v4 cuz theres no other versions of TCP still in use. (unlike IPv4 vs IPv6)

Basic explanation: Every TCP connection is a pipe that moves bytes. HTTP is just one agreed format for what you write into that pipe.



