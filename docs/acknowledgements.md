# Acknowledgements

TLS client fingerprints use [JA4](https://github.com/FoxIO-LLC/ja4) by FoxIO, implemented from its specification (JA4 is BSD 3-Clause licensed). The implementation matches FoxIO's reference output for all 180 ClientHellos in their test captures (137 over TCP, 43 over QUIC). QUIC Initial decryption follows RFC 9001 and RFC 9369 and is tested against their example packets.
